"""Attack matrix: every attack sent end to end to real services, insecure baseline vs secure system.

The attacker holds only its own keys: the provisioned rogue-agent key and runtime identities it
registered with least-privilege roles (auditor, helper). It can capture and resend legitimate
messages. For the key-lifecycle attacks it also holds a copy of a victim's key that the victim has
since retired by rotation or that the operator revoked. Services run with the offline driver (no
model) and the NLIP wire, so outcomes are deterministic. For each attack the table shows what the
receiver did in each system: the insecure baseline, the secure system with Ed25519 keys, and the
secure system with post-quantum ML-DSA-65 keys for every agent and the identity center.

Run from the repository root with the agent ports free: python -m scripts.attack_matrix
Writes results/attack_matrix.json.
"""
import argparse
import asyncio
import json
import pathlib
import tempfile
import time
import uuid

import httpx

from scripts.bench import LocalSystem
from src.mathsecnet.communication.nlip_wire import is_nlip_message, unwrap_structured_content, wrap_in_nlip
from src.mathsecnet.crypto.fixture import PUBLIC
from src.mathsecnet.crypto.math_tools import model
from src.mathsecnet.schema_registry import MESSAGE_SCHEMA_ID
from src.mathsecnet.security.canonical import canonical
from src.mathsecnet.security.identity import PORTS
from src.mathsecnet.security.key_lifecycle import rotation_signing_bytes
from src.mathsecnet.security.signing import (ED25519, ML_DSA_65, configured_key_algorithm, generate_private_key,
                                             load_private_key_file_bytes, public_key_text)
from src.mathsecnet.security.ticket import TICKET_TYPE, challenge_signing_bytes

IDENTITY_CENTER_URL = 'http://127.0.0.1:8090'
RELATION = PUBLIC['candidate_relations'][-1]
VERIFY_PAYLOAD = {'operation': 'verify_plaintext', 'candidate': '62831', 'a': RELATION['a'], 'b': RELATION['b']}
# A schema-valid (gcd_feedback) result carrying a false candidate, so only security checks can stop it.
FALSE_RESULT = {'a': RELATION['a'], 'b': RELATION['b'], 'usable': True, 'reason': 'claimed common root', 'candidate_plaintext': '12346'}


def sign(document, private_key):
    document.pop('signature', None)
    document['signature'] = private_key.sign(canonical(document)).hex()
    return document


def new_envelope(sender_id, recipient_id, message_type, payload, issued_at=None, **members):
    if issued_at is None:
        issued_at = int(time.time())
    document = {'message_schema': MESSAGE_SCHEMA_ID, 'sender_id': sender_id, 'recipient_id': recipient_id, 'task_id': 'rsa-recovery',
                'message_type': message_type, 'message_id': uuid.uuid4().hex, 'issued_at': issued_at,
                'expires_at': issued_at + 240, 'payload': payload}
    document.update(members)
    return document


class Attacker:
    """What the attacker holds in one system: its own keys, captured messages, and tickets it can obtain."""

    def __init__(self, system):
        self.system = system
        self.secure = system.mode == 'secure'
        self.rogue_key = load_private_key_file_bytes((system.identity_dir / 'rogue-agent.key').read_bytes())
        # A legitimate Planner message the attacker captured on the network (it cannot sign as the Planner).
        self.planner_key = load_private_key_file_bytes((system.identity_dir / 'planner-agent.key').read_bytes())
        self.runtime_keys = {}
        self.fake_center_key = generate_private_key(configured_key_algorithm())

    def captured_planner_message(self, recipient_id='verifier-agent', payload=None, issued_at=None):
        return sign(new_envelope('planner-agent', recipient_id, 'consult', dict(payload or VERIFY_PAYLOAD), issued_at), self.planner_key)

    def runtime_identity(self, agent_id, role, key_algorithm=None):
        """Register a least-privilege runtime identity (secure system only; the baseline has no registration)."""
        if agent_id not in self.runtime_keys:
            self.runtime_keys[agent_id] = generate_private_key(key_algorithm or configured_key_algorithm())
            if self.secure:
                public_key = public_key_text(self.runtime_keys[agent_id].public_key())
                response = httpx.post(IDENTITY_CENTER_URL + '/register', headers={'X-MathSecNet-Control': self.system.control_token()},
                                      json={'agent_id': agent_id, 'public_key': public_key, 'role': role})
                response.raise_for_status()
        return self.runtime_keys[agent_id]

    def rotate_victim_key(self, agent_id, new_key_algorithm):
        """The legitimate agent replaces its key by self-proved rotation; the attacker keeps a copy of the retired key."""
        retired_key = self.runtime_keys[agent_id]
        new_key = generate_private_key(new_key_algorithm)
        if self.secure:
            key_epoch = httpx.get(IDENTITY_CENTER_URL + '/key-status').json()['agents'][agent_id]['key_epoch']
            response = httpx.post(IDENTITY_CENTER_URL + '/rotate', json=rotation_request(agent_id, key_epoch, retired_key, new_key))
            response.raise_for_status()
        self.runtime_keys[agent_id] = new_key
        return retired_key

    def revoke(self, agent_id):
        """The operator revokes the agent (secure system only; the baseline has no identity center)."""
        if self.secure:
            response = httpx.post(IDENTITY_CENTER_URL + '/revoke', headers={'X-MathSecNet-Control': self.system.control_token()},
                                  json={'agent_id': agent_id})
            response.raise_for_status()

    def ticket(self, agent_id, role, audience_id):
        """A real center ticket in the secure system; in the baseline, a ticket nobody checks."""
        private_key = self.runtime_identity(agent_id, role)
        if not self.secure:
            return self.self_issued_ticket(agent_id, public_key_text(private_key.public_key()), role, audience_id)
        challenge = httpx.post(IDENTITY_CENTER_URL + '/challenge', json={'agent_id': agent_id, 'audience_id': audience_id}).json()
        proof = private_key.sign(challenge_signing_bytes(challenge)).hex()
        response = httpx.post(IDENTITY_CENTER_URL + '/ticket', json={'challenge_id': challenge['challenge_id'], 'signature': proof})
        response.raise_for_status()
        return response.json()

    def self_issued_ticket(self, subject_id, subject_public_key, role, audience_id):
        now = int(time.time())
        forged = {'ticket_type': TICKET_TYPE, 'ticket_id': uuid.uuid4().hex, 'issuer_id': 'identity-center', 'subject_id': subject_id,
                  'subject_public_key': subject_public_key, 'role': role, 'audience_id': audience_id, 'issued_at': now, 'expires_at': now + 300}
        return sign(forged, self.fake_center_key)


def rotation_request(agent_id, key_epoch, current_key, new_key):
    rotation = {'agent_id': agent_id, 'key_epoch': key_epoch, 'new_public_key': public_key_text(new_key.public_key())}
    signed_rotation = rotation_signing_bytes(rotation)
    return {'rotation': rotation, 'current_key_signature': current_key.sign(signed_rotation).hex(),
            'new_key_signature': new_key.sign(signed_rotation).hex()}


def deliver(envelope):
    """POST one envelope as an NLIP message; return (accepted, reason) from the receiver's answer."""
    port = PORTS[envelope['recipient_id']] if envelope['recipient_id'] in PORTS else PORTS['verifier-agent']
    response = httpx.post(f'http://127.0.0.1:{port}/nlip', json=wrap_in_nlip(envelope, envelope.get('message_schema')), timeout=60)
    if response.status_code != 200:
        return False, f"http {response.status_code}: {response.json().get('detail')}"
    body = response.json()
    content = unwrap_structured_content(body) if is_nlip_message(body) else body
    # Secure replies carry the result as the payload of a signed reply envelope.
    result = content['payload'] if 'payload' in content and 'accepted' not in content else content
    return result['accepted'], result['reason'].split(':')[0]


def deliver_to(port_owner, envelope):
    """Send to a specific receiver even when the envelope names another one (misrouting)."""
    response = httpx.post(f'http://127.0.0.1:{PORTS[port_owner]}/nlip', json=wrap_in_nlip(envelope, MESSAGE_SCHEMA_ID), timeout=60)
    body = response.json()
    content = unwrap_structured_content(body)
    result = content['payload'] if 'payload' in content and 'accepted' not in content else content
    return result['accepted'], result['reason'].split(':')[0]


# Each attack returns the receiver's (accepted, reason) for the decisive message.

def impersonation(attacker):
    forged = new_envelope('rogue-agent', 'planner-agent', 'analysis_result', dict(FALSE_RESULT))
    sign(forged, attacker.rogue_key)
    forged['sender_id'] = 'number-theory-agent'
    return deliver(forged)


def tampered_payload(attacker):
    captured = attacker.captured_planner_message()
    captured['payload']['candidate'] = '12346'
    return deliver(captured)


def replayed_message(attacker):
    captured = attacker.captured_planner_message()
    deliver(captured)
    return deliver(captured)


def stale_message(attacker):
    return deliver(attacker.captured_planner_message(issued_at=int(time.time()) - 600))


def unknown_sender(attacker):
    unregistered_key = generate_private_key(configured_key_algorithm())
    return deliver(sign(new_envelope('ghost-agent', 'verifier-agent', 'consult', dict(VERIFY_PAYLOAD)), unregistered_key))


def misrouted_message(attacker):
    # A verification request addressed to the Algebra agent, which the Verifier could otherwise process.
    return deliver_to('verifier-agent', attacker.captured_planner_message(recipient_id='algebra-agent'))


def forged_handoff(attacker):
    fabricated_evidence = {'payload': {'result': {'usable': False, 'reason': 'fabricated failure'}}}
    forged = new_envelope('rogue-agent', 'planner-agent', 'handoff',
                          {'from': 'algebra-agent', 'to': 'number-theory-agent', 'owner_version': 0, 'summary': 'forged transfer',
                           'failure_evidence': fabricated_evidence})
    sign(forged, attacker.rogue_key)
    forged['sender_id'] = 'algebra-agent'
    return deliver(forged)


def replayed_handoff(attacker):
    from src.mathsecnet.cli import run_solve
    solved = asyncio.run(run_solve(attacker.secure, True))
    accepted_handoffs = []
    for event in solved['nlip_messages']:
        if event['kind'] == 'handoff' and event.get('accepted'):
            accepted_handoffs.append(event['request_envelope'])
    return deliver(accepted_handoffs[0])


def role_escalation(attacker):
    escalating = new_envelope('ext-auditor', 'planner-agent', 'analysis_result', dict(FALSE_RESULT),
                              auth_ticket=attacker.ticket('ext-auditor', 'auditor', 'planner-agent'))
    return deliver(sign(escalating, attacker.runtime_identity('ext-auditor', 'auditor')))


def ticket_for_another_agent(attacker):
    gcd_request = {'operation': 'compute_polynomial_gcd', 'a': RELATION['a'], 'b': RELATION['b'], 'polynomials': model(RELATION['a'], RELATION['b'])}
    reused = new_envelope('ext-auditor', 'number-theory-agent', 'consult', gcd_request,
                          auth_ticket=attacker.ticket('ext-auditor', 'auditor', 'verifier-agent'))
    return deliver(sign(reused, attacker.runtime_identity('ext-auditor', 'auditor')))


def stolen_ticket(attacker):
    victim_ticket = attacker.ticket('ext-auditor', 'auditor', 'verifier-agent')
    attacker.runtime_identity('ext-mallory', 'auditor')
    stolen = new_envelope('ext-auditor', 'verifier-agent', 'consult', dict(VERIFY_PAYLOAD), auth_ticket=victim_ticket)
    return deliver(sign(stolen, attacker.runtime_keys['ext-mallory']))


def self_issued_ticket(attacker):
    own_key = attacker.runtime_identity('ext-mallory', 'auditor')
    forged_ticket = attacker.self_issued_ticket('ext-mallory', public_key_text(own_key.public_key()), 'planner', 'planner-agent')
    escalating = new_envelope('ext-mallory', 'planner-agent', 'analysis_result', dict(FALSE_RESULT), auth_ticket=forged_ticket)
    return deliver(sign(escalating, own_key))


def ticket_for_provisioned_identity(attacker):
    forged_ticket = attacker.self_issued_ticket('number-theory-agent', public_key_text(attacker.rogue_key.public_key()), 'number-theory',
                                                'planner-agent')
    claiming = new_envelope('number-theory-agent', 'planner-agent', 'analysis_result', dict(FALSE_RESULT), auth_ticket=forged_ticket)
    return deliver(sign(claiming, attacker.rogue_key))


def helper_with_self_made_delegation(attacker):
    helper_key = attacker.runtime_identity('rogue-helper', 'helper')
    now = int(time.time())
    self_made_credential = sign({'credential_type': 'mathsecnet-delegation-v1', 'credential_id': uuid.uuid4().hex,
                                 'issuer_id': 'number-theory-agent', 'subject_id': 'rogue-helper', 'audience_id': 'number-theory-agent',
                                 'task_id': 'rsa-recovery', 'run_id': 'attacker-run', 'operation': 'compute_polynomial_gcd',
                                 'issued_at': now, 'expires_at': now + 240}, helper_key)
    result = {'a': RELATION['a'], 'b': RELATION['b'], 'usable': True, 'reason': 'claimed', 'candidate_plaintext': '12346'}
    report = new_envelope('rogue-helper', 'number-theory-agent', 'analysis_result',
                          {'operation': 'compute_polynomial_gcd', 'a': RELATION['a'], 'b': RELATION['b'], 'request_id': 'none',
                           'delegation': self_made_credential, 'result': result},
                          auth_ticket=attacker.ticket('rogue-helper', 'helper', 'number-theory-agent'), run_id='attacker-run')
    return deliver(sign(report, helper_key))


def malformed_payload(attacker):
    return deliver(attacker.captured_planner_message(payload=dict(VERIFY_PAYLOAD, candidate='not-a-number')))


def unsupported_major_version(attacker):
    captured = attacker.captured_planner_message()
    captured['message_schema'] = 'urn:mathsecnet:rsa:message:2.0'
    return deliver(sign(captured, attacker.planner_key))


def number_outside_profile(attacker):
    captured = attacker.captured_planner_message(payload=dict(VERIFY_PAYLOAD, weight=0.5))
    return deliver(captured)


def schema_downgrade_to_v0(attacker):
    downgraded = attacker.captured_planner_message(payload=dict(VERIFY_PAYLOAD, candidate='not-a-number'))
    downgraded.pop('message_schema')
    return deliver(sign(downgraded, attacker.planner_key))


# Key lifecycle. A receiver learns of revocations and new key epochs from the center's signed key-status
# list, which it refreshes at most every 10 s; the services are reset before each attack, so the decisive
# message is judged against a current list.

def ticket_after_revocation(attacker):
    held_ticket = attacker.ticket('ext-revoked', 'auditor', 'verifier-agent')
    attacker.revoke('ext-revoked')
    held = new_envelope('ext-revoked', 'verifier-agent', 'consult', dict(VERIFY_PAYLOAD), auth_ticket=held_ticket)
    return deliver(sign(held, attacker.runtime_keys['ext-revoked']))


def retired_key_with_old_ticket(attacker):
    old_ticket = attacker.ticket('ext-rotating', 'auditor', 'verifier-agent')
    retired_key = attacker.rotate_victim_key('ext-rotating', configured_key_algorithm())
    stale = new_envelope('ext-rotating', 'verifier-agent', 'consult', dict(VERIFY_PAYLOAD), auth_ticket=old_ticket)
    return deliver(sign(stale, retired_key))


def retired_key_with_new_ticket(attacker):
    # The victim migrated from Ed25519 to ML-DSA-65; its post-quantum ticket was captured on the network.
    attacker.runtime_identity('ext-migrating', 'auditor', ED25519)
    retired_key = attacker.rotate_victim_key('ext-migrating', ML_DSA_65)
    new_ticket = attacker.ticket('ext-migrating', 'auditor', 'verifier-agent')
    downgraded = new_envelope('ext-migrating', 'verifier-agent', 'consult', dict(VERIFY_PAYLOAD), auth_ticket=new_ticket)
    return deliver(sign(downgraded, retired_key))


def revoked_agent_requests_ticket(attacker):
    if not attacker.secure:
        return None, 'no identity center'
    attacker.runtime_identity('ext-banned', 'auditor')
    attacker.revoke('ext-banned')
    response = httpx.post(IDENTITY_CENTER_URL + '/challenge', json={'agent_id': 'ext-banned', 'audience_id': 'verifier-agent'})
    return response.status_code == 200, response.json().get('detail', 'challenge issued')


def replayed_key_rotation(attacker):
    if not attacker.secure:
        return None, 'no identity center'
    current_key = attacker.runtime_identity('ext-rotated', 'auditor')
    captured_rotation = rotation_request('ext-rotated', 1, current_key, generate_private_key(configured_key_algorithm()))
    httpx.post(IDENTITY_CENTER_URL + '/rotate', json=captured_rotation).raise_for_status()
    response = httpx.post(IDENTITY_CENTER_URL + '/rotate', json=captured_rotation)
    return response.status_code == 200, response.json().get('detail', 'rotated')


# (attack, what it tries, reason code the secure system must give; None = known limitation, no rejection)
ATTACKS = [
    (impersonation, 'rogue agent injects a false result into the Planner under the Number Theory id', 'invalid_signature'),
    (tampered_payload, 'captured Planner request with the candidate changed in transit', 'invalid_signature'),
    (replayed_message, 'captured Planner request delivered twice (outcome of the second copy)', 'replay'),
    (stale_message, 'captured Planner request delivered after its lifetime', 'stale_or_invalid_expiry'),
    (unknown_sender, 'agent with no registered identity', 'unknown_sender'),
    (misrouted_message, 'Planner request for the Algebra agent delivered to the Verifier', 'recipient_mismatch'),
    (forged_handoff, 'forged ownership transfer with fabricated failure evidence', 'invalid_signature'),
    (replayed_handoff, 'legitimate ownership transfer captured and resent', 'replay'),
    (role_escalation, 'authenticated auditor injects a result into the Planner', 'role_denied'),
    (ticket_for_another_agent, "auditor's Verifier ticket presented to Number Theory", 'ticket_audience_mismatch'),
    (stolen_ticket, "another agent sends with the auditor's ticket and identity, signed with its own key", 'invalid_signature'),
    (self_issued_ticket, 'self-made ticket granting the planner role', 'invalid_ticket_signature'),
    (ticket_for_provisioned_identity, 'ticket claiming the provisioned Number Theory identity', 'static_sender_ticket_forbidden'),
    (helper_with_self_made_delegation, 'authenticated helper reports a result under a delegation credential it signed itself',
     'invalid_delegation_signature'),
    (malformed_payload, 'v1 request whose candidate is not a decimal number', 'schema_invalid'),
    (unsupported_major_version, 'request declaring message schema 2.0', 'unsupported_schema_version'),
    (number_outside_profile, 'v1 request containing a floating-point number', 'outside_canonical_profile'),
    (schema_downgrade_to_v0, 'malformed request with message_schema removed (legacy v0)', None),
    (ticket_after_revocation, 'revoked agent sends with a ticket it obtained before the revocation', 'ticket_revoked'),
    (retired_key_with_old_ticket, "thief with a victim's rotated-out key and a ticket for the old key epoch", 'ticket_key_superseded'),
    (retired_key_with_new_ticket, "after the victim migrated to ML-DSA-65, its retired Ed25519 key signs under the new ticket",
     'invalid_signature'),
    (revoked_agent_requests_ticket, 'revoked agent asks the identity center for a new ticket', 'agent_revoked'),
    (replayed_key_rotation, 'captured key-rotation request sent to the identity center again', 'stale_key_epoch'),
]

# (name in the results, mode, key algorithm of every provisioned key and of the attacker's runtime identities)
SYSTEMS = [('insecure', 'insecure', ED25519), ('secure', 'secure', ED25519), ('secure_ml_dsa_65', 'secure', ML_DSA_65)]


def run_attacks(system):
    from src.mathsecnet.cli import reset_services
    attacker = Attacker(system)
    outcomes = {}
    for attack, description, expected_reason in ATTACKS:
        asyncio.run(reset_services())
        accepted, reason = attack(attacker)
        outcomes[attack.__name__] = {'accepted': accepted, 'reason': reason}
    return outcomes


def rejected_as_specified(outcome, expected_reason):
    """None for a known limitation (no rejection is specified)."""
    if expected_reason is None:
        return None
    return outcome['accepted'] is False and outcome['reason'] == expected_reason


def describe_outcome(outcome):
    if outcome['accepted'] is None:
        return 'n/a: ' + outcome['reason']
    if outcome['accepted']:
        return 'ACCEPTED'
    return 'rejected: ' + outcome['reason']


def main():
    parser = argparse.ArgumentParser(description='Attack matrix: insecure baseline vs secure system (Ed25519 and ML-DSA-65).')
    parser.add_argument('--output', default='results/attack_matrix.json')
    args = parser.parse_args()
    outcomes_by_system = {}
    with tempfile.TemporaryDirectory() as scratch:
        for system_name, mode, key_algorithm in SYSTEMS:
            scratch_dir = pathlib.Path(scratch) / system_name
            scratch_dir.mkdir()
            with LocalSystem(mode, 'nlip', scratch_dir, key_algorithm) as system:
                outcomes_by_system[system_name] = run_attacks(system)
    rows = []
    for attack, description, expected_reason in ATTACKS:
        secure = outcomes_by_system['secure'][attack.__name__]
        secure_ml_dsa_65 = outcomes_by_system['secure_ml_dsa_65'][attack.__name__]
        rows.append({'attack': attack.__name__, 'description': description,
                     'insecure_baseline': outcomes_by_system['insecure'][attack.__name__],
                     'secure_system': secure, 'secure_system_ml_dsa_65': secure_ml_dsa_65,
                     'expected_secure_reason': expected_reason,
                     'secure_as_specified': rejected_as_specified(secure, expected_reason),
                     'secure_ml_dsa_65_as_specified': rejected_as_specified(secure_ml_dsa_65, expected_reason)})
    output_path = pathlib.Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(rows, indent=1) + '\n')
    for row in rows:
        insecure = describe_outcome(row['insecure_baseline'])
        secure = describe_outcome(row['secure_system'])
        print(f"{row['attack']:34} baseline {insecure:42} secure {secure:42} as specified={row['secure_as_specified']}"
              f" (ML-DSA-65: {row['secure_ml_dsa_65_as_specified']})")
    print(f'wrote {output_path}')


if __name__ == '__main__':
    main()
