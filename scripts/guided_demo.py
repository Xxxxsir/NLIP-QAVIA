"""Guided terminal demo of NLIP-QAVIA, for reviewers and the video. Run it with ./demo.sh.

Part 1  attacks against the baseline (it trusts the sender_id it is told) succeed.
Part 2  the same attacks against NLIP-QAVIA are rejected, each with its reason code.
Part 3  a runtime agent joins step by step: key pair, registration, challenge, proof, ticket,
        offline ticket check, authenticated request, and a signed reply bound to that request.
Part 4  key lifecycle of a runtime agent: post-quantum migration, revocation, recovery.

Offline (no language model, no API key), all traffic on 127.0.0.1, NLIP wire. Keys live in a temporary
directory, never in runtime/. Needs ports 8090 and 8100-8104 free. The attacks come from
scripts/attack_matrix.py and the lifecycle from scripts/lifecycle_demo.py, so the demo shows what the
evaluation measures. Exits non-zero if any outcome differs from the expected one.
"""
import asyncio
import os
import pathlib
import sys
import tempfile
import time

import httpx

from scripts.attack_matrix import (ATTACKS, IDENTITY_CENTER_URL, VERIFY_PAYLOAD, Attacker, forged_handoff, impersonation,
                                   new_envelope, replayed_message, role_escalation, self_issued_ticket, sign, stale_message,
                                   stolen_ticket, tampered_payload, ticket_for_another_agent, unknown_sender)
from scripts.bench import HELPER_PORT, IDENTITY_CENTER_PORT, SERVICE_PORTS, LocalSystem
from scripts.lifecycle_demo import run_lifecycle
from src.mathsecnet.cli import reset_services
from src.mathsecnet.communication.nlip_client import send_raw
from src.mathsecnet.security.canonical import digest
from src.mathsecnet.security.identity import identity_center_public_key
from src.mathsecnet.security.signing import ED25519, generate_private_key, public_key_text
from src.mathsecnet.security.ticket import challenge_signing_bytes, validate_ticket

# (name used in the paper's Table 1, attack from the attack matrix)
DEMO_ATTACKS = [
    ('Impersonation', impersonation),
    ('Tampering', tampered_payload),
    ('Replay', replayed_message),
    ('Expired message', stale_message),
    ('Unknown sender', unknown_sender),
    ('Forged handoff', forged_handoff),
    ('Ticket forwarding', ticket_for_another_agent),
    ('Stolen ticket', stolen_ticket),
    ('Forged ticket', self_issued_ticket),
    ('Role escalation', role_escalation),
]
DESCRIPTION_OF_ATTACK = {attack: description for attack, description, _ in ATTACKS}
EXPECTED_REASON_OF_ATTACK = {attack: expected_reason for attack, _, expected_reason in ATTACKS}
JOINING_AGENT_ID = 'ext-demo-auditor'

USE_COLOR = sys.stdout.isatty() and 'NO_COLOR' not in os.environ


def paint(text, ansi_code):
    return f'\033[{ansi_code}m{text}\033[0m' if USE_COLOR else text


def red(text):
    return paint(text, '1;31')


def green(text):
    return paint(text, '1;32')


def bold(text):
    return paint(text, '1')


def dim(text):
    return paint(text, '2')


def part_header(title, explanation):
    print('\n' + bold('=' * 78))
    print(bold(title))
    print(dim(explanation))
    print(bold('=' * 78), flush=True)


def shorten(hex_or_key_text, keep=24):
    return hex_or_key_text if len(hex_or_key_text) <= keep else hex_or_key_text[:keep] + f'... ({len(hex_or_key_text)} chars)'


def require_free_ports():
    for port in SERVICE_PORTS + [IDENTITY_CENTER_PORT, HELPER_PORT]:
        try:
            httpx.get(f'http://127.0.0.1:{port}/health', timeout=0.5)
        except httpx.TransportError:
            continue
        raise SystemExit(f'port {port} is already serving: stop the running agent services first')


def run_demo_attacks(system):
    """Each attack against freshly reset services; returns {attack name: (accepted, reason)}."""
    attacker = Attacker(system)
    outcome_of_attack = {}
    for number, (name, attack) in enumerate(DEMO_ATTACKS, start=1):
        asyncio.run(reset_services())
        outcome_of_attack[name] = attack(attacker)
        print(f'\n {number:2}. {bold(name)}')
        print(f'     attacker: {DESCRIPTION_OF_ATTACK[attack]}')
        accepted, reason = outcome_of_attack[name]
        if system.mode == 'insecure':
            print('     receiver: ' + (red('ACCEPTED') + '  -> the attack succeeded' if accepted else f'rejected ({reason})'))
        else:
            expected_reason = EXPECTED_REASON_OF_ATTACK[attack]
            verdict = green(f'REJECTED  {reason}') if not accepted else red('ACCEPTED')
            check = green('as specified') if not accepted and reason == expected_reason else red(f'UNEXPECTED (spec: {expected_reason})')
            print(f'     receiver: {verdict}  -> {check}', flush=True)
    return outcome_of_attack


def step(number, text):
    print(f'\n {bold(f"Step {number}.")} {text}', flush=True)


def show_runtime_join(system):
    """A new agent joins the running deployment; nothing about it was known when the agents started."""
    step(1, 'The new agent creates its own key pair. Its private key never leaves its process.')
    private_key = generate_private_key(ED25519)
    public_key = public_key_text(private_key.public_key())
    print(f'     agent id {JOINING_AGENT_ID}, Ed25519 public key {shorten(public_key)}')

    step(2, 'The operator registers the public key and the role "auditor" at the identity center.')
    registration = httpx.post(IDENTITY_CENTER_URL + '/register', headers={'X-MathSecNet-Control': system.control_token()},
                              json={'agent_id': JOINING_AGENT_ID, 'public_key': public_key, 'role': 'auditor'})
    registration.raise_for_status()
    registration = registration.json()
    print(f"     identity center: registered {registration['registered']} as {registration['role']}, key epoch {registration['key_epoch']}")

    step(3, 'To talk to the Verifier, the agent asks for a one-time challenge bound to itself and the Verifier.')
    challenge = httpx.post(IDENTITY_CENTER_URL + '/challenge', json={'agent_id': JOINING_AGENT_ID, 'audience_id': 'verifier-agent'})
    challenge.raise_for_status()
    challenge = challenge.json()
    print(f"     challenge {shorten(challenge['challenge_id'], 12)}  for {challenge['agent_id']} -> {challenge['audience_id']},"
          f" valid {challenge['expires_at'] - challenge['issued_at']} s")

    step(4, 'The agent signs the challenge with its private key (proof of possession, domain-separated).')
    proof = private_key.sign(challenge_signing_bytes(challenge)).hex()
    print(f'     proof signature {shorten(proof)}')

    step(5, 'The center verifies the proof with the registered key and returns a ticket it signs.')
    ticket = httpx.post(IDENTITY_CENTER_URL + '/ticket', json={'challenge_id': challenge['challenge_id'], 'signature': proof})
    ticket.raise_for_status()
    ticket = ticket.json()
    for field in ('subject_id', 'role', 'audience_id', 'key_epoch'):
        print(f'     {field:20} {ticket[field]}')
    print(f"     {'subject_public_key':20} {shorten(ticket['subject_public_key'])}")
    print(f"     {'lifetime':20} {ticket['expires_at'] - ticket['issued_at']} s")
    print(f"     {'center signature':20} {shorten(ticket['signature'])}")

    step(6, "Any receiver checks the ticket offline with the center's public key; it does not call the center.")
    ticket_ok, ticket_reason = validate_ticket(ticket, {'sender_id': JOINING_AGENT_ID, 'recipient_id': 'verifier-agent'},
                                               identity_center_public_key(), int(time.time()))
    print('     ticket check: ' + (green(ticket_reason) if ticket_ok else red(ticket_reason)))

    step(7, 'The agent signs a request that carries the ticket and sends it to the Verifier.')
    request = sign(new_envelope(JOINING_AGENT_ID, 'verifier-agent', 'consult', dict(VERIFY_PAYLOAD), auth_ticket=ticket), private_key)
    print(f"     request {shorten(request['message_id'], 12)}, signature {shorten(request['signature'])}")
    reply = asyncio.run(send_raw(request, secure=True))
    print(dim('     Verifier checks, in order: recipient, canonical profile, ticket (center signature, lifetime,'))
    print(dim("     audience, subject, key status), envelope signature with the ticket's key, replay, freshness, schema"))
    print('     Verifier: ' + (green(f"ACCEPTED  {reply['reason']}") if reply['accepted'] else red(f"REJECTED  {reply['reason']}")))

    step(8, "The Verifier's reply is signed and bound to this exact request (checked with the Verifier's pinned key).")
    response_envelope = reply['_exchange']['response_envelope']
    print(f"     in_reply_to    {response_envelope['in_reply_to'][:12]}...  = request message_id")
    print(f"     request_digest {response_envelope['request_digest'][:12]}...  = SHA-256 of the request ({digest(request)[:12]}...)")
    return ticket_ok and reply['accepted']


def print_summary(baseline_outcomes, nlip_qavia_outcomes, join_ok, lifecycle_ok):
    part_header('Summary', 'The same attacks against both systems.')
    print(f"\n {'Attack':20} {'Baseline':20} NLIP-QAVIA")
    for name, attack in DEMO_ATTACKS:
        baseline_accepted, baseline_reason = baseline_outcomes[name]
        accepted, reason = nlip_qavia_outcomes[name]
        baseline_cell = red(f'{"ACCEPTED":20}') if baseline_accepted else f'{"rejected":20}'
        nlip_qavia_cell = red('ACCEPTED') if accepted else green(f'rejected: {reason}')
        print(f' {name:20} {baseline_cell} {nlip_qavia_cell}')
    print(f"\n Runtime join (registration, challenge, ticket, request): {green('passed') if join_ok else red('FAILED')}")
    print(f" Key lifecycle (rotation, migration, revocation, recovery): {green('passed') if lifecycle_ok else red('FAILED')}")


def main():
    require_free_ports()
    print(bold('NLIP-QAVIA guided demo') + dim('  (offline: no language model, no API key; everything on 127.0.0.1)'))
    with tempfile.TemporaryDirectory() as scratch:
        part_header('Part 1/4  Baseline: the receiver trusts the sender_id written in the message',
                    'Starting the four agents without NLIP-QAVIA, then attacking them.')
        (pathlib.Path(scratch) / 'baseline').mkdir()
        with LocalSystem('insecure', 'nlip', pathlib.Path(scratch) / 'baseline') as baseline:
            baseline_outcomes = run_demo_attacks(baseline)

        part_header('Part 2/4  NLIP-QAVIA: the same attacks',
                    'Starting the agents with NLIP-QAVIA and the identity center; every message must be signed.')
        (pathlib.Path(scratch) / 'nlip-qavia').mkdir()
        with LocalSystem('secure', 'nlip', pathlib.Path(scratch) / 'nlip-qavia') as nlip_qavia:
            nlip_qavia_outcomes = run_demo_attacks(nlip_qavia)

            part_header('Part 3/4  A new agent joins at runtime',
                        'No agent restarts and none was configured for it: the identity center vouches for its key.')
            join_ok = show_runtime_join(nlip_qavia)

            part_header('Part 4/4  Key lifecycle of a runtime agent',
                        'One auditor rotates to post-quantum ML-DSA-65, is revoked and recovered. A thief keeps\n'
                        'the keys and tickets it retires and tries them after each change.')
            lifecycle_steps = asyncio.run(run_lifecycle(nlip_qavia.control_token()))
            lifecycle_ok = all(lifecycle_step['as_expected'] for lifecycle_step in lifecycle_steps)

    print_summary(baseline_outcomes, nlip_qavia_outcomes, join_ok, lifecycle_ok)
    every_attack_as_expected = all(baseline_outcomes[name][0] for name, _ in DEMO_ATTACKS) and all(
        nlip_qavia_outcomes[name] == (False, EXPECTED_REASON_OF_ATTACK[attack]) for name, attack in DEMO_ATTACKS)
    if not (every_attack_as_expected and join_ok and lifecycle_ok):
        raise SystemExit(red('\nDemo FAILED: an outcome differs from the expected one.'))
    print(green('\nDemo passed.'))


if __name__ == '__main__':
    main()
