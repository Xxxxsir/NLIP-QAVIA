"""Key lifecycle against a running secure deployment: join, migrate to post-quantum, revoke, recover.

One runtime auditor identity lives through every lifecycle step while the agents keep running. Each
step sends one Verifier consult and prints the receiver's verdict. A thief keeps copies of the keys
and tickets the auditor retires and tries them after each change. This process plays the auditor
(its key file is in MATHSECNET_IDENTITY_DIR), the operator (control token) and the thief.

  terminal 1: MATHSECNET_OFFLINE=1 python -m src.mathsecnet.launch_agents --mode secure
  terminal 2: python -m scripts.lifecycle_demo
"""
import argparse
import asyncio
import json
import os
import pathlib
import time

import httpx

from src.mathsecnet.communication.nlip_client import make_envelope, send, send_raw
from src.mathsecnet.communication.nlip_wire import nlip_wire_enabled
from src.mathsecnet.join_agent import register_as_operator
from src.mathsecnet.manage_identity import revoke_as_operator, rotate_own_key
from src.mathsecnet.schema_registry import MESSAGE_SCHEMA_ID
from src.mathsecnet.security.canonical import canonical
from src.mathsecnet.security.identity import identity_root, load_own_key
from src.mathsecnet.security.key_lifecycle import KEY_STATUS_REFRESH_SECONDS
from src.mathsecnet.security.signing import ED25519, ML_DSA_65, generate_private_key, private_key_file_bytes, public_key_text

AUDITOR_ID = 'ext-lifecycle-auditor'
VERIFY_PAYLOAD = {'operation': 'verify_plaintext', 'candidate': '62831', 'a': 2, 'b': 3}


def write_new_auditor_key(key_algorithm):
    """The auditor's own key file, as join_agent would write it."""
    private_key = generate_private_key(key_algorithm)
    key_path = identity_root() / (AUDITOR_ID + '.key')
    key_path.write_bytes(private_key_file_bytes(private_key))
    key_path.chmod(0o600)
    return private_key


async def auditor_consults():
    """The auditor sends normally: a fresh ticket from the identity center, signed with its current key."""
    try:
        reply = await send(AUDITOR_ID, 'verifier-agent', 'consult', dict(VERIFY_PAYLOAD), True)
    except httpx.HTTPStatusError as refused:
        return {'accepted': False, 'reason': 'identity center: ' + refused.response.json()['detail']}
    request = reply['_exchange']['request_envelope']
    return {'accepted': reply['accepted'], 'reason': reply['reason'], 'ticket': request['auth_ticket'],
            'signature_bytes': len(request['signature']) // 2}


async def send_signed_by(private_key, ticket):
    """A message carrying `ticket` and signed with `private_key`, whoever holds them."""
    fields = {'auth_ticket': ticket}
    if nlip_wire_enabled():
        fields['message_schema'] = MESSAGE_SCHEMA_ID
    envelope = make_envelope(AUDITOR_ID, 'verifier-agent', 'consult', dict(VERIFY_PAYLOAD), False, **fields)
    envelope['signature'] = private_key.sign(canonical(envelope)).hex()
    reply = await send_raw(envelope, secure=True)
    return {'accepted': reply['accepted'], 'reason': reply['reason']}


def wait_for_receivers_to_refresh():
    print(f'   (receivers refresh the signed key-status list at most every {KEY_STATUS_REFRESH_SECONDS} s; waiting)', flush=True)
    time.sleep(KEY_STATUS_REFRESH_SECONDS + 1)


async def run_lifecycle(control_token):
    steps = []

    def record(step, actor, expected, outcome):
        ticket = outcome.pop('ticket', None)
        if ticket is not None:
            outcome['key_epoch'] = ticket['key_epoch']
            outcome['key_algorithm'] = ML_DSA_65 if ticket['subject_public_key'].startswith(ML_DSA_65) else ED25519
        outcome.update(step=step, actor=actor, expected=expected,
                       as_expected=outcome['reason'].split(':')[0] == expected.split(':')[0])
        steps.append(outcome)
        verdict = 'accepted' if outcome['accepted'] else 'rejected'
        details = ''
        if 'key_epoch' in outcome:
            details = f" (key epoch {outcome['key_epoch']}, {outcome['key_algorithm']}, {outcome['signature_bytes']}-byte signature)"
        print(f"{len(steps)}. {step:58} {verdict}: {outcome['reason']}{details}", flush=True)

    os.environ.update(MATHSECNET_AGENT_ID=AUDITOR_ID, MATHSECNET_AGENT_KEY_PATH=str(identity_root() / (AUDITOR_ID + '.key')))
    first_key = write_new_auditor_key(ED25519)
    register_as_operator(AUDITOR_ID, public_key_text(first_key.public_key()), 'auditor', None, control_token)
    first = await auditor_consults()
    first_ticket = dict(first['ticket'])
    record('auditor joins with an Ed25519 key', 'auditor', 'authenticated', first)

    rotate_own_key(AUDITOR_ID, ML_DSA_65)
    migrated = await auditor_consults()
    migrated_ticket = dict(migrated['ticket'])
    record('auditor rotates to ML-DSA-65; no agent restarts', 'auditor', 'authenticated', migrated)
    record('thief: retired Ed25519 key under the new ticket', 'thief', 'invalid_signature',
           await send_signed_by(first_key, migrated_ticket))
    wait_for_receivers_to_refresh()
    record('thief: retired Ed25519 key with its old ticket', 'thief', 'ticket_key_superseded',
           await send_signed_by(first_key, first_ticket))

    revoke_as_operator(AUDITOR_ID, control_token)
    record('operator revokes the auditor; it asks for a ticket', 'auditor', 'identity center: agent_revoked', await auditor_consults())
    wait_for_receivers_to_refresh()
    record('revoked auditor sends with a ticket it still holds', 'auditor', 'ticket_revoked',
           await send_signed_by(load_own_key(AUDITOR_ID), migrated_ticket))

    recovered_key = write_new_auditor_key(ML_DSA_65)
    register_as_operator(AUDITOR_ID, public_key_text(recovered_key.public_key()), 'auditor', None, control_token)
    record('operator recovers the auditor with a new ML-DSA-65 key', 'auditor', 'authenticated', await auditor_consults())
    return steps


def main():
    parser = argparse.ArgumentParser(description='Key lifecycle demo against running secure services.')
    parser.add_argument('--output', default='output/lifecycle_demo.json')
    args = parser.parse_args()
    control_token = (identity_root() / 'control_token').read_text().strip()
    steps = asyncio.run(run_lifecycle(control_token))
    output_path = pathlib.Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(steps, indent=1) + '\n')
    if not all(step['as_expected'] for step in steps):
        raise SystemExit('a lifecycle step did not end as expected; see ' + str(output_path))
    print(f'every lifecycle step ended as expected; wrote {output_path}')


if __name__ == '__main__':
    main()
