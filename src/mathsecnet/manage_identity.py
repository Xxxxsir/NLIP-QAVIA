"""Key lifecycle of a runtime-joined identity; no running agent restarts (see security/key_lifecycle.py).

  rotate  Run as the agent itself, since it needs the agent's key file. The current key authorizes a fresh
          key, which may use another algorithm: this is how an agent migrates to post-quantum ML-DSA-65 and
          keeps its agent id. A running agent signs with the new key from its next message on, because it
          reads its key file for every signature. Tickets for the old key epoch are retired.
  revoke  Operator only (control token). The agent gets no more tickets, and receivers refuse the tickets it
          already holds once they refresh the center's key-status list. Joining again with join_agent (a new
          key) recovers the identity under the same id.

  python -m src.mathsecnet.manage_identity rotate --agent helper-agent --key-algorithm ml-dsa-65
  python -m src.mathsecnet.manage_identity revoke --agent helper-agent
"""
import argparse
import os

import httpx

from .security.identity import IDENTITY_CENTER_PORT, identity_root
from .security.key_lifecycle import rotation_signing_bytes
from .security.signing import (KEY_ALGORITHMS, configured_key_algorithm, generate_private_key,
                               load_private_key_file_bytes, private_key_file_bytes, public_key_text)

CENTER_URL = f'http://127.0.0.1:{IDENTITY_CENTER_PORT}'


def rotate_own_key(agent_id, new_key_algorithm):
    """Replace the agent's key at the identity center, then in its key file; return the new key epoch."""
    key_path = identity_root() / (agent_id + '.key')
    current_private_key = load_private_key_file_bytes(key_path.read_bytes())
    agent_statuses = httpx.get(CENTER_URL + '/key-status').json()['agents']
    if agent_id not in agent_statuses:
        raise SystemExit(f'{agent_id} is not registered at the identity center')
    new_private_key = generate_private_key(new_key_algorithm)
    rotation = {
        'agent_id': agent_id,
        'key_epoch': agent_statuses[agent_id]['key_epoch'],
        'new_public_key': public_key_text(new_private_key.public_key()),
    }
    signed_rotation = rotation_signing_bytes(rotation)
    response = httpx.post(CENTER_URL + '/rotate', json={
        'rotation': rotation,
        'current_key_signature': current_private_key.sign(signed_rotation).hex(),
        'new_key_signature': new_private_key.sign(signed_rotation).hex(),
    })
    response.raise_for_status()
    # Replace the key file only once the center accepted the new key, and in one step.
    new_key_path = key_path.with_name(key_path.name + '.new')
    new_key_path.write_bytes(private_key_file_bytes(new_private_key))
    new_key_path.chmod(0o600)
    os.replace(new_key_path, key_path)
    return response.json()['key_epoch']


def revoke_as_operator(agent_id, control_token):
    response = httpx.post(CENTER_URL + '/revoke', headers={'X-MathSecNet-Control': control_token},
                          json={'agent_id': agent_id})
    response.raise_for_status()


def main():
    parser = argparse.ArgumentParser(description='Rotate or revoke the key of a runtime-joined agent.')
    commands = parser.add_subparsers(dest='command', required=True)
    rotate_parser = commands.add_parser('rotate', help='the agent replaces its own key')
    rotate_parser.add_argument('--agent', required=True)
    rotate_parser.add_argument('--key-algorithm', choices=KEY_ALGORITHMS, default=None,
                               help='algorithm of the new key (default: MATHSECNET_KEY_ALGORITHM, else ed25519)')
    revoke_parser = commands.add_parser('revoke', help='the operator revokes an agent')
    revoke_parser.add_argument('--agent', required=True)
    args = parser.parse_args()
    if args.command == 'rotate':
        new_key_algorithm = args.key_algorithm or configured_key_algorithm()
        key_epoch = rotate_own_key(args.agent, new_key_algorithm)
        print(f'{args.agent} now signs with a new {new_key_algorithm} key; key epoch {key_epoch}', flush=True)
    else:
        control_token = (identity_root() / 'control_token').read_text().strip()
        revoke_as_operator(args.agent, control_token)
        print(f'{args.agent} revoked; join it again with a new key to recover it', flush=True)


if __name__ == '__main__':
    main()
