"""Operator tool: let a new agent join a running MathSecNet; the agents already running need no restart.

The joining agent generates a fresh key in its own process (the private key never leaves it; the algorithm
is MATHSECNET_KEY_ALGORITHM, default ed25519, or ml-dsa-65 for post-quantum signatures),
the operator registers its public key, role and port at the identity center with the control token, and
the agent then serves on that port. Other agents find it through the identity center's directory and
authenticate it from identity-center tickets, so nothing about it had to be known when they started.
Joining again with the same id recovers the identity: it replaces key and port, lifts a revocation and starts
a new key epoch (see manage_identity.py for rotation and revocation). Needs the secure deployment (identity center).

  python -m src.mathsecnet.join_agent --agent helper-agent --role helper --port 8104
"""
import argparse
import os

import httpx
import uvicorn

from .communication.nlip_server import app_for
from .security.identity import IDENTITY_CENTER_PORT, identity_root
from .security.signing import configured_key_algorithm, generate_private_key, private_key_file_bytes, public_key_text


def generate_own_key(agent_id):
    """Create a fresh signing key in this agent's own key file, replacing the key of any earlier join."""
    key_path = identity_root() / (agent_id + '.key')
    private_key = generate_private_key(configured_key_algorithm())
    key_path.write_bytes(private_key_file_bytes(private_key))
    key_path.chmod(0o600)
    return private_key, key_path


def register_as_operator(agent_id, public_key, role, port, control_token):
    response = httpx.post(f'http://127.0.0.1:{IDENTITY_CENTER_PORT}/register',
                          headers={'X-MathSecNet-Control': control_token},
                          json={'agent_id': agent_id, 'public_key': public_key, 'role': role, 'port': port})
    response.raise_for_status()
    return response.json()


def main():
    parser = argparse.ArgumentParser(description='Join a new agent to a running secure MathSecNet.')
    parser.add_argument('--agent', required=True, help='id of the new agent; must not be a provisioned agent id')
    parser.add_argument('--role', required=True, help='role the operator registers for the agent, e.g. helper')
    parser.add_argument('--port', type=int, required=True, help='port on 127.0.0.1 where the agent receives messages')
    args = parser.parse_args()
    control_token = (identity_root() / 'control_token').read_text().strip()
    private_key, key_path = generate_own_key(args.agent)
    # From here this process owns the new identity, as a launched static service owns its provisioned key.
    os.environ.update(MATHSECNET_AGENT_ID=args.agent, MATHSECNET_AGENT_KEY_PATH=str(key_path), MATHSECNET_CONTROL_TOKEN=control_token)
    public_key = public_key_text(private_key.public_key())
    registration = register_as_operator(args.agent, public_key, args.role, args.port, control_token)
    print(f'{args.agent} joined at runtime as {args.role} on port {args.port}; '
          f'{configured_key_algorithm()} key, key epoch {registration["key_epoch"]}', flush=True)
    uvicorn.run(app_for(args.agent, True, dynamic_role=args.role), host='127.0.0.1', port=args.port, log_level='warning')


if __name__ == '__main__':
    main()
