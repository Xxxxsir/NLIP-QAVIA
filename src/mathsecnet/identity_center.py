"""Trusted identity center: admin registration, challenge-response service-ticket issuance, and the
key lifecycle of runtime identities (self-proved rotation, revocation, recovery; see security/key_lifecycle.py).

Runs as its own process (launch_agents starts it in secure mode). Receivers verify tickets offline with
the pre-configured center public key (identity_center.pub); they contact the center only to refresh its
signed key-status list, which tells them which key epochs are retired or revoked.
"""
import hmac
import os
import time
import uuid

import uvicorn
from cryptography.exceptions import InvalidSignature
from fastapi import FastAPI, HTTPException, Request

from .security.identity import AGENTS, IDENTITY_CENTER_ID, IDENTITY_CENTER_PORT, load_own_key
from .security.key_lifecycle import issue_key_status, rotation_signing_bytes
from .security.policy import RUNTIME_ONLY_ROLES
from .security.signing import UnsupportedKeyAlgorithm, load_public_key
from .security.ticket import CHALLENGE_TYPE, challenge_signing_bytes, issue_ticket

CHALLENGE_LIFETIME = 60
KNOWN_ROLES = set(AGENTS.values()) | RUNTIME_ONLY_ROLES


def require_control_token(request):
    control_token = os.getenv('MATHSECNET_CONTROL_TOKEN', 'disabled')
    if not hmac.compare_digest(request.headers.get('X-MathSecNet-Control', ''), control_token):
        raise HTTPException(403, 'control token required')


def load_registered_public_key(public_key_text):
    try:
        return load_public_key(public_key_text)
    except UnsupportedKeyAlgorithm:
        raise HTTPException(400, 'unsupported_key_algorithm')
    except ValueError:
        raise HTTPException(400, 'invalid_public_key')


def app_for_identity_center():
    app = FastAPI(title='MathSecNet identity center')
    center_private_key = load_own_key(IDENTITY_CENTER_ID)
    # agent_id -> {'public_key': key text, 'role': role, 'port': int or None, 'key_epoch': int, 'revoked': bool}
    registered_agents = {}
    pending_challenges = {}  # challenge_id -> challenge awaiting a signed proof
    # Grows with every key change or revocation, so receivers can refuse an older key-status list.
    key_status_version = {'serial': 0}

    def registration_of_active_agent(agent_id):
        registration = registered_agents.get(agent_id)
        if registration is None:
            raise HTTPException(403, 'agent_not_registered')
        if registration['revoked']:
            raise HTTPException(403, 'agent_revoked')
        return registration

    @app.post('/register')
    async def register_agent(request: Request):
        """Admin-only. Registering a known agent id again is a recovery: it installs a new key and port, lifts
        a revocation, and starts a new key epoch, so tickets issued for the earlier keys stop being accepted.

        The optional port is where the agent receives NLIP messages on 127.0.0.1; agents that only send omit it.
        """
        require_control_token(request)
        registration = await request.json()
        agent_id = registration['agent_id']
        if agent_id in AGENTS or agent_id == IDENTITY_CENTER_ID:
            raise HTTPException(400, 'reserved_agent_id')
        if registration['role'] not in KNOWN_ROLES:
            raise HTTPException(400, 'unknown_role')
        load_registered_public_key(registration['public_key'])
        port = registration.get('port')
        port_is_valid = type(port) is int and 1 <= port <= 65535
        if port is not None and not port_is_valid:
            raise HTTPException(400, 'invalid_port')
        previous_registration = registered_agents.get(agent_id)
        key_epoch = 1
        if previous_registration is not None:
            key_epoch = previous_registration['key_epoch'] + 1
        registered_agents[agent_id] = {'public_key': registration['public_key'], 'role': registration['role'],
                                       'port': port, 'key_epoch': key_epoch, 'revoked': False}
        key_status_version['serial'] += 1
        return {'registered': agent_id, 'role': registration['role'], 'port': port, 'key_epoch': key_epoch}

    @app.post('/rotate')
    async def rotate_agent_key(request: Request):
        """The agent replaces its own key, with no operator: its current key authorizes the new key and the
        new key proves its possession, both by signing the same rotation document. The agent id and role stay;
        the key epoch grows by one, which retires every ticket issued for the old key."""
        rotation_request = await request.json()
        rotation = rotation_request['rotation']  # {'agent_id', 'key_epoch', 'new_public_key'}
        registration = registration_of_active_agent(rotation['agent_id'])
        # Naming the current epoch also makes an already applied rotation request useless to replay.
        if rotation['key_epoch'] != registration['key_epoch']:
            raise HTTPException(400, 'stale_key_epoch')
        new_public_key = load_registered_public_key(rotation['new_public_key'])
        current_public_key = load_public_key(registration['public_key'])
        signed_rotation = rotation_signing_bytes(rotation)
        try:
            current_public_key.verify(bytes.fromhex(rotation_request['current_key_signature']), signed_rotation)
            new_public_key.verify(bytes.fromhex(rotation_request['new_key_signature']), signed_rotation)
        except (TypeError, ValueError, InvalidSignature):
            raise HTTPException(403, 'invalid_rotation_proof')
        registration['public_key'] = rotation['new_public_key']
        registration['key_epoch'] += 1
        key_status_version['serial'] += 1
        return {'rotated': rotation['agent_id'], 'key_epoch': registration['key_epoch']}

    @app.post('/revoke')
    async def revoke_agent(request: Request):
        """Admin-only. The agent gets no more challenges or tickets, and the key-status list marks it revoked,
        so receivers also refuse the tickets it already holds. Registering it again recovers the identity."""
        require_control_token(request)
        agent_id = (await request.json())['agent_id']
        registration = registered_agents.get(agent_id)
        if registration is None:
            raise HTTPException(404, 'agent_not_registered')
        registration['revoked'] = True
        key_status_version['serial'] += 1
        return {'revoked': agent_id, 'key_epoch': registration['key_epoch']}

    @app.get('/key-status')
    async def publish_key_status():
        """Signed current key epoch and revocation flag of every runtime agent; anyone may fetch or relay it."""
        agent_statuses = {}
        for agent_id, registration in registered_agents.items():
            agent_statuses[agent_id] = {'key_epoch': registration['key_epoch'], 'revoked': registration['revoked']}
        return issue_key_status(center_private_key, agent_statuses, key_status_version['serial'], int(time.time()))

    @app.get('/directory/{agent_id}')
    async def look_up_agent_port(agent_id: str):
        """Where a runtime-registered agent receives messages. This answer grants no trust: a misdirected
        request can only fail, because the reply must still carry a ticket for agent_id."""
        registration = registered_agents.get(agent_id)
        if registration is None or registration['port'] is None or registration['revoked']:
            raise HTTPException(404, 'agent_not_reachable')
        return {'agent_id': agent_id, 'port': registration['port']}

    @app.post('/challenge')
    async def create_challenge(request: Request):
        """One-time challenge bound to the applicant and the receiving agent it wants a ticket for."""
        challenge_request = await request.json()
        agent_id = challenge_request['agent_id']
        audience_id = challenge_request['audience_id']
        registration_of_active_agent(agent_id)
        audience_is_known = audience_id in AGENTS or audience_id in registered_agents
        if not audience_is_known:
            raise HTTPException(400, 'unknown_audience')
        now = int(time.time())
        challenge = {
            'challenge_type': CHALLENGE_TYPE,
            'challenge_id': uuid.uuid4().hex,
            'agent_id': agent_id,
            'audience_id': audience_id,
            'issued_at': now,
            'expires_at': now + CHALLENGE_LIFETIME,
        }
        pending_challenges[challenge['challenge_id']] = challenge
        return challenge

    @app.post('/ticket')
    async def issue_service_ticket(request: Request):
        """Issue a ticket once the applicant proves possession of its registered private key."""
        proof = await request.json()
        # Consumed before verification: a failed proof cannot be retried against the same challenge.
        challenge = pending_challenges.pop(proof['challenge_id'], None)
        if challenge is None:
            raise HTTPException(400, 'unknown_or_used_challenge')
        now = int(time.time())
        if now >= challenge['expires_at']:
            raise HTTPException(400, 'challenge_expired')
        # The agent may have been revoked, or its key rotated, since the challenge was issued.
        registration = registration_of_active_agent(challenge['agent_id'])
        applicant_public_key = load_public_key(registration['public_key'])
        try:
            applicant_public_key.verify(bytes.fromhex(proof['signature']), challenge_signing_bytes(challenge))
        except (TypeError, ValueError, InvalidSignature):
            raise HTTPException(403, 'invalid_proof')
        return issue_ticket(center_private_key,
                            challenge['agent_id'],
                            registration['public_key'],
                            registration['role'],
                            challenge['audience_id'],
                            now,
                            registration['key_epoch'])

    return app


def main():
    uvicorn.run(app_for_identity_center(), host='127.0.0.1', port=IDENTITY_CENTER_PORT, log_level='warning')


if __name__ == '__main__':
    main()
