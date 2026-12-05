"""Key epochs, self-proved key rotation and the identity center's signed key-status list.

A runtime identity keeps its agent id for life, while its key may change. Each registered key gets a
key epoch: 1 at the first registration, plus one for every new key, whether the agent rotates it
itself or the operator recovers the identity by registering a new key. Tickets name the epoch they
were issued for. The center publishes, signed, every runtime agent's current epoch and whether it is
revoked; a receiver rejects a ticket for an older epoch or for a revoked agent.
"""
from cryptography.exceptions import InvalidSignature

from .canonical import canonical
from .identity import IDENTITY_CENTER_ID

ROTATION_TYPE = 'mathsecnet-key-rotation-v1'
KEY_STATUS_TYPE = 'mathsecnet-key-status-v1'
# A receiver asks the center for a newer key-status list at most this often.
KEY_STATUS_REFRESH_SECONDS = 10


def rotation_signing_bytes(rotation):
    """Domain-separated, so a rotation proof can never double as an envelope or challenge signature."""
    return ROTATION_TYPE.encode() + b'\n' + canonical(rotation)


def issue_key_status(center_private_key, agent_statuses, serial, now):
    """agent_statuses maps each runtime agent id to {'key_epoch': int, 'revoked': bool}."""
    key_status = {
        'status_type': KEY_STATUS_TYPE,
        'issuer_id': IDENTITY_CENTER_ID,
        'serial': serial,
        'issued_at': now,
        'agents': agent_statuses,
    }
    key_status['signature'] = center_private_key.sign(canonical(key_status)).hex()
    return key_status


def validate_key_status(key_status, center_public_key):
    """True only for a key-status list the identity center signed."""
    if not isinstance(key_status, dict) or key_status.get('status_type') != KEY_STATUS_TYPE:
        return False
    try:
        center_public_key.verify(bytes.fromhex(key_status.get('signature', '')), canonical(key_status))
    except (TypeError, ValueError, InvalidSignature):
        return False
    return type(key_status.get('serial')) is int and isinstance(key_status.get('agents'), dict)
