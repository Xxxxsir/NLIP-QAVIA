from .canonical import canonical, within_canonical_profile
from .identity import identity_center_public_key
from .ticket import validate_ticket
from ..schema_registry import validate_message_schema
from .signing import UnsupportedKeyAlgorithm, load_public_key
from cryptography.exceptions import InvalidSignature


def validate_nlip_envelope(envelope, registry, replay_store, now, agent_statuses=None):
    key = registry.get(envelope['sender_id'])
    ticket = envelope.get('auth_ticket')
    if key is not None and ticket is not None: return False, 'static_sender_ticket_forbidden'
    if key is None and ticket is None: return False, 'unknown_sender'
    if key is None:
        # Runtime-registered sender: the center-signed ticket supplies the key that must have signed this envelope.
        ok, reason = validate_ticket(ticket, envelope, identity_center_public_key(), now, agent_statuses)
        if not ok: return False, reason
        # The center-signed ticket fixes the key and so its algorithm; nothing in the envelope can choose another.
        try: key = load_public_key(ticket['subject_public_key'])
        except UnsupportedKeyAlgorithm: return False, 'unsupported_key_algorithm'
    try:
        key.verify(bytes.fromhex(envelope.get('signature', '')), canonical(envelope))
    except (ValueError, InvalidSignature): return False, 'invalid_signature'
    if envelope['message_id'] in replay_store: return False, 'replay'
    if not envelope['issued_at'] <= now < envelope['expires_at']: return False, 'stale_or_invalid_expiry'
    replay_store.add(envelope['message_id'])

    return True, 'authenticated'


def admit_secure_request(envelope, receiver_id, registry, replay_store, now, agent_statuses=None):
    """Checks a secure receiver runs before role policy, in the order of schemas/REASON_CODES.md.

    Returns (admitted, reason, detail); detail is set only for schema failures.
    """
    if envelope.get('recipient_id') != receiver_id: return False, 'recipient_mismatch', None
    is_v1_message = 'message_schema' in envelope
    # A v1 signature is defined only over integers within +/-(2^53-1); other numbers have no shared canonical form.
    if is_v1_message and not within_canonical_profile(envelope): return False, 'outside_canonical_profile', None
    ok, reason = validate_nlip_envelope(envelope, registry, replay_store, now, agent_statuses)
    if not ok: return False, reason, None
    # v1 messages are structurally validated after authentication; legacy (v0) messages skip this.
    if is_v1_message:
        schema_ok, schema_reason, schema_detail = validate_message_schema(envelope)
        if not schema_ok: return False, schema_reason, schema_detail
    return True, reason, None
