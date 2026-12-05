"""Kerberos-inspired service tickets: the identity center vouches for a runtime-registered agent.

A ticket binds the subject's agent id, public key (Ed25519 or ML-DSA-65, see signing.py), key epoch
and role to one audience (receiving agent) for a short lifetime. It is holder-of-key: the sender must
still sign the envelope that carries the ticket with the private key matching subject_public_key.
"""
import uuid

from cryptography.exceptions import InvalidSignature

from .canonical import canonical
from .identity import AGENTS, IDENTITY_CENTER_ID

TICKET_TYPE = 'mathsecnet-ticket-v1'
TICKET_LIFETIME = 300
CHALLENGE_TYPE = 'mathsecnet-ticket-challenge-v1'


def challenge_signing_bytes(challenge):
    """Domain-separated bytes, so a proof-of-possession signature can never double as an envelope signature."""
    return CHALLENGE_TYPE.encode() + b'\n' + canonical(challenge)


def issue_ticket(center_private_key, subject_id, subject_public_key, role, audience_id, now, key_epoch=1):
    ticket = {
        'ticket_type': TICKET_TYPE,
        'ticket_id': uuid.uuid4().hex,
        'issuer_id': IDENTITY_CENTER_ID,
        'subject_id': subject_id,
        'subject_public_key': subject_public_key,
        'key_epoch': key_epoch,
        'role': role,
        'audience_id': audience_id,
        'issued_at': now,
        'expires_at': now + TICKET_LIFETIME,
    }
    ticket['signature'] = center_private_key.sign(canonical(ticket)).hex()
    return ticket


def validate_ticket(ticket, envelope, center_public_key, now, agent_statuses=None):
    """Check the center's signature, lifetime, audience, that the ticket names the envelope sender, and
    that the center's key-status list (agent_statuses, see key_lifecycle.py) has not retired it."""
    if not isinstance(ticket, dict):
        return False, 'invalid_ticket'
    try:
        center_public_key.verify(bytes.fromhex(ticket.get('signature', '')), canonical(ticket))
    except (TypeError, ValueError, InvalidSignature):
        return False, 'invalid_ticket_signature'
    if ticket.get('ticket_type') != TICKET_TYPE:
        return False, 'invalid_ticket'
    issued_at = ticket.get('issued_at')
    expires_at = ticket.get('expires_at')
    if type(issued_at) is not int or type(expires_at) is not int or not issued_at <= now < expires_at:
        return False, 'ticket_expired_or_invalid'
    if ticket.get('audience_id') != envelope.get('recipient_id'):
        return False, 'ticket_audience_mismatch'
    if ticket.get('subject_id') != envelope.get('sender_id'):
        return False, 'ticket_subject_mismatch'
    subject_status = (agent_statuses or {}).get(ticket['subject_id'])
    if subject_status is not None:
        # Tickets issued before key epochs existed carry none and count as epoch 0.
        ticket_key_epoch = ticket.get('key_epoch', 0)
        # The center issues no ticket while an agent is revoked, so a later epoch comes from a recovery
        # the receiver's list does not show yet: the revocation does not cover it.
        if subject_status['revoked'] and ticket_key_epoch <= subject_status['key_epoch']:
            return False, 'ticket_revoked'
        if ticket_key_epoch < subject_status['key_epoch']:
            return False, 'ticket_key_superseded'
    return True, 'ticket_valid'


def authenticated_sender_role(envelope):
    """
    Role of a sender whose envelope validate_nlip_envelope already accepted.
    This allows a service to verify both the agents id in the predefined AGENT dict 
    and the dynamically registered agent.
    """
    static_role = AGENTS.get(envelope['sender_id'])
    if static_role is not None:
        return static_role
    return envelope['auth_ticket']['role']
