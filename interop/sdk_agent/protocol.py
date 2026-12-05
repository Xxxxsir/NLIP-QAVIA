"""MathSecNet message rules, implemented from schemas/ and their documented rules only.

This module deliberately shares no code with src/mathsecnet: Ed25519 comes from PyNaCl (libsodium),
canonical JSON from jcs.py, and NLIP messages from the official nlip_sdk.
"""
import hashlib
import json
import pathlib
import time
import uuid

from jsonschema import Draft202012Validator
from jsonschema.exceptions import best_match
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey
from nlip_sdk.nlip import NLIP_Message
from pydantic import ValidationError
from referencing import Registry, Resource

from jcs import OutsideCanonicalProfile, canonicalize

SCHEMA_DIRECTORY = pathlib.Path(__file__).resolve().parents[2] / 'schemas'
MESSAGE_SCHEMA = 'urn:mathsecnet:rsa:message:1.0'
TASK_RESULT_SCHEMA = 'urn:mathsecnet:rsa:task-result:1.0'
TICKET_CHALLENGE_SCHEMA = 'urn:mathsecnet:core:ticket-challenge:1.0'
IDENTITY_TICKET_SCHEMA = 'urn:mathsecnet:core:identity-ticket:1.0'
IDENTITY_TICKET_TYPE = 'mathsecnet-ticket-v1'
CHALLENGE_PROOF_PREFIX = b'mathsecnet-ticket-challenge-v1\n'
ENVELOPE_LIFETIME_SECONDS = 240


class ReplyRejected(Exception):
    """A reply that this agent must not trust or interpret."""


def load_schema_registry():
    registry = Registry()
    for schema_file in sorted(SCHEMA_DIRECTORY.rglob('*.json')):
        schema_resource = Resource.from_contents(json.loads(schema_file.read_text()))
        registry = registry.with_resource(schema_resource.id(), schema_resource)
    return registry


SCHEMA_REGISTRY = load_schema_registry()


def schema_violation(document, schema_id):
    """None if the document conforms to schema_id, else '<JSON path>: <message>'."""
    validator = Draft202012Validator({'$ref': schema_id}, registry=SCHEMA_REGISTRY)
    first_relevant_error = best_match(validator.iter_errors(document))
    if first_relevant_error is None:
        return None
    return f'{first_relevant_error.json_path}: {first_relevant_error.message}'


def signed_bytes(document):
    """Bytes covered by a signature: canonical JSON of every member except 'signature'."""
    unsigned_document = {}
    for member_name, member_value in document.items():
        if member_name != 'signature':
            unsigned_document[member_name] = member_value
    return canonicalize(unsigned_document).encode('ascii')


def request_digest(request):
    return hashlib.sha256(signed_bytes(request)).hexdigest()


def sign_challenge(challenge, signing_key):
    return signing_key.sign(CHALLENGE_PROOF_PREFIX + signed_bytes(challenge)).signature.hex()


def build_signed_request(sender_id, recipient_id, message_type, payload, ticket, signing_key):
    issued_at = int(time.time())
    request = {
        'message_schema': MESSAGE_SCHEMA,
        'sender_id': sender_id,
        'recipient_id': recipient_id,
        'task_id': 'rsa-recovery',
        'message_type': message_type,
        'message_id': uuid.uuid4().hex,
        'issued_at': issued_at,
        'expires_at': issued_at + ENVELOPE_LIFETIME_SECONDS,
        'payload': payload,
        'auth_ticket': ticket,
    }
    request['signature'] = signing_key.sign(signed_bytes(request)).signature.hex()
    return request


def check_signed_reply(reply, request, responder_verify_key, now):
    """Return the reply payload only if the reply is bound to request, authentic, fresh and well-formed."""
    if not isinstance(reply, dict):
        raise ReplyRejected('reply content is not a JSON object')
    expected_binding = {
        'sender_id': request['recipient_id'],
        'recipient_id': request['sender_id'],
        'task_id': request['task_id'],
        'message_type': 'response',
        'in_reply_to': request['message_id'],
        'request_digest': request_digest(request),
    }
    for member_name, expected_value in expected_binding.items():
        if reply.get(member_name) != expected_value:
            raise ReplyRejected(f'reply {member_name} does not match the request')
    try:
        reply_bytes = signed_bytes(reply)
    except OutsideCanonicalProfile as error:
        raise ReplyRejected('reply is outside the canonical profile: ' + str(error))
    try:
        responder_verify_key.verify(reply_bytes, bytes.fromhex(reply['signature']))
    except (KeyError, ValueError, BadSignatureError):
        raise ReplyRejected('reply signature does not verify with the responder key')
    if not reply['issued_at'] <= now < reply['expires_at']:
        raise ReplyRejected('reply is not fresh')
    if 'message_schema' not in reply:
        raise ReplyRejected('reply is not a versioned (v1) message')
    rejection = schema_rejection(reply)
    if rejection is not None:
        raise ReplyRejected(f'reply rejected: {rejection[0]}: {rejection[1]}')
    return reply['payload']


def schema_rejection(envelope):
    """None if a v1 envelope names a supported schema version and conforms to it, else (reason_code, detail)."""
    declared_schema = envelope['message_schema']
    if not isinstance(declared_schema, str):
        return 'schema_invalid', '$.message_schema: must be a string'
    declared_name, _, declared_version = declared_schema.rpartition(':')
    supported_name, _, supported_version = MESSAGE_SCHEMA.rpartition(':')
    if declared_name != supported_name:
        return 'unsupported_schema', declared_schema
    if declared_version.split('.')[0] != supported_version.split('.')[0]:
        return 'unsupported_schema_version', declared_schema
    # Any minor version of the supported major is checked against this agent's own copy of the schema.
    violation = schema_violation(envelope, MESSAGE_SCHEMA)
    if violation is not None:
        return 'schema_invalid', violation
    return None


def ticket_rejection(ticket, envelope, center_verify_key, now):
    """None if the identity-center ticket vouches for this envelope's sender at this receiver, else a reason code."""
    if not isinstance(ticket, dict):
        return 'invalid_ticket'
    try:
        center_verify_key.verify(signed_bytes(ticket), bytes.fromhex(ticket['signature']))
    except (KeyError, TypeError, ValueError, BadSignatureError):
        return 'invalid_ticket_signature'
    if ticket.get('ticket_type') != IDENTITY_TICKET_TYPE:
        return 'invalid_ticket'
    issued_at = ticket.get('issued_at')
    expires_at = ticket.get('expires_at')
    if type(issued_at) is not int or type(expires_at) is not int:
        return 'ticket_expired_or_invalid'
    if not issued_at <= now < expires_at:
        return 'ticket_expired_or_invalid'
    if ticket.get('audience_id') != envelope.get('recipient_id'):
        return 'ticket_audience_mismatch'
    if ticket.get('subject_id') != envelope.get('sender_id'):
        return 'ticket_subject_mismatch'
    return None


def judge_request(body, receiver_id, static_verify_keys, center_verify_key, seen_message_ids, now):
    """Admission verdict of a secure receiver for one request body: (admitted, reason_code).

    Follows the check order of schemas/REASON_CODES.md up to, not including, role policy:
    NLIP content -> recipient -> canonical profile (v1) -> authentication -> schema (v1).
    """
    # A bare envelope never has a 'format' member; an NLIP message must carry the envelope as structured JSON.
    if 'format' in body:
        try:
            nlip_message = NLIP_Message(**body)
        except ValidationError:
            return False, 'unsupported_nlip_content'
        is_structured_json = nlip_message.format.lower() == 'structured' and nlip_message.subformat.lower() == 'json'
        if not is_structured_json or not isinstance(nlip_message.content, dict):
            return False, 'unsupported_nlip_content'
        envelope = nlip_message.content
    else:
        envelope = body
    if envelope.get('recipient_id') != receiver_id:
        return False, 'recipient_mismatch'
    is_versioned = 'message_schema' in envelope
    if is_versioned:
        try:
            canonicalize(envelope)
        except OutsideCanonicalProfile:
            return False, 'outside_canonical_profile'

    sender_key = static_verify_keys.get(envelope.get('sender_id'))
    ticket = envelope.get('auth_ticket')
    if sender_key is not None and ticket is not None:
        return False, 'static_sender_ticket_forbidden'
    if sender_key is None and ticket is None:
        return False, 'unknown_sender'
    if sender_key is None:
        rejection_reason = ticket_rejection(ticket, envelope, center_verify_key, now)
        if rejection_reason is not None:
            return False, rejection_reason
        sender_key = VerifyKey(bytes.fromhex(ticket['subject_public_key']))
    try:
        sender_key.verify(signed_bytes(envelope), bytes.fromhex(envelope['signature']))
    except (KeyError, TypeError, ValueError, BadSignatureError):
        return False, 'invalid_signature'
    if envelope['message_id'] in seen_message_ids:
        return False, 'replay'
    if not envelope['issued_at'] <= now < envelope['expires_at']:
        return False, 'stale_or_invalid_expiry'
    seen_message_ids.add(envelope['message_id'])

    if is_versioned:
        rejection = schema_rejection(envelope)
        if rejection is not None:
            return False, rejection[0]
    return True, 'authenticated'
