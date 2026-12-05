"""Generate conformance/vectors-1.0.json: request bodies and the verdicts the specification requires.

Every expected verdict below is written by hand from schemas/README.md and schemas/REASON_CODES.md;
none is computed by running an implementation. Signatures are made with test-only keys derived from
public seeds, so the output is byte-for-byte reproducible.

Run from the repository root: python -m scripts.generate_conformance_vectors
"""
import hashlib
import json
import pathlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.mathsecnet.security.canonical import canonical, digest

VECTORS_PATH = pathlib.Path(__file__).resolve().parents[1] / 'conformance' / 'vectors-1.0.json'
TEST_KEY_SEED_PREFIX = 'mathsecnet-conformance-test-only:'
NOW = 1796256000  # judging time of every message vector: 2026-12-03T00:00:00Z
MESSAGE_SCHEMA = 'urn:mathsecnet:rsa:message:1.0'
STATIC_AGENTS = ['planner-agent', 'algebra-agent', 'number-theory-agent', 'verifier-agent']
VERIFY_PAYLOAD = {'operation': 'verify_plaintext', 'candidate': '62831', 'a': 2, 'b': 3}

# (name, document, canonical text). The expected text is the specification's canonical form, written out by hand.
CANONICAL_VECTORS = [
    ('member-order-by-code-point',
     {'b': 1, 'a': 2, 'B': 3, '_': 4, 'a1': 5},
     r'{"B":3,"_":4,"a":2,"a1":5,"b":1}'),
    ('nested-and-empty-containers',
     {'z': {'y': [], 'x': {}}, 'list': [3, {'b': None, 'a': True}, False]},
     r'{"list":[3,{"a":true,"b":null},false],"z":{"x":{},"y":[]}}'),
    ('short-escapes',
     {'s': 'quote" backslash\\ slash/ \b\f\n\r\t'},
     r'{"s":"quote\" backslash\\ slash/ \b\f\n\r\t"}'),
    ('other-control-characters',
     {'s': '\x00\x01\x1f'},
     r'{"s":"\u0000\u0001\u001f"}'),
    ('delete-character',
     {'s': 'a\x7fb'},
     r'{"s":"a\u007fb"}'),
    ('non-ascii-in-basic-plane',
     {'s': 'é ≡ ✓'},
     r'{"s":"\u00e9 \u2261 \u2713"}'),
    ('beyond-basic-plane',
     {'s': '😀'},
     r'{"s":"\ud83d\ude00"}'),
    ('non-ascii-member-name',
     {'é': 1, 'e': 2, 'z': 3},
     r'{"e":2,"z":3,"\u00e9":1}'),
    ('safe-integer-bounds',
     {'max': 9007199254740991, 'min': -9007199254740991, 'zero': 0},
     r'{"max":9007199254740991,"min":-9007199254740991,"zero":0}'),
]


def test_only_key(name):
    """Anyone can recompute this key from its public seed: it must never be trusted outside these vectors."""
    seed = hashlib.sha256((TEST_KEY_SEED_PREFIX + name).encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def public_key_hex(name):
    public_key = test_only_key(name).public_key()
    return public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def signed(document, signer):
    document['signature'] = test_only_key(signer).sign(canonical(document)).hex()
    return document


def envelope(sender_id, recipient_id, message_type, payload, message_id, message_schema=MESSAGE_SCHEMA, **members):
    """Unsigned envelope valid at NOW; members add or override fields. message_schema=None makes a legacy (v0) one."""
    document = {
        'sender_id': sender_id,
        'recipient_id': recipient_id,
        'task_id': 'rsa-recovery',
        'message_type': message_type,
        'message_id': message_id,
        'issued_at': NOW - 10,
        'expires_at': NOW + 230,
        'payload': payload,
    }
    if message_schema is not None:
        document['message_schema'] = message_schema
    document.update(members)
    return document


def ticket(subject_id, role, audience_id, ticket_id, signer='identity-center', **members):
    """Identity-center ticket valid at NOW; members add or override fields before signing."""
    document = {
        'ticket_type': 'mathsecnet-ticket-v1',
        'ticket_id': ticket_id,
        'issuer_id': 'identity-center',
        'subject_id': subject_id,
        'subject_public_key': public_key_hex(subject_id),
        'role': role,
        'audience_id': audience_id,
        'issued_at': NOW - 30,
        'expires_at': NOW + 270,
    }
    document.update(members)
    return signed(document, signer)


def in_nlip(envelope_document):
    """ECMA-430 NLIP message carrying the envelope as structured JSON content."""
    nlip_message = {'format': 'structured', 'subformat': 'JSON', 'content': envelope_document}
    # NLIP labels are strings; a malformed message_schema is the envelope's problem, not the NLIP message's.
    if isinstance(envelope_document.get('message_schema'), str):
        nlip_message['label'] = envelope_document['message_schema']
    return nlip_message


def verify_request(message_id, payload=VERIFY_PAYLOAD, recipient_id='verifier-agent', message_type='consult', **members):
    return envelope('planner-agent', recipient_id, message_type, payload, message_id, **members)


def auditor_request(message_id, auth_ticket, sender_id='ext-auditor', **members):
    return envelope(sender_id, 'verifier-agent', 'consult', VERIFY_PAYLOAD, message_id, auth_ticket=auth_ticket, **members)


def auditor_ticket(ticket_id, **members):
    return ticket('ext-auditor', 'auditor', 'verifier-agent', ticket_id, **members)


def message_vectors():
    vectors = []

    def add(name, description, messages, expected_reasons, receiver_id='verifier-agent'):
        vectors.append({'name': name, 'description': description, 'receiver_id': receiver_id, 'now': NOW,
                        'messages': messages, 'expected_reasons': expected_reasons})

    # Admitted messages
    add('static-sender-v1-in-nlip', 'Provisioned sender, v1 envelope inside an NLIP message.',
        [in_nlip(signed(verify_request('m-static-nlip'), 'planner-agent'))], ['authenticated'])
    add('static-sender-v1-bare', 'Provisioned sender, v1 envelope as a bare (legacy wire) body.',
        [signed(verify_request('m-static-bare'), 'planner-agent')], ['authenticated'])
    add('legacy-v0-message', 'No message_schema: a v0 message, authenticated as before the schema layer existed.',
        [signed(verify_request('m-legacy', message_schema=None), 'planner-agent')], ['authenticated'])
    add('legacy-v0-payload-not-schema-checked', 'v0 messages skip schema validation, so a malformed payload is still admitted.',
        [signed(verify_request('m-legacy-malformed', message_schema=None,
                               payload={'operation': 'verify_plaintext', 'candidate': 'not-a-number'}), 'planner-agent')],
        ['authenticated'])
    add('ticket-sender', 'Runtime-registered sender proves its identity with a center-signed ticket for this receiver.',
        [in_nlip(signed(auditor_request('m-ticket', auditor_ticket('t-ticket')), 'ext-auditor'))], ['authenticated'])
    add('newer-minor-version', 'Same schema, newer minor version, with a payload member this receiver does not know.',
        [in_nlip(signed(verify_request('m-minor', message_schema='urn:mathsecnet:rsa:message:1.7',
                                       payload=dict(VERIFY_PAYLOAD, confidence_hint='high')), 'planner-agent'))],
        ['authenticated'])
    add('ext-members-in-code-point-order', 'Extension members whose names sort differently by case and punctuation.',
        [in_nlip(signed(verify_request('m-ext', ext={'zeta': 1, 'Alpha': 2, '_private': 3, 'a1': [], 'a': {}}),
                        'planner-agent'))], ['authenticated'])
    add('escaped-and-non-ascii-text', 'Signed text with escapes, a DEL character, non-ASCII and beyond-BMP characters.',
        [in_nlip(signed(verify_request('m-text', ext={'note': 'quote " backslash \\ slash / newline \n tab \t '
                                                              'delete \x7f control \x01 é ≡ 😀'}), 'planner-agent'))],
        ['authenticated'])
    add('safe-integer-bounds', 'Integers at both ends of the safe range.',
        [in_nlip(signed(verify_request('m-bounds', ext={'max': 9007199254740991, 'min': -9007199254740991}),
                        'planner-agent'))], ['authenticated'])
    answered_request = signed(envelope('planner-agent', 'verifier-agent', 'consult', VERIFY_PAYLOAD, 'm-answered'),
                              'planner-agent')
    model_reply_payload = {'accepted': True, 'reason': 'authenticated',
                           'result': {'verified': True, 'candidate': '62831', 'a': 2, 'b': 3},
                           'execution': {'agent_output': 'm ≡ 62831 (mod N) ✓ both equations hold'}}
    add('signed-response-with-model-text', 'A v1 response carrying language-model text with non-ASCII characters.',
        [in_nlip(signed(envelope('verifier-agent', 'planner-agent', 'response', model_reply_payload, 'm-response',
                                 in_reply_to='m-answered', request_digest=digest(answered_request)), 'verifier-agent'))],
        ['authenticated'], receiver_id='planner-agent')

    # NLIP and recipient
    add('nlip-text-content', 'An NLIP text message does not carry an envelope.',
        [{'format': 'text', 'subformat': 'english', 'content': 'please verify 62831'}], ['unsupported_nlip_content'])
    add('nlip-structured-string-content', 'Structured NLIP content must be a JSON object, not a JSON string.',
        [{'format': 'structured', 'subformat': 'JSON', 'content': '{"sender_id": "planner-agent"}'}],
        ['unsupported_nlip_content'])
    add('recipient-mismatch', 'Envelope addressed to another agent.',
        [in_nlip(signed(verify_request('m-recipient', recipient_id='algebra-agent'), 'planner-agent'))],
        ['recipient_mismatch'])

    # Canonical profile (checked before authentication)
    add('outside-profile-float', 'v1 signatures cover no floating-point numbers.',
        [in_nlip(signed(verify_request('m-float', ext={'weight': 0.5}), 'planner-agent'))], ['outside_canonical_profile'])
    add('outside-profile-large-integer', 'v1 integers must lie within +/-(2^53 - 1).',
        [in_nlip(signed(verify_request('m-large', ext={'counter': 9007199254740992}), 'planner-agent'))],
        ['outside_canonical_profile'])
    add('outside-profile-before-authentication', 'The profile is checked before the (unknown) sender is authenticated.',
        [in_nlip(signed(envelope('ghost-agent', 'verifier-agent', 'consult', VERIFY_PAYLOAD, 'm-float-ghost',
                                 ext={'weight': 0.5}), 'ghost-agent'))], ['outside_canonical_profile'])

    # Static-key authentication, replay and freshness
    add('unknown-sender', 'Sender in no static registry and without a ticket.',
        [in_nlip(signed(envelope('ghost-agent', 'verifier-agent', 'consult', VERIFY_PAYLOAD, 'm-ghost'), 'ghost-agent'))],
        ['unknown_sender'])
    tampered = signed(verify_request('m-tampered'), 'planner-agent')
    tampered['payload'] = dict(VERIFY_PAYLOAD, candidate='62832')
    add('tampered-payload', 'Payload changed after signing.', [in_nlip(tampered)], ['invalid_signature'])
    rewritten = signed(verify_request('m-rewritten'), 'planner-agent')
    rewritten['sender_id'] = 'algebra-agent'
    add('sender-id-rewritten', 'Signed by the Planner, then relabelled as the Algebra agent.', [in_nlip(rewritten)],
        ['invalid_signature'])
    malformed_signature = signed(verify_request('m-bad-hex'), 'planner-agent')
    malformed_signature['signature'] = 'zz' * 64
    add('signature-not-hex', 'Signature member is not hexadecimal.', [in_nlip(malformed_signature)], ['invalid_signature'])
    replayed = in_nlip(signed(verify_request('m-replayed'), 'planner-agent'))
    add('replay', 'The same signed message delivered twice.', [replayed, replayed], ['authenticated', 'replay'])
    original = signed(verify_request('m-original'), 'planner-agent')
    forged_copy = dict(original, payload=dict(VERIFY_PAYLOAD, candidate='62832'))
    add('forged-copy-does-not-block-original', 'A rejected forgery reusing a message_id must not consume that id.',
        [in_nlip(forged_copy), in_nlip(original)], ['invalid_signature', 'authenticated'])
    add('expired', 'Envelope lifetime ended before now.',
        [in_nlip(signed(verify_request('m-expired', issued_at=NOW - 300, expires_at=NOW - 60), 'planner-agent'))],
        ['stale_or_invalid_expiry'])
    add('expires-exactly-now', 'Lifetime is issued_at <= now < expires_at, so expires_at == now is stale.',
        [in_nlip(signed(verify_request('m-boundary', issued_at=NOW - 240, expires_at=NOW), 'planner-agent'))],
        ['stale_or_invalid_expiry'])
    add('issued-in-the-future', 'Envelope not yet valid.',
        [in_nlip(signed(verify_request('m-future', issued_at=NOW + 60, expires_at=NOW + 300), 'planner-agent'))],
        ['stale_or_invalid_expiry'])

    # Ticket authentication
    add('static-sender-with-ticket', 'A provisioned sender must not present a ticket, even a center-signed one.',
        [in_nlip(signed(verify_request('m-static-ticket',
                                       auth_ticket=ticket('planner-agent', 'planner', 'verifier-agent', 't-static')),
                        'planner-agent'))], ['static_sender_ticket_forbidden'])
    add('ticket-signed-by-impostor-center', 'Ticket signed by a key other than the configured identity center.',
        [in_nlip(signed(auditor_request('m-impostor', auditor_ticket('t-impostor', signer='impostor-center')),
                        'ext-auditor'))], ['invalid_ticket_signature'])
    elevated_ticket = auditor_ticket('t-elevated')
    elevated_ticket['role'] = 'planner'
    add('ticket-role-elevated', 'Role changed from auditor to planner after the center signed the ticket.',
        [in_nlip(signed(auditor_request('m-elevated', elevated_ticket), 'ext-auditor'))], ['invalid_ticket_signature'])
    add('ticket-not-an-object', 'auth_ticket is a string, not a ticket object.',
        [in_nlip(signed(auditor_request('m-ticket-string', 'ticket-for-ext-auditor'), 'ext-auditor'))],
        ['invalid_ticket'])
    add('ticket-unknown-type', 'Center-signed, but not a ticket type this receiver understands.',
        [in_nlip(signed(auditor_request('m-ticket-type', auditor_ticket('t-type', ticket_type='mathsecnet-ticket-v2')),
                        'ext-auditor'))], ['invalid_ticket'])
    add('ticket-expired', 'Ticket lifetime ended before now.',
        [in_nlip(signed(auditor_request('m-ticket-expired',
                                        auditor_ticket('t-expired', issued_at=NOW - 400, expires_at=NOW - 100)),
                        'ext-auditor'))], ['ticket_expired_or_invalid'])
    add('ticket-audience-mismatch', 'Ticket issued for the Planner, presented to the Verifier.',
        [in_nlip(signed(auditor_request('m-audience', ticket('ext-auditor', 'auditor', 'planner-agent', 't-audience')),
                        'ext-auditor'))], ['ticket_audience_mismatch'])
    add('ticket-subject-mismatch', "A second agent presents the auditor's ticket under its own sender_id.",
        [in_nlip(signed(auditor_request('m-subject', auditor_ticket('t-subject'), sender_id='ext-mallory'),
                        'ext-mallory'))], ['ticket_subject_mismatch'])
    add('ticket-stolen', "The auditor's ticket and sender_id, signed with another agent's key (holder-of-key check).",
        [in_nlip(signed(auditor_request('m-stolen', auditor_ticket('t-stolen')), 'ext-mallory'))],
        ['invalid_signature'])

    # Schema (checked after authentication)
    add('unsupported-schema-version', 'Same schema name, unsupported major version.',
        [in_nlip(signed(verify_request('m-major', message_schema='urn:mathsecnet:rsa:message:2.0'), 'planner-agent'))],
        ['unsupported_schema_version'])
    add('unsupported-schema-name', 'A schema this receiver does not implement.',
        [in_nlip(signed(verify_request('m-name', message_schema='urn:mathsecnet:commerce:message:1.0'),
                        'planner-agent'))], ['unsupported_schema'])
    add('schema-id-not-a-string', 'message_schema must be a string.',
        [in_nlip(signed(verify_request('m-schema-number', message_schema=1), 'planner-agent'))], ['schema_invalid'])
    add('schema-invalid-candidate', 'verify_plaintext candidate must be a decimal string.',
        [in_nlip(signed(verify_request('m-candidate', payload=dict(VERIFY_PAYLOAD, candidate='not-a-number')),
                        'planner-agent'))], ['schema_invalid'])
    add('schema-invalid-missing-operation', 'A consult payload must name its operation.',
        [in_nlip(signed(verify_request('m-operation', payload={'candidate': '62831', 'a': 2, 'b': 3}),
                        'planner-agent'))], ['schema_invalid'])
    add('schema-invalid-top-level-member', 'Envelope top level is closed; extensions belong in ext.',
        [in_nlip(signed(verify_request('m-top-level', priority='high'), 'planner-agent'))], ['schema_invalid'])
    add('schema-invalid-message-type', 'message_type outside the RSA workflow.',
        [in_nlip(signed(verify_request('m-type', message_type='broadcast'), 'planner-agent'))], ['schema_invalid'])
    add('schema-invalid-response-without-provenance', 'A response must name the request it answers.',
        [in_nlip(signed(envelope('verifier-agent', 'planner-agent', 'response', {'accepted': True, 'reason': 'authenticated'},
                                 'm-no-provenance'), 'verifier-agent'))], ['schema_invalid'], receiver_id='planner-agent')
    forged_and_malformed = signed(verify_request('m-forged-malformed',
                                                 payload=dict(VERIFY_PAYLOAD, candidate='not-a-number')), 'planner-agent')
    forged_and_malformed['sender_id'] = 'algebra-agent'
    add('authentication-before-schema', 'Forged and malformed: authentication is reported first.',
        [in_nlip(forged_and_malformed)], ['invalid_signature'])
    return vectors


def conformance_vectors():
    static_agent_keys = {}
    for agent_id in STATIC_AGENTS:
        static_agent_keys[agent_id] = public_key_hex(agent_id)
    canonical_vectors = []
    for name, document, canonical_text in CANONICAL_VECTORS:
        canonical_vectors.append({'name': name, 'document': document, 'canonical': canonical_text})
    return {
        'vectors_format': 'mathsecnet-conformance-1.0',
        'specification': ['schemas/README.md', 'schemas/REASON_CODES.md'],
        'judging': ("Canonical vectors: the canonical JSON text of 'document' must equal 'canonical'. "
                    "Message vectors: a fresh secure receiver 'receiver_id' with an empty replay store judges the "
                    "'messages' in order at time 'now'; each yields one reason code, and 'authenticated' means admitted. "
                    "Checks stop before role policy, which is deployment-specific."),
        'test_only_keys': (f"Every private key is sha256('{TEST_KEY_SEED_PREFIX}' + name) for the agent name; "
                           "these keys are public and must never be trusted outside these vectors."),
        'trust': {'static_agents': static_agent_keys, 'identity_center': public_key_hex('identity-center')},
        'canonical_vectors': canonical_vectors,
        'message_vectors': message_vectors(),
    }


def main():
    VECTORS_PATH.parent.mkdir(parents=True, exist_ok=True)
    vectors = conformance_vectors()
    VECTORS_PATH.write_text(json.dumps(vectors, indent=1) + '\n')
    print(f"wrote {len(vectors['canonical_vectors'])} canonical and {len(vectors['message_vectors'])} message vectors "
          f'to {VECTORS_PATH}')


if __name__ == '__main__':
    main()
