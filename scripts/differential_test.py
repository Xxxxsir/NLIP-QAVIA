"""Differential test: both implementations judge thousands of randomly mutated messages and documents.

Starting from valid messages, each case applies one to three random mutations: payload values and
types, extra or missing members, schema ids, times, recipients, senders, message types, tickets and
signatures. It re-signs the result with probability 0.6, so many cases get past authentication.
Random documents test canonical JSON. No verdict is expected; the two implementations must agree.

Out of scope (documented limitations, never generated): removing or retyping the members that
authentication reads, and legacy (v0) messages outside the canonical profile.

Run from the repository root:
  python -m scripts.differential_test --cases 3000 --seed 562 --output results/differential.json
"""
import argparse
import collections
import copy
import json
import pathlib
import random
import subprocess
import tempfile

from scripts.generate_conformance_vectors import (NOW, VERIFY_PAYLOAD, conformance_vectors, envelope, in_nlip, public_key_hex,
                                                  signed, ticket)
from src.mathsecnet.conformance import run_vectors
from src.mathsecnet.security.canonical import within_canonical_profile

REPOSITORY_ROOT = pathlib.Path(__file__).resolve().parents[1]
SDK_AGENT_PYTHON = REPOSITORY_ROOT / 'interop' / 'sdk_agent' / '.venv' / 'bin' / 'python'
AGENT_IDS = ['planner-agent', 'algebra-agent', 'number-theory-agent', 'verifier-agent', 'ext-auditor', 'ext-mallory', 'ghost-agent']
STATIC_AGENT_IDS = ['planner-agent', 'algebra-agent', 'number-theory-agent', 'verifier-agent']
SCHEMA_IDS = ['urn:mathsecnet:rsa:message:1.0', 'urn:mathsecnet:rsa:message:1.9', 'urn:mathsecnet:rsa:message:2.0',
              'urn:mathsecnet:rsa:message:0.4', 'urn:mathsecnet:commerce:message:1.0', 'urn:mathsecnet:rsa:message', '', 7, None]
MESSAGE_TYPES = ['consult', 'delegate', 'handoff', 'analysis_result', 'response', 'broadcast', 'Consult', '']
ROLES = ['auditor', 'helper', 'planner', 'verifier', 'Auditor', 'root']
TEXT_SAMPLES = ['62831', '0', '007', 'not-a-number', '', 'é ≡ ✓', '😀', 'tab\there', 'del\x7f', 'nul\x00', 'quote" back\\slash',
                ' ', 'a' * 200]
MEMBER_NAMES = ['operation', 'candidate', 'a', 'b', 'polynomials', 'delegate', 'note', 'é', 'Z', '_', 'a1', '\x01', '😀']


def random_value(rng, depth=0):
    kind = rng.choice(['int', 'int', 'text', 'text', 'bool', 'null', 'bound', 'float', 'large', 'list', 'object'])
    if kind == 'int':
        return rng.randint(-1000, 1000)
    if kind == 'text':
        return rng.choice(TEXT_SAMPLES)
    if kind == 'bool':
        return rng.choice([True, False])
    if kind == 'null':
        return None
    if kind == 'bound':
        return rng.choice([9007199254740991, -9007199254740991, 9007199254740992, -9007199254740992])
    if kind == 'float':
        return rng.choice([0.5, 1.0, -2.25, 1e21])
    if kind == 'large':
        return 10 ** rng.randint(16, 40)
    if depth >= 2:
        return rng.randint(0, 9)
    if kind == 'list':
        items = []
        for index in range(rng.randint(0, 3)):
            items.append(random_value(rng, depth + 1))
        return items
    members = {}
    for index in range(rng.randint(0, 3)):
        members[rng.choice(MEMBER_NAMES)] = random_value(rng, depth + 1)
    return members


def base_message(rng, case_name):
    """A valid starting message, its signer and its intended receiver."""
    message_id = 'diff-' + case_name
    kind = rng.choice(['static_v1', 'static_v1', 'ticket_v1', 'legacy_v0', 'response_v1', 'handoff_v1'])
    if kind == 'static_v1':
        return envelope('planner-agent', 'verifier-agent', 'consult', dict(VERIFY_PAYLOAD), message_id), 'planner-agent'
    if kind == 'legacy_v0':
        return envelope('planner-agent', 'verifier-agent', 'consult', dict(VERIFY_PAYLOAD), message_id, message_schema=None), 'planner-agent'
    if kind == 'ticket_v1':
        auth_ticket = ticket('ext-auditor', 'auditor', 'verifier-agent', 't-' + case_name)
        return envelope('ext-auditor', 'verifier-agent', 'consult', dict(VERIFY_PAYLOAD), message_id, auth_ticket=auth_ticket), 'ext-auditor'
    if kind == 'response_v1':
        payload = {'accepted': True, 'reason': 'authenticated', 'result': {'verified': True}}
        return envelope('verifier-agent', 'planner-agent', 'response', payload, message_id,
                        in_reply_to='m-request', request_digest='0' * 64), 'verifier-agent'
    payload = {'from': 'algebra-agent', 'to': 'number-theory-agent', 'owner_version': 0, 'summary': 'GCD failed', 'failure_evidence': {}}
    return envelope('algebra-agent', 'planner-agent', 'handoff', payload, message_id), 'algebra-agent'


def mutate(rng, message):
    """Apply one random mutation in place; return its name."""
    operation = rng.choice(['payload_value', 'payload_drop', 'payload_add', 'top_level_add', 'ext', 'schema', 'times',
                            'recipient', 'sender', 'message_type', 'task', 'ticket', 'ticket', 'ticket', 'signature_text'])
    payload = message['payload']
    if operation == 'payload_value' and payload:
        payload[rng.choice(sorted(payload))] = random_value(rng)
    elif operation == 'payload_drop' and payload:
        del payload[rng.choice(sorted(payload))]
    elif operation == 'payload_add':
        payload[rng.choice(MEMBER_NAMES)] = random_value(rng)
    elif operation == 'top_level_add':
        message[rng.choice(['priority', 'trace', 'Ext', 'route'])] = random_value(rng)
    elif operation == 'ext':
        message['ext'] = random_value(rng)
    elif operation == 'schema':
        declared_schema = rng.choice(SCHEMA_IDS + ['remove'])
        if declared_schema == 'remove':
            message.pop('message_schema', None)
        else:
            message['message_schema'] = declared_schema
    elif operation == 'times':
        message['issued_at'] = NOW + rng.choice([-400, -240, -1, 0, 1, 60])
        message['expires_at'] = message['issued_at'] + rng.choice([-10, 0, 1, 240, 239, 400])
    elif operation == 'recipient':
        message['recipient_id'] = rng.choice(AGENT_IDS)
    elif operation == 'sender':
        message['sender_id'] = rng.choice(AGENT_IDS)
    elif operation == 'message_type':
        message['message_type'] = rng.choice(MESSAGE_TYPES)
    elif operation == 'task':
        message['task_id'] = rng.choice(['rsa-recovery', 'other-task', ''])
    elif operation == 'ticket':
        mutate_ticket(rng, message)
    elif operation == 'signature_text':
        message['signature'] = rng.choice(['', 'zz' * 64, '00' * 64, 'ab', message.get('signature', '').upper()])
    return operation


def mutate_ticket(rng, message):
    choice = rng.choice(['add_to_sender', 'remove', 'string', 'field', 'field', 'resign_impostor'])
    if choice == 'remove':
        message.pop('auth_ticket', None)
        return
    if choice == 'string':
        message['auth_ticket'] = 'ticket'
        return
    subject_id = message['sender_id']
    if choice == 'add_to_sender' or not isinstance(message.get('auth_ticket'), dict):
        message['auth_ticket'] = ticket(subject_id, rng.choice(ROLES), message['recipient_id'], 't-added')
        return
    current = message['auth_ticket']
    if choice == 'resign_impostor':
        unsigned = dict(current)
        unsigned.pop('signature', None)
        message['auth_ticket'] = signed(unsigned, 'impostor-center')
        return
    field = rng.choice(['role', 'audience_id', 'subject_id', 'expires_at', 'issued_at', 'ticket_type', 'subject_public_key'])
    replacements = {
        'role': rng.choice(ROLES),
        'audience_id': rng.choice(AGENT_IDS),
        'subject_id': rng.choice(AGENT_IDS),
        'expires_at': NOW + rng.choice([-1, 0, 1, 300]),
        'issued_at': NOW + rng.choice([-30, 0, 1]),
        'ticket_type': rng.choice(['mathsecnet-ticket-v1', 'mathsecnet-ticket-v2', '']),
        'subject_public_key': public_key_hex(rng.choice(AGENT_IDS)),
    }
    updated = dict(current)
    updated.pop('signature', None)
    updated[field] = replacements[field]
    # Half of the altered tickets are re-signed by the real center: a well-formed but different ticket.
    if rng.random() < 0.5:
        message['auth_ticket'] = signed(updated, 'identity-center')
    else:
        updated['signature'] = current['signature']
        message['auth_ticket'] = updated


def message_case(rng, index):
    case_name = f'case-{index:05d}'
    message, signer = base_message(rng, case_name)
    message = copy.deepcopy(message)
    mutations = []
    for count in range(rng.randint(1, 3)):
        mutations.append(mutate(rng, message))
    if rng.random() < 0.6:
        message.pop('signature', None)
        signed(message, rng.choice([signer, signer, message['sender_id'], 'ext-mallory']))
    elif 'signature' not in message:
        message['signature'] = '00' * 64
    is_legacy_message = 'message_schema' not in message
    if is_legacy_message and not within_canonical_profile(message):
        return None
    if rng.random() < 0.7:
        body = in_nlip(message)
    else:
        body = message
    messages = [body]
    if rng.random() < 0.1:
        messages = [body, body]
    receiver_id = message['recipient_id']
    if rng.random() < 0.15:
        receiver_id = rng.choice(STATIC_AGENT_IDS)
    return {'name': case_name, 'mutations': mutations, 'receiver_id': receiver_id, 'now': NOW, 'messages': messages}


def random_document(rng, depth=0):
    members = {}
    for index in range(rng.randint(0, 5)):
        name = rng.choice(MEMBER_NAMES + TEXT_SAMPLES)
        if depth < 2 and rng.random() < 0.3:
            members[name] = random_document(rng, depth + 1)
        else:
            members[name] = rng.choice([rng.randint(-9007199254740991, 9007199254740991), rng.choice(TEXT_SAMPLES),
                                        rng.choice([True, False, None]), [rng.choice(TEXT_SAMPLES), rng.randint(-5, 5)]])
    return members


def sdk_verdicts(vectors):
    with tempfile.TemporaryDirectory() as scratch:
        vectors_path = pathlib.Path(scratch) / 'vectors.json'
        verdicts_path = pathlib.Path(scratch) / 'sdk.json'
        vectors_path.write_text(json.dumps(vectors))
        subprocess.run([str(SDK_AGENT_PYTHON), 'interop/sdk_agent/conformance.py', '--vectors', str(vectors_path),
                        '--output', str(verdicts_path)], cwd=REPOSITORY_ROOT, check=True, capture_output=True)
        return json.loads(verdicts_path.read_text())


def main():
    parser = argparse.ArgumentParser(description='Differential test of the reference and SDK implementations.')
    parser.add_argument('--cases', type=int, default=3000)
    parser.add_argument('--documents', type=int, default=1000)
    parser.add_argument('--seed', type=int, default=562)
    parser.add_argument('--output', default='results/differential.json')
    args = parser.parse_args()
    rng = random.Random(args.seed)
    message_cases = []
    skipped_legacy_outside_profile = 0
    index = 0
    while len(message_cases) < args.cases:
        case = message_case(rng, index)
        index += 1
        if case is None:
            skipped_legacy_outside_profile += 1
        else:
            message_cases.append(case)
    canonical_cases = []
    for document_index in range(args.documents):
        canonical_cases.append({'name': f'document-{document_index:05d}', 'document': random_document(rng), 'canonical': None})
    vectors = {'trust': conformance_vectors()['trust'], 'canonical_vectors': canonical_cases, 'message_vectors': message_cases}

    reference = run_vectors(vectors)
    sdk = sdk_verdicts(vectors)
    message_disagreements = []
    reason_counts = collections.Counter()
    mutation_counts = collections.Counter()
    for case in message_cases:
        reference_reasons = reference['messages'][case['name']]
        sdk_reasons = sdk['messages'][case['name']]
        for reason in reference_reasons:
            reason_counts[reason] += 1
        for mutation in case['mutations']:
            mutation_counts[mutation] += 1
        if reference_reasons != sdk_reasons:
            message_disagreements.append({'name': case['name'], 'mutations': case['mutations'],
                                          'reference': reference_reasons, 'sdk': sdk_reasons})
    canonical_disagreements = []
    for case in canonical_cases:
        if reference['canonical'][case['name']] != sdk['canonical'][case['name']]:
            canonical_disagreements.append(case['name'])
    summary = {
        'seed': args.seed,
        'message_cases': len(message_cases),
        'messages_judged': sum(reason_counts.values()),
        'message_cases_in_agreement': len(message_cases) - len(message_disagreements),
        'canonical_documents': len(canonical_cases),
        'canonical_documents_in_agreement': len(canonical_cases) - len(canonical_disagreements),
        'skipped_legacy_outside_profile': skipped_legacy_outside_profile,
        'reason_distribution': dict(reason_counts.most_common()),
        'mutation_distribution': dict(mutation_counts.most_common()),
        'message_disagreements': message_disagreements[:50],
        'canonical_disagreements': canonical_disagreements[:50],
    }
    output_path = pathlib.Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(summary, indent=1, ensure_ascii=False) + '\n')
    print(f"messages: {summary['message_cases_in_agreement']}/{len(message_cases)} cases agree "
          f"({summary['messages_judged']} messages judged); canonical: "
          f"{summary['canonical_documents_in_agreement']}/{len(canonical_cases)} documents agree")
    print('reason codes reached:', dict(reason_counts.most_common()))
    for disagreement in message_disagreements[:10]:
        print('DISAGREE', disagreement)


if __name__ == '__main__':
    main()
