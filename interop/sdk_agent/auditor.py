"""Third-party auditor agent built on the official NLIP SDK (nlip_sdk). Imports nothing from src/mathsecnet.

It joins a running MathSecNet at runtime, obtains an identity-center ticket by proving possession of
its own key, asks the reference Verifier over NLIP to check the Planner's published result, verifies
the signed reply, and recomputes the RSA equations itself to confirm it interpreted the reply
correctly. It then sends three messages the reference agents must reject with specific reason codes.

Run from the repository root inside this directory's own virtual environment, for example:
  python interop/sdk_agent/auditor.py --task-result output/scenario3_secure.json \
      --public-params output/rsa_public.json \
      --trust-registry runtime/identities/public_registry.json \
      --admin-token-file runtime/identities/control_token --output output/sdk_auditor_report.json
"""
import argparse
import importlib.metadata
import json
import pathlib
import sys
import time

import httpx
from nacl.signing import SigningKey, VerifyKey
from nlip_sdk.nlip import NLIP_Factory, NLIP_Message

from protocol import (IDENTITY_TICKET_SCHEMA, TASK_RESULT_SCHEMA, TICKET_CHALLENGE_SCHEMA, ReplyRejected,
                      build_signed_request, check_signed_reply, schema_violation, sign_challenge)

AUDITOR_ID = 'ext-sdk-auditor'
IDENTITY_CENTER_URL = 'http://127.0.0.1:8090'
AGENT_ENDPOINTS = {
    'planner-agent': 'http://127.0.0.1:8100/nlip',
    'number-theory-agent': 'http://127.0.0.1:8102/nlip',
    'verifier-agent': 'http://127.0.0.1:8103/nlip',
}
VERIFICATION_RESULT_SCHEMA = 'urn:mathsecnet:rsa:payloads:1.0#/$defs/verification_result'


def register_as_operator(admin_token, auditor_public_key_hex):
    """Operator step, simulated here: an administrator registers the auditor's key with a least-privilege role."""
    response = httpx.post(IDENTITY_CENTER_URL + '/register', headers={'X-MathSecNet-Control': admin_token},
                          json={'agent_id': AUDITOR_ID, 'public_key': auditor_public_key_hex, 'role': 'auditor'})
    response.raise_for_status()


def obtain_ticket(signing_key, audience_id):
    response = httpx.post(IDENTITY_CENTER_URL + '/challenge', json={'agent_id': AUDITOR_ID, 'audience_id': audience_id})
    response.raise_for_status()
    challenge = response.json()
    violation = schema_violation(challenge, TICKET_CHALLENGE_SCHEMA)
    if violation is not None:
        raise RuntimeError('refusing to sign a malformed challenge: ' + violation)
    if challenge['agent_id'] != AUDITOR_ID or challenge['audience_id'] != audience_id:
        raise RuntimeError('challenge is bound to a different agent or audience')
    proof = {'challenge_id': challenge['challenge_id'], 'signature': sign_challenge(challenge, signing_key)}
    response = httpx.post(IDENTITY_CENTER_URL + '/ticket', json=proof)
    response.raise_for_status()
    ticket = response.json()
    violation = schema_violation(ticket, IDENTITY_TICKET_SCHEMA)
    if violation is not None:
        raise RuntimeError('identity center returned a malformed ticket: ' + violation)
    return ticket


def exchange_over_nlip(recipient_id, message_type, payload, ticket, signing_key, trusted_keys):
    """Send one signed request as an official NLIP message; return the verified reply payload."""
    request = build_signed_request(AUDITOR_ID, recipient_id, message_type, payload, ticket, signing_key)
    nlip_request = NLIP_Factory.create_json(request, label=request['message_schema'])
    response = httpx.post(AGENT_ENDPOINTS[recipient_id], json=nlip_request.to_dict(), timeout=60)
    response.raise_for_status()
    nlip_reply = NLIP_Message(**response.json())
    if nlip_reply.format.lower() != 'structured' or nlip_reply.subformat.lower() != 'json':
        raise ReplyRejected('reply is not a structured/JSON NLIP message')
    return check_signed_reply(nlip_reply.content, request, trusted_keys[recipient_id], int(time.time()))


def rsa_equations_hold(candidate, a, b, public_params):
    """Independent check of c1 = m^e mod N and c2 = (a*m + b)^e mod N with 0 <= m < N."""
    modulus = int(public_params['N'])
    exponent = int(public_params['e'])
    plaintext = int(candidate)
    if not 0 <= plaintext < modulus:
        return False
    first_equation_holds = pow(plaintext, exponent, modulus) == int(public_params['c1'])
    second_equation_holds = pow(a * plaintext + b, exponent, modulus) == int(public_params['c2'])
    return first_equation_holds and second_equation_holds


def audit_candidate(candidate, a, b, ticket, signing_key, trusted_keys, public_params):
    payload = {'operation': 'verify_plaintext', 'candidate': candidate, 'a': a, 'b': b}
    reply_payload = exchange_over_nlip('verifier-agent', 'consult', payload, ticket, signing_key, trusted_keys)
    if not reply_payload['accepted']:
        raise RuntimeError('verifier rejected the audit request: ' + reply_payload['reason'])
    violation = schema_violation(reply_payload['result'], VERIFICATION_RESULT_SCHEMA)
    if violation is not None:
        raise RuntimeError('verifier result violates the schema: ' + violation)
    verifier_verdict = reply_payload['result']['verified']
    independent_verdict = rsa_equations_hold(candidate, a, b, public_params)
    return {'candidate': candidate, 'relation': {'a': a, 'b': b}, 'verifier_verified': verifier_verdict,
            'independently_recomputed': independent_verdict, 'interpretation_agrees': verifier_verdict == independent_verdict}


def expect_rejection(case, recipient_id, message_type, payload, ticket, expected_reason, signing_key, trusted_keys):
    reply_payload = exchange_over_nlip(recipient_id, message_type, payload, ticket, signing_key, trusted_keys)
    rejected_as_expected = reply_payload['accepted'] is False and reply_payload['reason'] == expected_reason
    return {'case': case, 'recipient_id': recipient_id, 'expected_reason': expected_reason,
            'accepted': reply_payload['accepted'], 'reason': reply_payload['reason'], 'as_expected': rejected_as_expected}


def load_trusted_keys(trust_registry_path):
    trusted_keys = {}
    for agent_id, public_key_hex in json.loads(pathlib.Path(trust_registry_path).read_text()).items():
        trusted_keys[agent_id] = VerifyKey(bytes.fromhex(public_key_hex))
    return trusted_keys


def main():
    parser = argparse.ArgumentParser(description='Official-NLIP-SDK auditor for a running MathSecNet.')
    parser.add_argument('--task-result', required=True, help="the Planner's final JSON result to audit")
    parser.add_argument('--public-params', required=True, help='published RSA parameters: JSON with N, e, c1, c2')
    parser.add_argument('--trust-registry', required=True, help='public keys of the statically registered agents')
    parser.add_argument('--admin-token-file', help='if given, perform the operator registration step first')
    parser.add_argument('--output', help='where to write the JSON audit report')
    args = parser.parse_args()

    task_result = json.loads(pathlib.Path(args.task_result).read_text())
    task_result_violation = schema_violation(task_result, TASK_RESULT_SCHEMA)
    if task_result_violation is not None:
        sys.exit('task result violates the schema: ' + task_result_violation)
    public_params = json.loads(pathlib.Path(args.public_params).read_text())
    trusted_keys = load_trusted_keys(args.trust_registry)

    signing_key = SigningKey.generate()
    if args.admin_token_file:
        admin_token = pathlib.Path(args.admin_token_file).read_text().strip()
        register_as_operator(admin_token, signing_key.verify_key.encode().hex())
    verifier_ticket = obtain_ticket(signing_key, 'verifier-agent')

    relation = task_result.get('selected_relation') or task_result['affine_relation']
    a = int(relation['a'])
    b = int(relation['b'])
    claimed_plaintext = task_result['recovered_plaintext']
    altered_plaintext = str(int(claimed_plaintext) + 1)
    audits = [
        audit_candidate(claimed_plaintext, a, b, verifier_ticket, signing_key, trusted_keys, public_params),
        audit_candidate(altered_plaintext, a, b, verifier_ticket, signing_key, trusted_keys, public_params),
    ]

    planner_ticket = obtain_ticket(signing_key, 'planner-agent')
    verify_payload = {'operation': 'verify_plaintext', 'candidate': claimed_plaintext, 'a': a, 'b': b}
    injected_result = {'a': a, 'b': b, 'usable': True, 'reason': 'auditor claims a linear common root'}
    malformed_payload = {'operation': 'verify_plaintext', 'candidate': 'not-a-number', 'a': a, 'b': b}
    rejections = [
        expect_rejection('verifier ticket reused at another agent', 'number-theory-agent', 'consult', verify_payload,
                         verifier_ticket, 'ticket_audience_mismatch', signing_key, trusted_keys),
        expect_rejection('authenticated auditor injects a result into the Planner', 'planner-agent', 'analysis_result',
                         injected_result, planner_ticket, 'role_denied', signing_key, trusted_keys),
        expect_rejection('malformed payload', 'verifier-agent', 'consult', malformed_payload,
                         verifier_ticket, 'schema_invalid', signing_key, trusted_keys),
    ]

    all_audits_agree = all(audit['interpretation_agrees'] for audit in audits)
    all_rejections_as_expected = all(rejection['as_expected'] for rejection in rejections)
    report = {
        'auditor_id': AUDITOR_ID,
        'implementation': 'official nlip_sdk ' + importlib.metadata.version('nlip_sdk') + ', PyNaCl, own canonical JSON',
        'claimed_plaintext_verified': audits[0]['verifier_verified'] and audits[0]['independently_recomputed'],
        'audits': audits,
        'rejections': rejections,
        'passed': all_audits_agree and all_rejections_as_expected and audits[0]['verifier_verified'],
    }
    if args.output:
        output_path = pathlib.Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(report, indent=2) + '\n')
    for audit in audits:
        print(f"audit candidate {audit['candidate']}: verifier={audit['verifier_verified']} "
              f"recomputed={audit['independently_recomputed']} agrees={audit['interpretation_agrees']}")
    for rejection in rejections:
        print(f"reject '{rejection['case']}': reason={rejection['reason']} as_expected={rejection['as_expected']}")
    print('PASSED' if report['passed'] else 'FAILED')
    if not report['passed']:
        sys.exit(1)


if __name__ == '__main__':
    main()
