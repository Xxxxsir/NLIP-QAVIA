"""This agent's verdicts on the conformance vectors, judged by protocol.judge_request. Imports nothing from src/mathsecnet.

Run from the repository root inside this directory's virtual environment:
  interop/sdk_agent/.venv/bin/python interop/sdk_agent/conformance.py --output output/conformance/sdk.json
"""
import argparse
import importlib.metadata
import json
import pathlib

from nacl.signing import VerifyKey

from jcs import canonicalize
from protocol import judge_request

DEFAULT_VECTORS_PATH = pathlib.Path(__file__).resolve().parents[2] / 'conformance' / 'vectors-1.0.json'
IMPLEMENTATION_NAME = 'sdk agent (nlip_sdk ' + importlib.metadata.version('nlip_sdk') + ')'


def run_vectors(vectors):
    """Verdicts: canonical text per canonical vector, the reason-code sequence per message vector."""
    static_verify_keys = {}
    for agent_id, public_key_hex in vectors['trust']['static_agents'].items():
        static_verify_keys[agent_id] = VerifyKey(bytes.fromhex(public_key_hex))
    center_verify_key = VerifyKey(bytes.fromhex(vectors['trust']['identity_center']))
    canonical_texts = {}
    for vector in vectors['canonical_vectors']:
        canonical_texts[vector['name']] = canonicalize(vector['document'])
    message_reasons = {}
    for vector in vectors['message_vectors']:
        seen_message_ids = set()
        reasons = []
        for body in vector['messages']:
            # A crash is a verdict too: it shows up as a mismatch instead of aborting the whole run.
            try:
                admitted, reason = judge_request(body, vector['receiver_id'], static_verify_keys, center_verify_key,
                                                 seen_message_ids, vector['now'])
            except Exception as error:
                reason = 'exception: ' + type(error).__name__
            reasons.append(reason)
        message_reasons[vector['name']] = reasons
    return {'implementation': IMPLEMENTATION_NAME, 'canonical': canonical_texts, 'messages': message_reasons}


def main():
    parser = argparse.ArgumentParser(description='Judge the conformance vectors with the SDK agent.')
    parser.add_argument('--vectors', default=str(DEFAULT_VECTORS_PATH))
    parser.add_argument('--output', default='output/conformance/sdk.json')
    args = parser.parse_args()
    verdicts = run_vectors(json.loads(pathlib.Path(args.vectors).read_text()))
    output_path = pathlib.Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(verdicts, indent=1) + '\n')
    print(f"{IMPLEMENTATION_NAME}: judged {len(verdicts['canonical'])} canonical and {len(verdicts['messages'])} "
          f'message vectors -> {output_path}')


if __name__ == '__main__':
    main()
