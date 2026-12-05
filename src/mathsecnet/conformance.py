"""The reference implementation's verdicts on the conformance vectors (conformance/vectors-1.0.json).

A message vector is judged exactly as a secure /nlip receiver judges a request before role policy:
the handler's NLIP unwrapping, then admit_secure_request, the function dispatch() calls.

Command line: python -m src.mathsecnet.conformance [--vectors FILE] [--output FILE]
"""
import argparse
import contextlib
import json
import os
import pathlib
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .communication.nlip_wire import is_nlip_message, unwrap_structured_content
from .security.canonical import canonical
from .security.verify import admit_secure_request

DEFAULT_VECTORS_PATH = pathlib.Path(__file__).resolve().parents[2] / 'conformance' / 'vectors-1.0.json'
IMPLEMENTATION_NAME = 'reference (src/mathsecnet)'


@contextlib.contextmanager
def trusting_identity_center(center_public_key_hex):
    """Receivers read the identity-center key from MATHSECNET_IDENTITY_DIR; point it at the vectors' center key."""
    previous_identity_dir = os.environ.get('MATHSECNET_IDENTITY_DIR')
    with tempfile.TemporaryDirectory() as trust_dir:
        (pathlib.Path(trust_dir) / 'identity_center.pub').write_text(center_public_key_hex)
        os.environ['MATHSECNET_IDENTITY_DIR'] = trust_dir
        try:
            yield
        finally:
            if previous_identity_dir is None:
                del os.environ['MATHSECNET_IDENTITY_DIR']
            else:
                os.environ['MATHSECNET_IDENTITY_DIR'] = previous_identity_dir


def judge_request_body(body, receiver_id, static_registry, replay_store, now):
    """Reason code a secure receiver gives one request body ('authenticated' = admitted)."""
    envelope = body
    if is_nlip_message(body):
        envelope = unwrap_structured_content(body)
        if envelope is None:
            return 'unsupported_nlip_content'
    admitted, reason, detail = admit_secure_request(envelope, receiver_id, static_registry, replay_store, now)
    return reason


def run_vectors(vectors):
    """Verdicts: canonical text per canonical vector, the reason-code sequence per message vector."""
    static_registry = {}
    for agent_id, public_key_hex in vectors['trust']['static_agents'].items():
        static_registry[agent_id] = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
    canonical_texts = {}
    for vector in vectors['canonical_vectors']:
        canonical_texts[vector['name']] = canonical(vector['document']).decode('ascii')
    message_reasons = {}
    with trusting_identity_center(vectors['trust']['identity_center']):
        for vector in vectors['message_vectors']:
            replay_store = set()
            reasons = []
            for body in vector['messages']:
                # A crash is a verdict too: it shows up as a mismatch instead of aborting the whole run.
                try:
                    reasons.append(judge_request_body(body, vector['receiver_id'], static_registry, replay_store, vector['now']))
                except Exception as error:
                    reasons.append('exception: ' + type(error).__name__)
            message_reasons[vector['name']] = reasons
    return {'implementation': IMPLEMENTATION_NAME, 'canonical': canonical_texts, 'messages': message_reasons}


def main():
    parser = argparse.ArgumentParser(description='Judge the conformance vectors with the reference implementation.')
    parser.add_argument('--vectors', default=str(DEFAULT_VECTORS_PATH))
    parser.add_argument('--output', default='output/conformance/reference.json')
    args = parser.parse_args()
    verdicts = run_vectors(json.loads(pathlib.Path(args.vectors).read_text()))
    output_path = pathlib.Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(verdicts, indent=1) + '\n')
    print(f"{IMPLEMENTATION_NAME}: judged {len(verdicts['canonical'])} canonical and {len(verdicts['messages'])} "
          f'message vectors -> {output_path}')


if __name__ == '__main__':
    main()
