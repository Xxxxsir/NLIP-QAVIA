"""Post-quantum cost: the same measurements with Ed25519 and with ML-DSA-65 keys, in one run.

1. In-process, no network (median over --iterations): signing an envelope, verifying a signature, and the
   full admission check for a v1 message from a static sender and from a ticket-holding runtime sender;
   key, signature and message sizes.
2. Over HTTP against real local services (secure mode, NLIP wire, offline driver), every key of the
   deployment (agents and identity center) of one algorithm: one Verifier consult from a static sender
   and from a runtime sender that fetches a fresh ticket per message (--requests each), bytes on the wire,
   and the whole scenario-3 and scenario-4 workflows (--workflow-runs each).

Run from the repository root with the agent ports free: python -m scripts.bench_pq
Writes results/bench_pq.json. results/bench.json (scripts/bench.py) holds the Ed25519-only breakdown.
"""
import argparse
import asyncio
import functools
import json
import pathlib
import platform
import tempfile

import httpx

from scripts.bench import (HELPER_PORT, IDENTITY_CENTER_PORT, RUNTIME_SENDER_ID, SERVICE_PORTS, LocalSystem, compact_size,
                           message_latency, print_table, register_runtime_sender, time_repeatedly, wire_bytes, workflow_latency)
from scripts.generate_conformance_vectors import NOW, VERIFY_PAYLOAD, envelope, in_nlip
from src.mathsecnet.conformance import trusting_identity_center
from src.mathsecnet.security.canonical import canonical
from src.mathsecnet.security.signing import ED25519, ML_DSA_65, generate_private_key, public_key_text
from src.mathsecnet.security.ticket import issue_ticket
from src.mathsecnet.security.verify import admit_secure_request

KEY_ALGORITHMS = [ED25519, ML_DSA_65]


def in_process_costs(key_algorithm, iterations):
    planner_key = generate_private_key(key_algorithm)
    center_key = generate_private_key(key_algorithm)
    auditor_key = generate_private_key(key_algorithm)
    static_registry = {'planner-agent': planner_key.public_key()}
    unsigned_v1 = envelope('planner-agent', 'verifier-agent', 'consult', dict(VERIFY_PAYLOAD), 'bench-pq-v1')
    v1_message = dict(unsigned_v1, signature=planner_key.sign(canonical(unsigned_v1)).hex())
    auditor_ticket = issue_ticket(center_key, 'ext-auditor', public_key_text(auditor_key.public_key()), 'auditor', 'verifier-agent', NOW - 10)
    unsigned_ticket_message = envelope('ext-auditor', 'verifier-agent', 'consult', dict(VERIFY_PAYLOAD), 'bench-pq-ticket',
                                       auth_ticket=auditor_ticket)
    ticket_message = dict(unsigned_ticket_message, signature=auditor_key.sign(canonical(unsigned_ticket_message)).hex())
    signature_bytes = bytes.fromhex(v1_message['signature'])
    signing_input = canonical(unsigned_v1)

    def admit(message):
        admitted, reason, detail = admit_secure_request(message, 'verifier-agent', static_registry, set(), NOW)
        assert admitted, reason

    costs = {}
    with trusting_identity_center(public_key_text(center_key.public_key())):
        costs['sign_envelope'] = time_repeatedly(functools.partial(planner_key.sign, signing_input), iterations)
        costs['verify_signature'] = time_repeatedly(
            functools.partial(planner_key.public_key().verify, signature_bytes, signing_input), iterations)
        costs['admit_v1_static_key'] = time_repeatedly(functools.partial(admit, v1_message), iterations)
        costs['admit_v1_ticket_sender'] = time_repeatedly(functools.partial(admit, ticket_message), iterations)
    sizes = {
        'public_key_text_chars': len(public_key_text(planner_key.public_key())),
        'signature_bytes': len(signature_bytes),
        'ticket_bytes': compact_size(auditor_ticket),
        'v1_in_nlip': compact_size(in_nlip(v1_message)),
        'v1_in_nlip_with_ticket': compact_size(in_nlip(ticket_message)),
    }
    return costs, sizes


async def service_measurements(key_algorithm, requests, workflow_runs, scratch_dir):
    with LocalSystem('secure', 'nlip', scratch_dir, key_algorithm) as system:
        measurements = {
            'message_latency': {'static_sender': await message_latency(system, 'planner-agent', True, requests)},
            'wire_bytes': {'static_sender': await wire_bytes(system, 'planner-agent', True)},
        }
        await register_runtime_sender(system)
        measurements['message_latency']['ticket_sender_fresh_ticket_per_message'] = await message_latency(
            system, RUNTIME_SENDER_ID, True, requests)
        measurements['wire_bytes']['ticket_sender'] = await wire_bytes(system, RUNTIME_SENDER_ID, True)
        measurements['workflow'] = {'scenario3': await workflow_latency(workflow_runs, True, False),
                                    'scenario4_adaptive': await workflow_latency(workflow_runs, True, True)}
    return measurements


def main():
    parser = argparse.ArgumentParser(description='Post-quantum cost: Ed25519 vs ML-DSA-65.')
    parser.add_argument('--iterations', type=int, default=2000)
    parser.add_argument('--requests', type=int, default=300)
    parser.add_argument('--workflow-runs', type=int, default=20)
    parser.add_argument('--output', default='results/bench_pq.json')
    args = parser.parse_args()
    for port in SERVICE_PORTS + [IDENTITY_CENTER_PORT, HELPER_PORT]:
        try:
            httpx.get(f'http://127.0.0.1:{port}/health', timeout=1)
            raise SystemExit(f'port {port} is in use: stop the running services first')
        except httpx.TransportError:
            pass
    results = {
        'machine': {'platform': platform.platform(), 'processor': platform.processor() or platform.machine(),
                    'python': platform.python_version()},
        'parameters': {'iterations': args.iterations, 'requests': args.requests, 'workflow_runs': args.workflow_runs},
        'by_key_algorithm': {},
    }
    with tempfile.TemporaryDirectory() as scratch:
        for key_algorithm in KEY_ALGORITHMS:
            costs, sizes = in_process_costs(key_algorithm, args.iterations)
            scratch_dir = pathlib.Path(scratch) / key_algorithm
            scratch_dir.mkdir()
            services = asyncio.run(service_measurements(key_algorithm, args.requests, args.workflow_runs, scratch_dir))
            results['by_key_algorithm'][key_algorithm] = {'in_process_costs': costs, 'sizes': sizes, **services}
    output_path = pathlib.Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(results, indent=1) + '\n')
    for key_algorithm, measured in results['by_key_algorithm'].items():
        print(f'\n=== {key_algorithm}')
        print_table('in-process cost', measured['in_process_costs'])
        print_table('sizes', measured['sizes'])
        print_table('one Verifier consult over HTTP, at the client', measured['message_latency'])
        print_table('bytes on the wire', measured['wire_bytes'])
        print_table('workflow, offline driver', measured['workflow'])
    print(f'\nwrote {output_path}')


if __name__ == '__main__':
    main()
