"""Efficiency benchmark: what signatures, tickets, schemas and the NLIP wrapper cost.

1. In-process, no network (median and 95th percentile over --iterations):
   canonical JSON, signing, schema validation, and the full admission check for a legacy (v0)
   message, a v1 message, and a v1 message from a ticket-holding sender.
2. Over HTTP against real local services, offline driver, no model (over --requests requests each):
   one verify_plaintext consult to the Verifier, measured at the client including reply verification,
   for the insecure baseline, secure legacy v0, secure v1 over NLIP, and a runtime-registered sender
   that fetches a fresh ticket for every message; ticket issuance and registration alone; bytes on the wire.
3. Whole workflow with the offline driver (over --workflow-runs runs): scenario 3 and the adaptive
   scenario 4, insecure baseline vs secure legacy wire vs secure NLIP wire.

Run from the repository root with the agent ports free: python -m scripts.bench
Writes results/bench.json.
"""
import argparse
import asyncio
import functools
import json
import os
import pathlib
import platform
import signal
import statistics
import subprocess
import sys
import tempfile
import time

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from scripts.generate_conformance_vectors import (NOW, VERIFY_PAYLOAD, conformance_vectors, envelope, in_nlip, signed, test_only_key,
                                                  ticket)
from src.mathsecnet.conformance import trusting_identity_center
from src.mathsecnet.schema_registry import validate_message_schema
from src.mathsecnet.security.canonical import canonical
from src.mathsecnet.security.verify import admit_secure_request

SERVICE_PORTS = [8100, 8101, 8102, 8103]
IDENTITY_CENTER_PORT = 8090
HELPER_PORT = 8104
RUNTIME_SENDER_ID = 'bench-auditor'


def latency_summary(samples_in_seconds):
    ordered = sorted(samples_in_seconds)
    percentile_index = min(len(ordered) - 1, int(0.95 * len(ordered)))
    return {'n': len(ordered), 'median_ms': round(statistics.median(ordered) * 1000, 3),
            'p95_ms': round(ordered[percentile_index] * 1000, 3), 'mean_ms': round(statistics.fmean(ordered) * 1000, 3)}


def time_repeatedly(operation, iterations):
    samples = []
    for iteration in range(iterations):
        started = time.perf_counter()
        operation()
        samples.append(time.perf_counter() - started)
    return latency_summary(samples)


# 1. In-process costs

def in_process_costs(iterations):
    vectors = conformance_vectors()
    static_registry = {}
    for agent_id, public_key_hex in vectors['trust']['static_agents'].items():
        static_registry[agent_id] = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
    planner_key = test_only_key('planner-agent')
    unsigned_v1 = envelope('planner-agent', 'verifier-agent', 'consult', dict(VERIFY_PAYLOAD), 'bench-v1')
    v1_message = signed(dict(unsigned_v1), 'planner-agent')
    v0_message = signed(envelope('planner-agent', 'verifier-agent', 'consult', dict(VERIFY_PAYLOAD), 'bench-v0', message_schema=None),
                        'planner-agent')
    auditor_ticket = ticket('ext-auditor', 'auditor', 'verifier-agent', 'bench-ticket')
    ticket_message = signed(envelope('ext-auditor', 'verifier-agent', 'consult', dict(VERIFY_PAYLOAD), 'bench-ticket-message',
                                     auth_ticket=auditor_ticket), 'ext-auditor')

    def admit(message):
        admitted, reason, detail = admit_secure_request(message, 'verifier-agent', static_registry, set(), NOW)
        assert admitted, reason

    def sign_envelope():
        return planner_key.sign(canonical(unsigned_v1))

    costs = {}
    with trusting_identity_center(vectors['trust']['identity_center']):
        costs['canonical_json'] = time_repeatedly(functools.partial(canonical, v1_message), iterations)
        costs['sign_envelope'] = time_repeatedly(sign_envelope, iterations)
        costs['schema_validation_v1'] = time_repeatedly(functools.partial(validate_message_schema, v1_message), iterations)
        costs['admit_v0_static_key'] = time_repeatedly(functools.partial(admit, v0_message), iterations)
        costs['admit_v1_static_key'] = time_repeatedly(functools.partial(admit, v1_message), iterations)
        costs['admit_v1_ticket_sender'] = time_repeatedly(functools.partial(admit, ticket_message), iterations)
    sizes = {
        'v0_bare_envelope': compact_size(v0_message),
        'v1_bare_envelope': compact_size(v1_message),
        'v1_in_nlip': compact_size(in_nlip(v1_message)),
        'v1_in_nlip_with_ticket': compact_size(in_nlip(ticket_message)),
    }
    return costs, sizes


def compact_size(document):
    return len(json.dumps(document, separators=(',', ':')).encode())


# 2. and 3. Real services

class LocalSystem:
    """Agents started by launch_agents (offline driver) in a scratch identity directory, with keys of key_algorithm."""

    def __init__(self, mode, wire, scratch_dir, key_algorithm='ed25519'):
        self.mode = mode
        self.wire = wire
        self.identity_dir = scratch_dir / 'identities'
        self.env = dict(os.environ, MATHSECNET_OFFLINE='1', MATHSECNET_IDENTITY_DIR=str(self.identity_dir),
                        MATHSECNET_KEY_ALGORITHM=key_algorithm)
        self.env.pop('MATHSECNET_WIRE', None)
        if wire == 'nlip':
            self.env['MATHSECNET_WIRE'] = 'nlip'
        self.log = open(scratch_dir / f'launcher-{mode}-{wire}.log', 'w')
        self.launcher = None

    def __enter__(self):
        self.launcher = subprocess.Popen([sys.executable, '-m', 'src.mathsecnet.launch_agents', '--mode', self.mode],
                                         env=self.env, stdout=self.log, stderr=self.log)
        ports = list(SERVICE_PORTS)
        if self.mode == 'secure':
            ports += [IDENTITY_CENTER_PORT, HELPER_PORT]
        for port in ports:
            for attempt in range(300):
                if self.launcher.poll() is not None:
                    raise RuntimeError('launcher exited; see its log')
                try:
                    httpx.get(f'http://127.0.0.1:{port}/health', timeout=1)
                    break
                except httpx.TransportError:
                    time.sleep(0.2)
        # This benchmark process acts as the agents it measures, in the same environment the services use.
        os.environ.pop('MATHSECNET_WIRE', None)
        os.environ.update(self.env)
        return self

    def __exit__(self, *exception_details):
        self.launcher.send_signal(signal.SIGINT)
        self.launcher.wait(timeout=20)

    def act_as(self, agent_id):
        os.environ['MATHSECNET_AGENT_ID'] = agent_id
        os.environ['MATHSECNET_AGENT_KEY_PATH'] = str(self.identity_dir / (agent_id + '.key'))

    def control_token(self):
        return (self.identity_dir / 'control_token').read_text().strip()


async def timed_requests(send_one, requests):
    for warm_up in range(10):
        await send_one()
    samples = []
    for request in range(requests):
        started = time.perf_counter()
        await send_one()
        samples.append(time.perf_counter() - started)
    return latency_summary(samples)


async def message_latency(system, sender_id, secure, requests):
    from src.mathsecnet.communication.nlip_client import send
    system.act_as(sender_id)

    async def send_one():
        reply = await send(sender_id, 'verifier-agent', 'consult', dict(VERIFY_PAYLOAD), secure)
        assert reply['accepted'], reply['reason']

    return await timed_requests(send_one, requests)


async def wire_bytes(system, sender_id, secure):
    """Bytes of one request body and its reply body, exactly as sent over HTTP."""
    from src.mathsecnet.communication.nlip_client import make_envelope, request_service_ticket
    from src.mathsecnet.communication.nlip_wire import nlip_wire_enabled, wrap_in_nlip
    from src.mathsecnet.schema_registry import MESSAGE_SCHEMA_ID
    system.act_as(sender_id)
    fields = {}
    if nlip_wire_enabled():
        fields['message_schema'] = MESSAGE_SCHEMA_ID
    if sender_id == RUNTIME_SENDER_ID:
        fields['auth_ticket'] = await request_service_ticket(sender_id, 'verifier-agent')
    request = make_envelope(sender_id, 'verifier-agent', 'consult', dict(VERIFY_PAYLOAD), secure, **fields)
    body = request
    if nlip_wire_enabled():
        body = wrap_in_nlip(request, request.get('message_schema'))
    encoded = json.dumps(body, separators=(',', ':')).encode()
    async with httpx.AsyncClient(timeout=30) as client:
        response = await client.post('http://127.0.0.1:8103/nlip', content=encoded, headers={'Content-Type': 'application/json'})
    return {'request_bytes': len(encoded), 'reply_bytes': len(response.content)}


async def register_runtime_sender(system):
    from src.mathsecnet.join_agent import generate_own_key, register_as_operator
    from src.mathsecnet.security.signing import public_key_text
    private_key, key_path = generate_own_key(RUNTIME_SENDER_ID)
    public_key = public_key_text(private_key.public_key())
    register_as_operator(RUNTIME_SENDER_ID, public_key, 'auditor', None, system.control_token())
    return public_key


async def identity_center_latency(system, public_key_hex, requests):
    from src.mathsecnet.communication.nlip_client import request_service_ticket
    system.act_as(RUNTIME_SENDER_ID)

    async def issue_one():
        await request_service_ticket(RUNTIME_SENDER_ID, 'verifier-agent')

    async def register_one():
        async with httpx.AsyncClient(timeout=10) as client:
            response = await client.post(f'http://127.0.0.1:{IDENTITY_CENTER_PORT}/register', headers={'X-MathSecNet-Control': system.control_token()},
                                         json={'agent_id': RUNTIME_SENDER_ID, 'public_key': public_key_hex, 'role': 'auditor'})
            response.raise_for_status()

    return {'ticket_issuance': await timed_requests(issue_one, requests), 'registration': await timed_requests(register_one, requests)}


async def workflow_latency(runs, secure, adaptive):
    from src.mathsecnet.cli import reset_services, run_solve
    samples = []
    exchanges = []
    for run in range(runs):
        await reset_services()
        started = time.perf_counter()
        result = await run_solve(secure, adaptive)
        samples.append(time.perf_counter() - started)
        assert result['status'] == 'VERIFIED'
        exchanges.append(len(result['nlip_messages']))
    summary = latency_summary(samples)
    summary['nlip_exchanges'] = statistics.median(exchanges)
    return summary


async def service_measurements(requests, workflow_runs, scratch_root):
    measurements = {'message_latency': {}, 'wire_bytes': {}, 'workflow': {}}
    configurations = [('insecure', 'legacy'), ('secure', 'legacy'), ('secure', 'nlip')]
    for mode, wire in configurations:
        name = f'{mode}_{wire}'
        scratch_dir = scratch_root / name
        scratch_dir.mkdir()
        with LocalSystem(mode, wire, scratch_dir) as system:
            secure = mode == 'secure'
            measurements['message_latency'][name + '_static_sender'] = await message_latency(system, 'planner-agent', secure, requests)
            measurements['wire_bytes'][name + '_static_sender'] = await wire_bytes(system, 'planner-agent', secure)
            if secure and wire == 'nlip':
                public_key_hex = await register_runtime_sender(system)
                measurements['message_latency'][name + '_ticket_sender_fresh_ticket_per_message'] = await message_latency(
                    system, RUNTIME_SENDER_ID, True, requests)
                measurements['wire_bytes'][name + '_ticket_sender'] = await wire_bytes(system, RUNTIME_SENDER_ID, True)
                measurements['identity_center'] = await identity_center_latency(system, public_key_hex, requests)
            measurements['workflow'][name + '_scenario3'] = await workflow_latency(workflow_runs, secure, False)
            measurements['workflow'][name + '_scenario4_adaptive'] = await workflow_latency(workflow_runs, secure, True)
    return measurements


def print_table(title, rows):
    print(f'\n{title}')
    for name, values in rows.items():
        print(f'  {name:62} {values}')


def main():
    parser = argparse.ArgumentParser(description='Efficiency benchmark.')
    parser.add_argument('--iterations', type=int, default=2000)
    parser.add_argument('--requests', type=int, default=300)
    parser.add_argument('--workflow-runs', type=int, default=20)
    parser.add_argument('--output', default='results/bench.json')
    args = parser.parse_args()
    for port in SERVICE_PORTS + [IDENTITY_CENTER_PORT, HELPER_PORT]:
        try:
            httpx.get(f'http://127.0.0.1:{port}/health', timeout=1)
            raise SystemExit(f'port {port} is in use: stop the running services first')
        except httpx.TransportError:
            pass
    costs, sizes = in_process_costs(args.iterations)
    with tempfile.TemporaryDirectory() as scratch:
        services = asyncio.run(service_measurements(args.requests, args.workflow_runs, pathlib.Path(scratch)))
    results = {
        'machine': {'platform': platform.platform(), 'processor': platform.processor() or platform.machine(),
                    'python': platform.python_version()},
        'parameters': {'iterations': args.iterations, 'requests': args.requests, 'workflow_runs': args.workflow_runs},
        'in_process_costs': costs,
        'document_bytes': sizes,
        **services,
    }
    output_path = pathlib.Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(results, indent=1) + '\n')
    print_table('in-process cost per message', costs)
    print_table('document bytes (compact JSON)', sizes)
    print_table('one Verifier consult over HTTP, at the client', services['message_latency'])
    print_table('bytes on the wire', services['wire_bytes'])
    print_table('identity center', services['identity_center'])
    print_table('workflow, offline driver', services['workflow'])
    print(f'\nwrote {output_path}')


if __name__ == '__main__':
    main()
