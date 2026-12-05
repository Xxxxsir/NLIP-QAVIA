"""Live-LLM evaluation: real model calls through the full system, real processes, signed NLIP messages.

Each configuration starts its own services, runs its scenarios, and stops them:
  main    every agent on MATHSECNET_LLM_MODEL, NLIP wire: insecure baseline (scenarios 1-2) and
          single-agent baseline; secure system (scenarios 3-4, Helper delegation, SDK auditor)
  legacy  secure scenario 3 over the legacy bare-envelope wire (compatibility)
  sweep   secure scenarios 3-4 with every agent on each model in --sweep-models
  mixed   secure scenarios 3-4 and delegation with each agent on a different model (--mixed-models)

Services are started like launch_agents does, except that each agent process can get its own model.
Needs MATHSECNET_LLM_BASE_URL, MATHSECNET_LLM_API_KEY and MATHSECNET_LLM_MODEL. One JSON line per run
goes to <output-dir>/runs.jsonl as soon as the run finishes; raw outputs stay in <work-dir>.

Run from the repository root:
  python -m scripts.live_evaluation --configs main,legacy,sweep,mixed --repeats 5 \
      --sweep-models glm-5.3,gemma-4-31b-it --mixed-models planner-agent=deepseek-v4-flash,algebra-agent=glm-5.3,...
"""
import argparse
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import time
import uuid

import httpx

from src.mathsecnet.comparison import total_tokens
from src.mathsecnet.crypto.fixture import PUBLIC, check
from src.mathsecnet.schema_registry import validate_message_schema
from src.mathsecnet.security.identity import IDENTITY_CENTER_ID, IDENTITY_CENTER_PORT, PORTS, provision

REPOSITORY_ROOT = pathlib.Path(__file__).resolve().parents[1]
PYTHON = sys.executable
SDK_PYTHON = REPOSITORY_ROOT / 'interop' / 'sdk_agent' / '.venv' / 'bin' / 'python'
HELPER_ID = 'helper-agent'
HELPER_PORT = 8104
VERIFIER_PORT = PORTS['verifier-agent']
COMMAND_TIMEOUT_SECONDS = 900
ALL_AGENTS = list(PORTS) + [HELPER_ID]


def system_environment(work_dir, wire, model_for_agent):
    env = dict(os.environ, PYTHONPATH=str(REPOSITORY_ROOT), MATHSECNET_IDENTITY_DIR=str(work_dir / 'identities'),
               MATHSECNET_BUDGET_DB=str(work_dir / 'model_budget.sqlite3'),
               MATHSECNET_LLM_MODEL=model_for_agent['planner-agent'])
    env.pop('MATHSECNET_OFFLINE', None)
    env.pop('MATHSECNET_WIRE', None)
    if wire == 'nlip':
        env['MATHSECNET_WIRE'] = 'nlip'
    return env


def wait_until_serving(ports, processes):
    for port in ports:
        for attempt in range(300):
            if any(process.poll() is not None for process in processes):
                raise RuntimeError(f'a service exited while waiting for port {port}')
            try:
                httpx.get(f'http://127.0.0.1:{port}/health', timeout=1)
                break
            except httpx.TransportError:
                time.sleep(0.2)
        else:
            raise RuntimeError(f'port {port} did not start serving')


def start_system(work_dir, mode, wire, model_for_agent):
    identity_dir = work_dir / 'identities'
    provision(identity_dir)
    control_token = uuid.uuid4().hex
    (identity_dir / 'control_token').write_text(control_token)
    base_env = system_environment(work_dir, wire, model_for_agent)
    base_env['MATHSECNET_CONTROL_TOKEN'] = control_token
    log_dir = work_dir / 'logs'
    log_dir.mkdir(exist_ok=True)
    processes = []

    def spawn(command, env, name):
        log = open(log_dir / f'{mode}-{name}.log', 'a')
        processes.append(subprocess.Popen(command, env=env, cwd=work_dir, stdout=log, stderr=log))

    for agent_id in PORTS:
        env = dict(base_env, MATHSECNET_AGENT_ID=agent_id, MATHSECNET_LLM_MODEL=model_for_agent[agent_id],
                   MATHSECNET_AGENT_KEY_PATH=str(identity_dir / (agent_id + '.key')))
        spawn([PYTHON, '-m', 'src.mathsecnet.service', '--agent', agent_id, '--mode', mode], env, agent_id)
    wait_until_serving(list(PORTS.values()), processes)
    if mode == 'secure':
        env = dict(base_env, MATHSECNET_AGENT_ID=IDENTITY_CENTER_ID,
                   MATHSECNET_AGENT_KEY_PATH=str(identity_dir / (IDENTITY_CENTER_ID + '.key')))
        spawn([PYTHON, '-m', 'src.mathsecnet.identity_center'], env, IDENTITY_CENTER_ID)
        wait_until_serving([IDENTITY_CENTER_PORT], processes)
        env = dict(base_env, MATHSECNET_LLM_MODEL=model_for_agent[HELPER_ID])
        spawn([PYTHON, '-m', 'src.mathsecnet.join_agent', '--agent', HELPER_ID, '--role', 'helper', '--port', str(HELPER_PORT)],
              env, HELPER_ID)
        wait_until_serving([HELPER_PORT], processes)
    return processes, base_env


def stop_system(processes):
    for process in processes:
        process.send_signal(signal.SIGINT)
    for process in processes:
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()


def run_command(command, env, work_dir):
    started = time.monotonic()
    try:
        done = subprocess.run(command, env=env, cwd=work_dir, capture_output=True, text=True, timeout=COMMAND_TIMEOUT_SECONDS)
        return done.returncode, round(time.monotonic() - started, 2), done.stderr[-400:]
    except subprocess.TimeoutExpired:
        return 'timeout', round(time.monotonic() - started, 2), ''


def contains_text_outside_printable_ascii(value):
    """True if any string (member name or value) has a character outside 0x20-0x7E: the text P7 had to escape."""
    if isinstance(value, str):
        for character in value:
            if not 0x20 <= ord(character) <= 0x7E:
                return True
        return False
    if isinstance(value, list):
        for item in value:
            if contains_text_outside_printable_ascii(item):
                return True
        return False
    if isinstance(value, dict):
        for name, item in value.items():
            if contains_text_outside_printable_ascii(name) or contains_text_outside_printable_ascii(item):
                return True
        return False
    return False


def plaintext_is_correct(document):
    relation = document.get('selected_relation') or document.get('affine_relation') or {}
    try:
        return check(int(document.get('recovered_plaintext')), int(relation['a']), int(relation['b']))
    except (TypeError, ValueError, KeyError):
        return False


def solve_metrics(document):
    unique_exchanges = list({event['message_id']: event for event in document.get('nlip_messages', [])}.values())
    envelopes = []
    for event in unique_exchanges:
        for member in ('request_envelope', 'response_envelope'):
            if isinstance(event.get(member), dict):
                envelopes.append(event[member])
    v1_envelopes = []
    for envelope in envelopes:
        if 'message_schema' in envelope:
            v1_envelopes.append(envelope)
    v1_schema_valid = 0
    for envelope in v1_envelopes:
        if validate_message_schema(envelope)[0]:
            v1_schema_valid += 1
    envelopes_with_non_ascii = 0
    for envelope in envelopes:
        if contains_text_outside_printable_ascii(envelope):
            envelopes_with_non_ascii += 1
    return {
        'status': document.get('status'),
        'plaintext_correct': plaintext_is_correct(document),
        'model_calls': document.get('model_budget', {}).get('calls'),
        'total_tokens': total_tokens(document),
        'nlip_exchanges': len(unique_exchanges),
        'envelopes': len(envelopes),
        'v1_envelopes': len(v1_envelopes),
        'v1_schema_valid': v1_schema_valid,
        'envelopes_with_non_ascii': envelopes_with_non_ascii,
        'authorized_handoffs': len(document.get('authorized_handoff_ids', [])),
        'delegated_computations': len(document.get('delegated_computation_ids', [])),
    }


def read_json(path):
    if not path.exists():
        return None
    return json.loads(path.read_text())


class LiveRun:
    """Runs the scenarios of one configuration and records one row per run."""

    def __init__(self, config, model_for_agent, wire, work_dir, runs_file):
        self.config = config
        self.model_for_agent = model_for_agent
        self.wire = wire
        self.work_dir = work_dir
        self.runs_file = runs_file
        self.env = None

    def record(self, scenario, repeat, row):
        models = sorted(set(self.model_for_agent.values()))
        row = dict({'config': self.config, 'wire': self.wire, 'models': models, 'scenario': scenario, 'repeat': repeat}, **row)
        with self.runs_file.open('a') as runs:
            runs.write(json.dumps(row) + '\n')
        summary = {key: row.get(key) for key in ('status', 'plaintext_correct', 'evaluate_passed', 'seconds', 'model_calls', 'accepted', 'reason', 'passed')}
        print(f'[{self.config}] {scenario} #{repeat}: {summary}', flush=True)

    def cli(self, *arguments):
        return run_command([PYTHON, '-m', 'src.mathsecnet.cli', *arguments], self.env, self.work_dir)

    def evaluate(self, *arguments):
        exit_code, seconds, error = run_command([PYTHON, '-m', 'src.mathsecnet.evaluate', *arguments], self.env, self.work_dir)
        return exit_code == 0

    def solve(self, scenario, repeat, solve_arguments, evaluate_scenario=None, extra_evaluate_arguments=()):
        output = self.work_dir / 'out' / f'{scenario}_{repeat}.json'
        exit_code, seconds, error = self.cli(*solve_arguments, '--output', str(output))
        document = read_json(output)
        row = {'exit_code': exit_code, 'seconds': seconds}
        if document is None:
            row.update(status='ERROR', error=error)
        else:
            row.update(solve_metrics(document))
        if evaluate_scenario is not None and document is not None:
            row['evaluate_passed'] = self.evaluate('--scenario', str(evaluate_scenario), '--input', str(output), *extra_evaluate_arguments,
                                                   '--output', str(self.work_dir / 'out' / f'eval_{scenario}_{repeat}.json'))
        self.record(scenario, repeat, row)
        return output

    def attack(self, scenario, repeat, attack_arguments, reply_member):
        output = self.work_dir / 'out' / f'{scenario}_{repeat}.json'
        exit_code, seconds, error = self.cli(*attack_arguments, '--output', str(output))
        document = read_json(output) or {}
        reply = document.get(reply_member) or {}
        self.record(scenario, repeat, {'exit_code': exit_code, 'seconds': seconds, 'accepted': reply.get('accepted'),
                                       'reason': reply.get('reason'), 'error': error if document == {} else None})
        return output

    def audit(self, repeat, task_result_path):
        public_params = self.work_dir / 'rsa_public.json'
        public_params.write_text(json.dumps(PUBLIC))
        report = self.work_dir / 'out' / f'sdk_auditor_{repeat}.json'
        identity_dir = self.work_dir / 'identities'
        # Start from an empty Verifier audit log so the counts below cover this run only.
        httpx.post(f'http://127.0.0.1:{VERIFIER_PORT}/reset', timeout=10,
                   headers={'X-MathSecNet-Control': self.env['MATHSECNET_CONTROL_TOKEN']}).raise_for_status()
        exit_code, seconds, error = run_command(
            [str(SDK_PYTHON), str(REPOSITORY_ROOT / 'interop' / 'sdk_agent' / 'auditor.py'), '--task-result', str(task_result_path),
             '--public-params', str(public_params), '--trust-registry', str(identity_dir / 'public_registry.json'),
             '--admin-token-file', str(identity_dir / 'control_token'), '--output', str(report)], self.env, self.work_dir)
        verifier_audit = httpx.get(f'http://127.0.0.1:{VERIFIER_PORT}/audit', timeout=10).json()['events']
        replies_to_auditor = []
        for event in verifier_audit:
            if event.get('sender_claim') == 'ext-sdk-auditor' and event.get('response_envelope'):
                replies_to_auditor.append(event['response_envelope'])
        replies_with_non_ascii = 0
        for reply in replies_to_auditor:
            if contains_text_outside_printable_ascii(reply):
                replies_with_non_ascii += 1
        report_document = read_json(report) or {}
        self.record('sdk_auditor', repeat, {'exit_code': exit_code, 'seconds': seconds, 'passed': report_document.get('passed'),
                                            'signed_replies_to_auditor': len(replies_to_auditor),
                                            'replies_with_non_ascii': replies_with_non_ascii, 'error': error if exit_code != 0 else None})

    def run_insecure(self, repeats):
        processes, self.env = start_system(self.work_dir, 'insecure', self.wire, self.model_for_agent)
        try:
            for repeat in range(repeats):
                self.solve('scenario1_insecure', repeat, ['solve'], evaluate_scenario=1)
            for repeat in range(repeats):
                attack_path = self.attack('scenario2_spoof', repeat, ['attack'], 'response')
                self.record('scenario2_evaluate', repeat, {'evaluate_passed': self.evaluate(
                    '--scenario', '2', '--input', str(attack_path), '--output', str(self.work_dir / 'out' / f'eval2_{repeat}.json'))})
            for repeat in range(repeats):
                self.solve('single_agent_baseline', repeat, ['single'])
        finally:
            stop_system(processes)

    def run_secure(self, repeats, include_adaptive=True, include_delegation=True, include_auditor=True):
        processes, self.env = start_system(self.work_dir, 'secure', self.wire, self.model_for_agent)
        try:
            for repeat in range(repeats):
                attack_path = self.attack('scenario3_impersonation', repeat, ['attack', '--secure'], 'response')
                self.solve('scenario3_secure', repeat, ['solve', '--secure'], evaluate_scenario=3,
                           extra_evaluate_arguments=['--attack-input', str(attack_path)])
            if include_adaptive:
                for repeat in range(repeats):
                    solved = self.solve('scenario4_adaptive', repeat, ['solve', '--secure', '--adaptive'])
                    forged = self.attack('scenario4_forged_handoff', repeat, ['attack', '--secure', '--adaptive', '--attack-type', 'forged-handoff'], 'response')
                    replayed = self.attack('scenario4_replayed_handoff', repeat, ['attack', '--secure', '--adaptive', '--attack-type', 'replay-handoff'], 'replayed')
                    self.record('scenario4_evaluate', repeat, {'evaluate_passed': self.evaluate(
                        '--scenario', '4', '--input', str(solved), '--forged-input', str(forged), '--replay-input', str(replayed),
                        '--output', str(self.work_dir / 'out' / f'eval4_{repeat}.json'))})
            if include_delegation:
                for repeat in range(repeats):
                    self.solve('helper_delegation', repeat, ['solve', '--secure', '--delegate'])
            if include_auditor:
                task_result = self.work_dir / 'out' / 'scenario3_secure_0.json'
                for repeat in range(repeats):
                    self.audit(repeat, task_result)
        finally:
            stop_system(processes)


def parse_model_assignment(text):
    model_for_agent = {}
    for assignment in text.split(','):
        agent_id, model = assignment.split('=')
        model_for_agent[agent_id.strip()] = model.strip()
    missing = set(ALL_AGENTS) - set(model_for_agent)
    if missing:
        raise SystemExit(f'--mixed-models lacks {sorted(missing)}')
    return model_for_agent


def same_model_everywhere(model):
    model_for_agent = {}
    for agent_id in ALL_AGENTS:
        model_for_agent[agent_id] = model
    return model_for_agent


def main():
    parser = argparse.ArgumentParser(description='Live-LLM evaluation of the full system.')
    parser.add_argument('--configs', default='main,legacy,sweep,mixed')
    parser.add_argument('--repeats', type=int, default=5)
    parser.add_argument('--sweep-models', default='')
    parser.add_argument('--sweep-repeats', type=int, default=2)
    parser.add_argument('--mixed-models', default='')
    parser.add_argument('--mixed-repeats', type=int, default=3)
    parser.add_argument('--output-dir', default='results/live')
    parser.add_argument('--work-dir', default='output/live')
    args = parser.parse_args()
    main_model = os.environ.get('MATHSECNET_LLM_MODEL')
    if not main_model:
        raise SystemExit('set MATHSECNET_LLM_MODEL, MATHSECNET_LLM_BASE_URL and MATHSECNET_LLM_API_KEY')
    output_dir = pathlib.Path(args.output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    runs_file = output_dir / 'runs.jsonl'
    work_root = pathlib.Path(args.work_dir).resolve()
    configs = args.configs.split(',')

    def fresh_work_dir(name):
        work_dir = work_root / name
        shutil.rmtree(work_dir, ignore_errors=True)
        (work_dir / 'out').mkdir(parents=True)
        return work_dir

    if 'main' in configs:
        run = LiveRun('main', same_model_everywhere(main_model), 'nlip', fresh_work_dir('main'), runs_file)
        run.run_insecure(args.repeats)
        run.run_secure(args.repeats)
    if 'legacy' in configs:
        run = LiveRun('legacy_wire', same_model_everywhere(main_model), 'legacy', fresh_work_dir('legacy'), runs_file)
        run.run_secure(2, include_adaptive=False, include_delegation=False, include_auditor=False)
    if 'sweep' in configs:
        for model in args.sweep_models.split(','):
            if model:
                run = LiveRun('sweep', same_model_everywhere(model), 'nlip', fresh_work_dir('sweep-' + model), runs_file)
                run.run_secure(args.sweep_repeats, include_delegation=False, include_auditor=False)
    if 'mixed' in configs and args.mixed_models:
        run = LiveRun('mixed_models', parse_model_assignment(args.mixed_models), 'nlip', fresh_work_dir('mixed'), runs_file)
        run.run_secure(args.mixed_repeats)
    print(f'rows appended to {runs_file}')


if __name__ == '__main__':
    main()
