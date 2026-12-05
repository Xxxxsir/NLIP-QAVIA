"""Turn the evaluation artifacts in results/ into the tables of results/README.md.

Inputs (each produced by its own script; see results/README.md): results/live/runs.jsonl,
results/bench.json, results/bench_pq.json, results/attack_matrix.json, results/lifecycle.json,
results/differential.json and the conformance verdicts of both implementations (recomputed here).

Run from the repository root: python -m scripts.summarize_results
"""
import json
import pathlib
import statistics
import subprocess
import tempfile

from scripts.compare_conformance import DEFAULT_VECTORS_PATH, mismatches
from src.mathsecnet.conformance import run_vectors

RESULTS = pathlib.Path('results')
SDK_AGENT_PYTHON = pathlib.Path('interop/sdk_agent/.venv/bin/python')
SOLVE_SCENARIOS = [
    ('main', 'scenario1_insecure', 'insecure baseline, multi-agent (scenario 1)'),
    ('main', 'single_agent_baseline', 'single-agent baseline (no messages)'),
    ('main', 'scenario3_secure', 'secure, multi-agent (scenario 3)'),
    ('main', 'scenario4_adaptive', 'secure, adaptive with ownership handoff (scenario 4)'),
    ('main', 'helper_delegation', 'secure, GCD delegated to the runtime-joined Helper'),
    ('legacy_wire', 'scenario3_secure', 'secure scenario 3 over the legacy wire'),
    ('mixed_models', 'scenario3_secure', 'secure scenario 3, a different model per agent'),
    ('mixed_models', 'scenario4_adaptive', 'secure scenario 4, a different model per agent'),
    ('mixed_models', 'helper_delegation', 'delegation, a different model per agent'),
]
LIVE_ATTACKS = [
    ('main', 'scenario2_spoof', 'spoofed sender, insecure baseline'),
    ('main', 'scenario3_impersonation', 'impersonation, secure'),
    ('main', 'scenario4_forged_handoff', 'forged handoff, secure'),
    ('main', 'scenario4_replayed_handoff', 'replayed handoff, secure'),
    ('mixed_models', 'scenario3_impersonation', 'impersonation, secure, mixed models'),
]


def median_or_dash(values):
    present = []
    for value in values:
        if value is not None:
            present.append(value)
    if not present:
        return '–'
    middle = round(statistics.median(present), 1)
    if middle == int(middle):
        return int(middle)
    return middle


def table(header, rows):
    lines = ['| ' + ' | '.join(header) + ' |', '|' + '---|' * len(header)]
    for row in rows:
        lines.append('| ' + ' | '.join(str(cell) for cell in row) + ' |')
    return '\n'.join(lines) + '\n'


def load_live_rows(file_name='runs.jsonl'):
    path = RESULTS / 'live' / file_name
    rows = []
    if path.exists():
        for line in path.read_text().splitlines():
            rows.append(json.loads(line))
    return rows


def select(rows, config, scenario, models=None):
    selected = []
    for row in rows:
        if row['config'] == config and row['scenario'] == scenario and (models is None or row['models'] == models):
            selected.append(row)
    return selected


def solved(row):
    return row.get('status') == 'VERIFIED' and row.get('plaintext_correct') is True


def solve_row(label, runs):
    successes = sum(1 for run in runs if solved(run))
    evaluated = [run for run in runs if 'evaluate_passed' in run]
    evaluate_cell = '–'
    if evaluated:
        evaluate_cell = f"{sum(1 for run in evaluated if run['evaluate_passed'])}/{len(evaluated)}"
    v1_total = sum(run.get('v1_envelopes') or 0 for run in runs)
    v1_valid = sum(run.get('v1_schema_valid') or 0 for run in runs)
    protocol_step = '–'
    if 'delegat' in label.lower():
        protocol_step = f"delegation {sum(1 for run in runs if (run.get('delegated_computations') or 0) > 0)}/{len(runs)}"
    elif 'adaptive' in label.lower() or 'scenario 4' in label.lower():
        protocol_step = f"handoff {sum(1 for run in runs if (run.get('authorized_handoffs') or 0) > 0)}/{len(runs)}"
    return [label, len(runs), f'{successes}/{len(runs)}', evaluate_cell,
            median_or_dash([run.get('seconds') for run in runs]),
            median_or_dash([run.get('model_calls') for run in runs]),
            median_or_dash([run.get('total_tokens') for run in runs]),
            median_or_dash([run.get('nlip_exchanges') for run in runs]),
            f'{v1_valid}/{v1_total}' if v1_total else '–',
            sum(run.get('envelopes_with_non_ascii') or 0 for run in runs),
            protocol_step]


def live_section(rows):
    if not rows:
        return '_No live runs recorded yet._\n'
    main_models = set()
    for row in rows:
        if row['config'] == 'main':
            main_models.update(row['models'])
    text = f"Model for every agent in the main runs: `{', '.join(sorted(main_models))}`.\n\n"
    header = ['configuration', 'runs', 'verified + correct', 'evaluator passed', 'median s', 'median model calls',
              'median tokens', 'median exchanges', 'v1 envelopes schema-valid', 'envelopes with non-ASCII text',
              'required protocol step performed']
    table_rows = []
    for config, scenario, label in SOLVE_SCENARIOS:
        runs = select(rows, config, scenario)
        if runs:
            table_rows.append(solve_row(label, runs))
    for config, label in (('main', 'scenario 4'), ('mixed_models', 'scenario 4, mixed models')):
        evaluations = select(rows, config, 'scenario4_evaluate')
        if evaluations:
            passed = sum(1 for run in evaluations if run.get('evaluate_passed'))
            table_rows.append([f'{label}: evaluator (handoff performed, forged and replayed handoff rejected)', len(evaluations), '–',
                               f'{passed}/{len(evaluations)}'] + ['–'] * 7)
    text += table(header, table_rows)
    attack_rows = []
    for config, scenario, label in LIVE_ATTACKS:
        runs = select(rows, config, scenario)
        if runs:
            # A replay needs a captured handoff; runs whose planner skipped the handoff had nothing to replay.
            attempted = [run for run in runs if run.get('exit_code') == 0]
            accepted = sum(1 for run in attempted if run.get('accepted'))
            reasons = sorted({str(run.get('reason')) for run in attempted})
            attack_rows.append([label, len(attempted), len(runs) - len(attempted), f'{accepted}/{len(attempted)}', ', '.join(reasons)])
    text += '\nAttacks during the live runs:\n\n'
    text += table(['attack', 'attempted', 'not run (no handoff to capture)', 'accepted', 'reasons'], attack_rows)
    sweep_rows = []
    sweep_models = sorted({row['models'][0] for row in rows if row['config'] == 'sweep'})
    for model in sweep_models:
        for scenario in ('scenario3_secure', 'scenario4_adaptive'):
            runs = select(rows, 'sweep', scenario, [model])
            if runs:
                sweep_rows.append([model, scenario, f'{sum(1 for run in runs if solved(run))}/{len(runs)}',
                                   median_or_dash([run.get('seconds') for run in runs]),
                                   median_or_dash([run.get('model_calls') for run in runs]),
                                   f"{sum(run.get('v1_schema_valid') or 0 for run in runs)}/{sum(run.get('v1_envelopes') or 0 for run in runs)}"])
    if sweep_rows:
        text += '\nEvery agent on one other model (secure, NLIP wire):\n\n'
        text += table(['model', 'scenario', 'verified + correct', 'median s', 'median model calls', 'v1 envelopes schema-valid'], sweep_rows)
    mixed = [row for row in rows if row['config'] == 'mixed_models']
    if mixed:
        text += f"\nMixed-model runs used these models across the agents: `{', '.join(mixed[0]['models'])}`.\n"
    auditor_rows = []
    for config in ('main', 'mixed_models'):
        runs = select(rows, config, 'sdk_auditor')
        if runs:
            auditor_rows.append([config, len(runs), f"{sum(1 for run in runs if run.get('passed'))}/{len(runs)}",
                                 sum(run.get('signed_replies_to_auditor') or 0 for run in runs),
                                 sum(run.get('replies_with_non_ascii') or 0 for run in runs)])
    if auditor_rows:
        text += '\nIndependent SDK auditor against live LLM agents:\n\n'
        text += table(['configuration', 'runs', 'PASSED', 'signed replies verified', 'of which carry non-ASCII model text'], auditor_rows)
    return text


def tool_scoping_section(rows_after_fix):
    rows_before_fix = load_live_rows('runs_before_tool_scoping_fix.jsonl')
    if not rows_before_fix:
        return ''
    text = ('The first complete live run found a defect in the reference agents: a specialist was offered every tool '
            'of its role, and its result was whatever tool it called last. With `nemotron-3-super-120b-a12b` as the Number '
            'Theory agent, the model called `polynomial_gcd` and then `recommend_relation`, so the GCD result lost its '
            '`usable` member. Algebra rejected the feedback built from it with `schema_invalid` (`$.payload.usable`), and '
            'the Planner, lacking a well-formed failure, could not hand ownership over. The fix offers each specialist '
            'only the tool its operation requires (`agents/specialist_runtime.REQUIRED_TOOL`); the runs above use it. '
            'Adaptive scenario 4 before and after:\n\n')
    table_rows = []
    for config in ('main', 'sweep', 'mixed_models'):
        row = [config]
        for rows in (rows_before_fix, rows_after_fix):
            runs = []
            for run in rows:
                if run['config'] == config and run['scenario'] == 'scenario4_adaptive':
                    runs.append(run)
            handoffs = sum(1 for run in runs if (run.get('authorized_handoffs') or 0) > 0)
            valid = sum(run.get('v1_schema_valid') or 0 for run in runs)
            total = sum(run.get('v1_envelopes') or 0 for run in runs)
            row += [f'{handoffs}/{len(runs)}', f'{valid}/{total}']
        table_rows.append(row)
    text += table(['configuration', 'before: handoff performed', 'before: v1 envelopes schema-valid',
                   'after: handoff performed', 'after: v1 envelopes schema-valid'], table_rows)
    text += ('\nThe other missing handoffs in the recorded runs have different causes. Before the fix, one main run\'s '
             'Planner model skipped the handoff step and went straight to the next relation. After the fix, in one '
             '`glm-5.3` run the first handoff request was most likely cut off by the client\'s 180 s request timeout while '
             'the new owner\'s model was still working (the trace has an unexplained 183 s gap): the transfer was '
             'committed once, the Algebra agent\'s three retries were refused with `not_current_owner`, and the run '
             'still verified. Every recovery in every configuration, before and after, was verified and correct.\n')
    return text


def conformance_section():
    vectors = json.loads(DEFAULT_VECTORS_PATH.read_text())
    total = len(vectors['canonical_vectors']) + len(vectors['message_vectors'])
    reference_mismatches = len(mismatches(vectors, run_vectors(vectors)))
    with tempfile.TemporaryDirectory() as scratch:
        verdicts_path = pathlib.Path(scratch) / 'sdk.json'
        subprocess.run([str(SDK_AGENT_PYTHON), 'interop/sdk_agent/conformance.py', '--output', str(verdicts_path)], check=True,
                       capture_output=True)
        sdk_mismatches = len(mismatches(vectors, json.loads(verdicts_path.read_text())))
    rows = [['reference (src/mathsecnet)', f'{total - reference_mismatches}/{total}'],
            ['independent SDK agent (nlip-sdk 0.1.3)', f'{total - sdk_mismatches}/{total}']]
    text = table(['implementation', 'conformance vectors matched'], rows)
    differential_path = RESULTS / 'differential.json'
    if differential_path.exists():
        differential = json.loads(differential_path.read_text())
        detection = differential.get('detection_check', {})
        text += '\n' + table(['differential test (seed %d)' % differential['seed'], 'agreement'], [
            ['mutated message cases', f"{differential['message_cases_in_agreement']}/{differential['message_cases']}"
                                      f" ({differential['messages_judged']} messages)"],
            ['random documents, canonical JSON', f"{differential['canonical_documents_in_agreement']}/{differential['canonical_documents']}"],
            ['same cases, SDK with its pre-fix string encoder (detection check)',
             f"{detection.get('message_cases_disagreeing', '–')} message cases and {detection.get('documents_disagreeing', '–')} documents disagree"],
        ])
        reasons = ', '.join(f'`{reason}` {count}' for reason, count in differential['reason_distribution'].items())
        text += f'\nReason codes reached by the differential cases: {reasons}.\n'
    return text


def attack_section():
    path = RESULTS / 'attack_matrix.json'
    if not path.exists():
        return '_Attack matrix not run yet._\n'
    rows = []
    for row in json.loads(path.read_text()):
        baseline = describe_attack_outcome(row['insecure_baseline'])
        secure = describe_attack_outcome(row['secure_system'])
        verdict = {True: '✓', False: '✗', None: 'known limitation'}[row['secure_as_specified']]
        ml_dsa_verdict = {True: '✓', False: '✗', None: 'known limitation'}[row['secure_ml_dsa_65_as_specified']]
        rows.append([row['description'], baseline, secure, verdict, ml_dsa_verdict])
    return table(['attack', 'insecure baseline', 'secure system (Ed25519)', 'as specified', 'as specified with ML-DSA-65'], rows)


def describe_attack_outcome(outcome):
    if outcome['accepted'] is None:
        return 'n/a (' + outcome['reason'] + ')'
    if outcome['accepted']:
        return 'accepted'
    return 'rejected: `' + outcome['reason'] + '`'


def bench_section():
    path = RESULTS / 'bench.json'
    if not path.exists():
        return '_Benchmark not run yet._\n'
    bench = json.loads(path.read_text())
    machine = bench['machine']
    text = f"Machine: {machine['platform']}, {machine['processor']}, Python {machine['python']}. Parameters: {bench['parameters']}.\n\n"
    rows = []
    for name, summary in bench['in_process_costs'].items():
        rows.append([name, round(summary['median_ms'] * 1000), round(summary['p95_ms'] * 1000)])
    text += 'Per-message cost, in process:\n\n' + table(['operation', 'median µs', 'p95 µs'], rows)
    rows = []
    for name, summary in bench['message_latency'].items():
        rows.append([name, round(summary['median_ms'], 1), round(summary['p95_ms'], 1)])
    for name, summary in bench['identity_center'].items():
        rows.append(['identity center: ' + name, round(summary['median_ms'], 1), round(summary['p95_ms'], 1)])
    text += '\nOne Verifier consult over local HTTP, measured at the client (includes reply verification):\n\n'
    text += table(['configuration', 'median ms', 'p95 ms'], rows)
    rows = []
    for name, sizes in bench['wire_bytes'].items():
        rows.append([name, sizes['request_bytes'], sizes['reply_bytes']])
    text += '\nBytes on the wire for that consult:\n\n' + table(['configuration', 'request bytes', 'reply bytes'], rows)
    rows = []
    for name, summary in bench['workflow'].items():
        rows.append([name, round(summary['median_ms'], 1), round(summary['p95_ms'], 1), int(summary['nlip_exchanges'])])
    text += '\nWhole workflow with the offline driver (no model):\n\n'
    text += table(['configuration', 'median ms', 'p95 ms', 'exchanges'], rows)
    workflow = bench['workflow']
    added_ms = workflow['secure_nlip_scenario3']['median_ms'] - workflow['insecure_legacy_scenario3']['median_ms']
    live_runs = select(load_live_rows(), 'main', 'scenario3_secure')
    if live_runs:
        live_seconds = statistics.median(run['seconds'] for run in live_runs)
        text += (f'\nAuthentication, schemas and the NLIP wrapper add {added_ms:.1f} ms to the whole scenario 3 workflow '
                 f'(secure NLIP vs insecure legacy, offline driver); a live scenario 3 run takes a median {live_seconds:.1f} s, '
                 f'so the added cost is {100 * added_ms / 1000 / live_seconds:.3f} % of it.\n')
    return text


def post_quantum_section():
    path = RESULTS / 'bench_pq.json'
    if not path.exists():
        return '_Post-quantum benchmark not run yet._\n'
    bench = json.loads(path.read_text())
    ed25519 = bench['by_key_algorithm']['ed25519']
    ml_dsa = bench['by_key_algorithm']['ml-dsa-65']
    text = (f"Same run, same machine ({bench['machine']['platform']}). Parameters: {bench['parameters']}. "
            'Every key of the deployment, the identity center\'s included, uses the algorithm of the column.\n\n')
    rows = []
    for name in ed25519['in_process_costs']:
        rows.append([name + ' (µs, median)', round(ed25519['in_process_costs'][name]['median_ms'] * 1000),
                     round(ml_dsa['in_process_costs'][name]['median_ms'] * 1000)])
    for name in ed25519['message_latency']:
        rows.append(['HTTP consult, ' + name + ' (ms, median)', round(ed25519['message_latency'][name]['median_ms'], 1),
                     round(ml_dsa['message_latency'][name]['median_ms'], 1)])
    for name in ed25519['workflow']:
        rows.append(['workflow ' + name + ' (ms, median)', round(ed25519['workflow'][name]['median_ms'], 1),
                     round(ml_dsa['workflow'][name]['median_ms'], 1)])
    for name in ed25519['sizes']:
        rows.append([name, ed25519['sizes'][name], ml_dsa['sizes'][name]])
    for name in ed25519['wire_bytes']:
        rows.append(['wire bytes, ' + name + ' (request / reply)',
                     f"{ed25519['wire_bytes'][name]['request_bytes']} / {ed25519['wire_bytes'][name]['reply_bytes']}",
                     f"{ml_dsa['wire_bytes'][name]['request_bytes']} / {ml_dsa['wire_bytes'][name]['reply_bytes']}"])
    return text + table(['measure', 'Ed25519', 'ML-DSA-65'], rows)


def lifecycle_section():
    path = RESULTS / 'lifecycle.json'
    if not path.exists():
        return '_Lifecycle demo not run yet._\n'
    rows = []
    for step in json.loads(path.read_text()):
        key = ''
        if 'key_epoch' in step:
            key = f"epoch {step['key_epoch']}, {step['key_algorithm']}"
        verdict = 'accepted' if step['accepted'] else 'rejected'
        rows.append([step['step'], key, f"{verdict}: `{step['reason']}`", '✓' if step['as_expected'] else '✗'])
    text = ('One runtime auditor identity, live services (offline driver, NLIP wire), no agent restarted; a thief '
            'holds the keys and tickets the auditor retires (`python -m scripts.lifecycle_demo`).\n\n')
    return text + table(['step', 'key', 'Verifier / identity center', 'as expected'], rows)


CODE_GROUPS = [
    ('JSON Schemas (core + rsa)', 'schemas', '*.json'),
    ('reference implementation', 'src/mathsecnet', '*.py'),
    ('independent SDK agent', 'interop/sdk_agent', '*.py'),
    ('tests', 'tests', '*.py'),
    ('evaluation and tooling scripts', 'scripts', '*.py'),
]


def non_blank_lines(path):
    count = 0
    for line in path.read_text().splitlines():
        if line.strip():
            count += 1
    return count


def code_size_section():
    rows = []
    for label, directory, pattern in CODE_GROUPS:
        files = []
        for path in sorted(pathlib.Path(directory).rglob(pattern)):
            if '.venv' not in path.parts and '__pycache__' not in path.parts:
                files.append(path)
        rows.append([label, len(files), sum(non_blank_lines(path) for path in files)])
    rows.append(['SPEC.md', 1, non_blank_lines(pathlib.Path('SPEC.md'))])
    return table(['component', 'files', 'non-blank lines'], rows)


def main():
    sections = [
        '# Evaluation results\n',
        'Generated by `python -m scripts.summarize_results` from the artifacts in this directory. '
        'How to reproduce each artifact is listed at the end.\n',
        '## 1. Live LLM runs (real model calls, real processes)\n', live_section(load_live_rows()),
        '\n### Finding: tool scoping\n', tool_scoping_section(load_live_rows()),
        '\n## 2. Independent implementations: conformance and differential testing\n', conformance_section(),
        '\n## 3. Attack matrix (offline driver, NLIP wire, end to end)\n', attack_section(),
        '\n## 4. Efficiency\n', bench_section(),
        '\n### Post-quantum signatures: Ed25519 vs ML-DSA-65\n', post_quantum_section(),
        '\n## 5. Key lifecycle (rotation to post-quantum keys, revocation, recovery)\n', lifecycle_section(),
        '\n## 6. Code size\n', code_size_section(),
        '\n## Reproduce\n',
        '```bash\n'
        'MATHSECNET_LLM_BASE_URL=... MATHSECNET_LLM_API_KEY=... MATHSECNET_LLM_MODEL=... .venv/bin/python -m scripts.live_evaluation  # see its --help\n'
        '.venv/bin/python -m scripts.differential_test\n'
        '.venv/bin/python -m scripts.attack_matrix\n'
        '.venv/bin/python -m scripts.bench\n'
        '.venv/bin/python -m scripts.bench_pq\n'
        'MATHSECNET_OFFLINE=1 MATHSECNET_WIRE=nlip .venv/bin/python -m src.mathsecnet.launch_agents --mode secure &  # then:\n'
        'MATHSECNET_OFFLINE=1 MATHSECNET_WIRE=nlip .venv/bin/python -m scripts.lifecycle_demo --output results/lifecycle.json\n'
        '.venv/bin/python -m scripts.summarize_results\n'
        '```\n',
    ]
    (RESULTS / 'README.md').write_text('\n'.join(sections))
    print('wrote results/README.md')


if __name__ == '__main__':
    main()
