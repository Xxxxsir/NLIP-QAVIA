"""Compare implementations' verdict files with the expected verdicts of the conformance vectors.

Prints a summary, writes a per-vector Markdown table, and exits non-zero on any disagreement.
Run from the repository root:
  python -m scripts.compare_conformance output/conformance/reference.json output/conformance/sdk.json
"""
import argparse
import json
import pathlib
import sys

DEFAULT_VECTORS_PATH = pathlib.Path(__file__).resolve().parents[1] / 'conformance' / 'vectors-1.0.json'


def expected_verdicts(vectors):
    canonical_texts = {}
    for vector in vectors['canonical_vectors']:
        canonical_texts[vector['name']] = vector['canonical']
    message_reasons = {}
    for vector in vectors['message_vectors']:
        message_reasons[vector['name']] = vector['expected_reasons']
    return {'canonical': canonical_texts, 'messages': message_reasons}


def mismatches(vectors, verdicts):
    """(kind, vector name, expected, actual) for every vector where verdicts differ from the expected verdict."""
    expected = expected_verdicts(vectors)
    differences = []
    for kind in ('canonical', 'messages'):
        for name, expected_verdict in expected[kind].items():
            actual_verdict = verdicts[kind].get(name)
            if actual_verdict != expected_verdict:
                differences.append((kind, name, expected_verdict, actual_verdict))
    return differences


def show(verdict):
    if isinstance(verdict, list):
        return ', '.join(verdict)
    return f'`{verdict}`'


def markdown_table(vectors, all_verdicts):
    implementation_names = []
    for verdicts in all_verdicts:
        implementation_names.append(verdicts['implementation'])
    header = '| kind | vector | expected | ' + ' | '.join(implementation_names) + ' |'
    rows = [header, '|' + '---|' * (3 + len(all_verdicts))]
    expected = expected_verdicts(vectors)
    for kind in ('canonical', 'messages'):
        for name, expected_verdict in expected[kind].items():
            cells = []
            for verdicts in all_verdicts:
                actual_verdict = verdicts[kind].get(name)
                if actual_verdict == expected_verdict:
                    cells.append('✓')
                else:
                    cells.append('✗ ' + show(actual_verdict))
            rows.append(f'| {kind} | {name} | {show(expected_verdict)} | ' + ' | '.join(cells) + ' |')
    return '\n'.join(rows) + '\n'


def main():
    parser = argparse.ArgumentParser(description='Compare conformance verdicts across implementations.')
    parser.add_argument('verdict_files', nargs='+', help='verdict JSON written by an implementation runner')
    parser.add_argument('--vectors', default=str(DEFAULT_VECTORS_PATH))
    parser.add_argument('--table', default='output/conformance/agreement.md')
    args = parser.parse_args()
    vectors = json.loads(pathlib.Path(args.vectors).read_text())
    all_verdicts = []
    for verdict_file in args.verdict_files:
        all_verdicts.append(json.loads(pathlib.Path(verdict_file).read_text()))

    canonical_count = len(vectors['canonical_vectors'])
    message_count = len(vectors['message_vectors'])
    print(f"{'implementation':28} {'canonical':>10} {'messages':>10}")
    total_mismatches = 0
    for verdicts in all_verdicts:
        differences = mismatches(vectors, verdicts)
        total_mismatches += len(differences)
        canonical_failures = 0
        for kind, name, expected_verdict, actual_verdict in differences:
            if kind == 'canonical':
                canonical_failures += 1
        message_failures = len(differences) - canonical_failures
        print(f"{verdicts['implementation']:28} {canonical_count - canonical_failures:>6}/{canonical_count:<3} "
              f'{message_count - message_failures:>6}/{message_count:<3}')
        for kind, name, expected_verdict, actual_verdict in differences:
            print(f'  {kind} {name}: expected {show(expected_verdict)}, got {show(actual_verdict)}')

    table_path = pathlib.Path(args.table)
    table_path.parent.mkdir(parents=True, exist_ok=True)
    table_path.write_text(markdown_table(vectors, all_verdicts))
    print(f'per-vector table -> {table_path}')
    if total_mismatches:
        sys.exit(1)
    print(f'all {len(all_verdicts)} implementations match all {canonical_count + message_count} vectors')


if __name__ == '__main__':
    main()
