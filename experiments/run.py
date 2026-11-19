"""Single CLI for fresh four-scenario preparation, real runs and prospective reporting.

Nothing runs on import. Preparation can call the configured model; run starts
traffic and writes the real device. Reporting only reads completed artifacts.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
import time

WORKSPACE = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(WORKSPACE), str(WORKSPACE/'local-knowledge'), str(WORKSPACE/'ensp-traffic-lab')]

from harness_learning_v1.artifacts import reference, read_checked, verify_reference, write_once, utc
from verify.experiments.protocol import SETTINGS, SCHEMA

CASES = {'udp_known': 'udp_trial', 'udp_revision': 'udp_trial', 'http': 'http_trial', 'ack': 'ack_trial'}


def prepare(root, regression_log, bases, http_source_requalification=None):
    """Freeze current code/rules before each existing trial draws its private profile."""
    import importlib
    root = Path(root).resolve(); root.mkdir(parents=True, exist_ok=False)
    base_ref = reference(bases); base = read_checked(base_ref)
    if set(base) != set(CASES):
        raise ValueError('Supply exactly four base protocol paths: '+', '.join(CASES))
    write_once(root/'experiment.json', {'schema': SCHEMA, 'created_at_utc': utc(),
        'verification_experiment': SETTINGS, 'base_protocols_ref': base_ref,
        'regression_log_ref': reference(regression_log), 'scenarios': list(CASES),
        'fresh_control_and_defended_arms': True,
        'pre_window': 'original Harness current window; prediction frozen before dispatch',
        'post_window_selection': 'three consecutive half-open intervals after confirmed configuration, same length as W1',
        'attack_revision_schedule': 'defer normal attack revisions until all three intervals end; immediate business/ownership failure may abort',
        'no_private_truth_in_predeployment': True})
    cases = []
    for name, module_name in CASES.items():
        kwargs = {'verification_experiment': SETTINGS}
        if name == 'udp_revision':
            kwargs['recurrence'] = True
        if name == 'ack':
            kwargs['background_business'] = True
        if name == 'http' and http_source_requalification:
            kwargs['source_requalification'] = http_source_requalification
        try:
            module = importlib.import_module('harness_learning_v1.'+module_name)
            source = module.prepare(root/name, regression_log, Path(base[name]), **kwargs)
            row = {'scenario': name, 'prepared': True, 'protocol_ref': source}
        except Exception as exc:
            row = {'scenario': name, 'prepared': False, 'error': type(exc).__name__+': '+str(exc)}
        cases.append(row)
        print(json.dumps(row, ensure_ascii=False), flush=True)
    return write_once(root/'prepared.json', {'cases': cases})


def preflight(root):
    """Validate ALL four fresh preparations before starting the first sender."""
    from harness_learning_v1.source_freeze import verify_freeze
    declaration = read_checked(reference(root/'experiment.json'))
    if declaration.get('schema') != SCHEMA or declaration.get('verification_experiment') != SETTINGS:
        raise ValueError('Only a freshly prepared one-pre-three-post experiment can run')
    prepared = read_checked(reference(root/'prepared.json'))
    cases = prepared['cases']
    if (len(cases) != len(CASES) or {c['scenario'] for c in cases} != set(CASES)
            or not all(c['prepared'] for c in cases)):
        raise ValueError('All four scenarios must be prepared before any live traffic starts; inspect prepared.json')
    for case in cases:
        protocol = read_checked(case['protocol_ref'])
        frozen = read_checked(protocol['freeze_before_draw_ref'])
        expected = 'harness-'+CASES[case['scenario']].removesuffix('_trial').upper()+'-campaign-protocol-1'
        if (protocol.get('schema') != expected or protocol.get('verification_experiment') != SETTINGS
                or frozen.get('verification_experiment') != SETTINGS):
            raise ValueError('Scenario protocol or pre-draw freeze does not declare the new experiment: '+case['scenario'])
        verify_freeze(protocol['source_manifest_ref'], require_complete=True)
        for key in ('private_profile_ref', 'workflow_ref'):
            verify_reference(protocol[key])
    return prepared


def run(root, scenarios=None):
    """Use owned real Harness campaigns; never replay old captures as fresh stimulus."""
    root = Path(root).resolve()
    prepared = preflight(root)
    selected = set(scenarios or CASES)
    if not selected or not selected <= set(CASES):
        raise ValueError('Unknown experiment scenario selection')
    write_once(root/'run-scope.json', {'scenarios': sorted(selected),
        'reason': 'Explicit selection before any source dispatch; omitted scenarios are not rerun'})
    results = []
    for case in prepared['cases']:
        if case['scenario'] not in selected:
            results.append({**case, 'execution_status': 'not_requested'})
            continue
        if not case['prepared']:
            results.append(case)
            continue
        name = case['scenario']; folder = Path(case['protocol_ref']['path']).parent
        argv = [sys.executable, '-u', '-m', 'harness_learning_v1.'+CASES[name],
                '--run-pair', case['protocol_ref']['path']]
        started = time.time()
        write_once(root/(name+'-launch.json'), {'argv': argv, 'started_at_unix': started,
            'protocol_ref': case['protocol_ref']})
        with (root/(name+'-stdout.log')).open('xb') as out, (root/(name+'-stderr.log')).open('xb') as err:
            child = subprocess.Popen(argv, cwd=WORKSPACE/'local-knowledge', stdout=out, stderr=err)
            code = child.wait()
        row = {**case, 'exit_code': code, 'elapsed_seconds': time.time()-started}
        results.append(row); write_once(root/(name+'-run-result.json'), row)
        dirty = []
        for arm in ('control', 'defended'):
            path = folder/arm/'result.json'
            if path.exists():
                result = read_checked(reference(path))
                if (result.get('cleanup_errors') or not result.get('configuration_after_sha256')
                        or result['configuration_after_sha256'] != result.get('configuration_before_sha256')):
                    dirty.append(arm)
            else:
                dirty.append(arm+':no_cleanup_result')
        if dirty:
            write_once(root/'dispatch-stopped.json', {'scenario': name, 'unproven_cleanup_arms': dirty})
            break
    return write_once(root/'run-results.json', {'cases': results})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    p = commands.add_parser('prepare'); p.add_argument('--output', type=Path, required=True)
    p.add_argument('--regression-log', type=Path, required=True)
    p.add_argument('--base-protocols', type=Path, required=True,
                   help='JSON mapping the four scenario names to their accepted parent protocol paths')
    p.add_argument('--http-source-requalification', type=Path)
    p = commands.add_parser('run');p.add_argument('--output', type=Path, required=True)
    p.add_argument('--scenarios', nargs='+', choices=list(CASES))
    p = commands.add_parser('report');p.add_argument('--output', type=Path, required=True)
    p.add_argument('--case-map', type=Path, help='Explicit mapping to completed original scenario folders')
    p = commands.add_parser('ack-recheck')
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--previous-case', type=Path, required=True)
    p.add_argument('--regression-log', type=Path, required=True)
    p = commands.add_parser('isolate')
    p.add_argument('--source-manifest', type=Path, required=True)
    p.add_argument('--directory', type=Path, required=True)
    p.add_argument('arguments', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.command == 'prepare':
        result = prepare(args.output, args.regression_log, args.base_protocols, args.http_source_requalification)
    elif args.command == 'run':
        result = run(args.output, args.scenarios)
    elif args.command == 'report':
        from verify.experiments.report import analyze
        result = analyze(args.output, args.case_map)
    elif args.command == 'ack-recheck':
        from verify.experiments.ack_recheck import run as recheck
        result = recheck(args.output, args.previous_case, args.regression_log)
    else:
        from verify.experiments.snapshot import isolated
        raise SystemExit(isolated(args.source_manifest, args.directory, args.arguments))
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    main()
