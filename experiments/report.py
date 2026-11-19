"""Pair each frozen W1 prediction with W2/W3/W4 actual device outcomes."""
from __future__ import annotations

import csv
import html
import json
from pathlib import Path
import sqlite3

from .measurement import load_wire, score_window
from .protocol import SCHEMA, validate, post_windows, clock_bounds


def compare(predicted, actual, eligible):
    result = {}
    for name in ('leakage', 'false_positive'):
        p = predicted.get(name+'_rate')
        value = actual.get(name+'_rate')
        bounds = actual.get(name+'_bounds')
        difference = 100*(value-p) if eligible and p is not None and value is not None else None
        result[name+'_error_pp'] = difference
        result[name+'_absolute_error_pp'] = abs(difference) if difference is not None else None
        result[name+'_error_bounds_pp'] = [100*(v-p) for v in bounds] if eligible and p is not None and bounds else None
    return result


def _score(wire, start, end):
    return score_window(wire['source'], wire['sent'], wire['received'], wire['attack'], wire['business'], start, end)


def episode(report_path, wire, lease):
    from harness_learning_v1.artifacts import read_checked, reference, digest
    report_ref = reference(report_path); report = read_checked(report_ref)
    inputs = read_checked(report['input_ref'])
    timing_path = report_path.parent/'verification-timing.json'
    timing = read_checked(reference(timing_path))
    if timing['verification_ref'] != report_ref:
        raise ValueError('Timing belongs to another verification')
    result = {'schema': SCHEMA, 'verification_ref': report_ref, 'prediction': report.get('prediction'),
              'native_plan_sha256': report['plan_sha256'],
              'pre_window': inputs['window']['time_range_Client_unix'], 'timing': timing, 'post_windows': []}
    if not report['verification']['passed']:
        return {**result, 'status': 'predeployment_rejected', 'reason': 'No configuration was authorized by this check'}
    if lease is None:
        return {**result, 'status': 'not_applied', 'reason': 'No matching configuration acknowledgement'}
    folder, state = lease
    request = read_checked(reference(folder/'request.json'))
    binding = read_checked(state.get('activation_binding_ref') or request['binding_ref'])
    if digest(binding['native_plan']) != report['plan_sha256']:
        raise ValueError('Prediction and applied configuration differ')
    receipt_ref = state.get('activation_receipt_ref') or state.get('first_receipt_ref')
    if receipt_ref is None:
        return {**result, 'status': 'not_applied', 'reason': 'No configuration acknowledgement'}
    first = read_checked(receipt_ref)
    lo, hi = clock_bounds(wire['trial']['clock_samples'])
    frozen = folder/'prospective-episode.json'
    if frozen.exists():
        declaration = read_checked(reference(frozen))
        if declaration['verification_ref'] != report_ref or declaration['configuration_receipt_ref'] != receipt_ref:
            raise ValueError('Post-window declaration belongs to another deployment')
        windows = declaration['post_windows']
        result['window_declaration_ref'] = reference(frozen)
    else:
        windows = post_windows(result['pre_window'], first['received_at_unix']+hi)
        result['online_window_declaration_missing'] = True
    closing = state.get('closing_started_at_unix')
    latest = read_checked(state.get('latest_receipt_ref') or receipt_ref)
    configured_end = min(closing, latest['received_at_unix'])+lo if closing is not None else None
    intent = folder/('activation-intent.json' if state.get('activation_binding_ref') else 'dispatch-intent.json')
    dispatch = read_checked(reference(intent)) if intent.exists() else {}
    result['timing']['native_apply_ms'] = (
        1000*(first['received_at_unix']-dispatch['started_at_unix']) if dispatch.get('started_at_unix') else None)
    for window in windows:
        start, end = window['start'], window['end']
        reasons = []
        if wire['kernel_drops']:
            reasons.append('capture_kernel_drops')
        if not wire['source'] or wire['source'][0]['at'] > start or wire['source'][-1]['at'] < end:
            reasons.append('source_capture_does_not_span_whole_window')
        if configured_end is None or end > configured_end:
            reasons.append('configuration_closed_before_window_completed_or_closure_unproven')
        measured = _score(wire, start, end)
        if not measured['attack']['samples']:
            reasons.append('no_attack_samples')
        if not measured['business']['samples']:
            reasons.append('no_business_samples')
        prediction = result['prediction'] or {}
        if prediction.get('leakage_rate') is None or prediction.get('false_positive_rate') is None:
            reasons.append('predeployment_numeric_prediction_missing')
        if measured['leakage_rate'] is None or measured['false_positive_rate'] is None:
            reasons.append('missing_samples_or_ambiguous_retransmission_identity')
        result['post_windows'].append({**window, 'status': 'complete' if not reasons else 'incomplete',
            'reasons': reasons, 'actual': measured,
            **compare(prediction, measured, not reasons)})
    # Recount the UNION instead of averaging three percentages or summing ambiguous bounds.
    result['combined_actual'] = _score(wire, windows[0]['start'], windows[-1]['end'])
    result['status'] = 'complete' if all(w['status'] == 'complete' for w in result['post_windows']) else 'incomplete'
    if timing.get('observation_to_verdict_ms') is None:
        result['timing_incomplete'] = 'upstream_observation_timing_missing'
        result['status'] = 'incomplete'
    return result


def analyze(root, case_map=None):
    from harness_learning_v1.artifacts import reference, read_checked, write_once
    root = Path(root).resolve()
    declaration = read_checked(reference(root/'experiment.json'))
    if declaration.get('schema') != SCHEMA:
        raise ValueError('This report requires a new one-pre-three-post experiment')
    validate(declaration['verification_experiment'])
    prepared = read_checked(reference(root/'prepared.json'))
    selection = read_checked(reference(case_map)) if case_map else None
    if selection and set(selection) != {case['scenario'] for case in prepared['cases']}:
        raise ValueError('A case map must identify all four original scenario folders')
    scenarios = []
    for case in prepared['cases']:
        if not case['prepared']:
            scenarios.append({'scenario': case['scenario'], 'status': 'not_prepared', 'reason': case.get('error')})
            continue
        folder = Path(case['protocol_ref']['path']).parent
        if selection:
            folder = Path(selection[case['scenario']]).resolve()
            selected_protocol = read_checked(reference(folder/'protocol.json'))
            if selected_protocol.get('verification_experiment') != declaration['verification_experiment']:
                raise ValueError('Selected original scenario uses different observation rules')
        item = {'scenario': case['scenario'], 'episodes': []}
        recheck = folder.parent/'recheck-declaration.json'
        if recheck.exists():
            repaired = read_checked(reference(recheck))
            previous = read_checked(repaired['previous_failed_result_ref'])
            item['workflow_recheck'] = {
                'declaration_ref': reference(recheck),
                'previous_failed_result_ref': repaired['previous_failed_result_ref'],
                'previous_trial_status': previous['status'], 'previous_trial_error': previous.get('error'),
                'previous_failure_is_not_a_zero_rate_or_success': True,
                'additional_checks': repaired['additional_pre_draw_contract_checks']}
            failures, visited = [], set()
            while recheck.exists() and str(recheck) not in visited:
                visited.add(str(recheck))
                repair = read_checked(reference(recheck))
                failed = read_checked(repair['previous_failed_result_ref'])
                failures.append({'result_ref': repair['previous_failed_result_ref'],
                                 'status': failed['status'], 'error': failed.get('error'),
                                 'declaration_ref': reference(recheck)})
                recheck = Path(repair['previous_case']).parent/'recheck-declaration.json'
            item['workflow_recheck']['retained_previous_failures'] = failures
        try:
            trial_path = folder/'defended/result.json'
            trial = read_checked(reference(trial_path))
            verification_paths = list((folder/'defended').rglob('verification.json'))
            if trial.get('error') and not verification_paths:
                state_paths = list((folder/'defended/native_leases').glob('*/state.json'))
                states = [read_checked(reference(p)) for p in state_paths]
                if not states or any(s.get('activation_receipt_ref') for s in states):
                    raise ValueError('Cannot assert predeployment failure without original owner states and absent activation receipts')
                failures = []
                database = folder/'defended/runtime/events.sqlite3'
                if database.exists():
                    with sqlite3.connect('file:'+str(database)+'?mode=ro', uri=True) as db:
                        action_ids = {row[0] for row in db.execute("select id from actions where tool='native.apply'")}
                        for stamp, raw in db.execute("select at_utc,payload from trace where kind='tool_uncertain' order by rowid"):
                            payload = json.loads(raw)
                            if payload.get('action_id') in action_ids and payload.get('error') != 'Tool handle remains pending':
                                failures.append({'at_utc': stamp, 'error': payload.get('error')})
                item.update(status='predeployment_not_reached',
                    reason='No verifier invocation or defense activation; upstream activation readiness failed',
                    trial_result_ref=reference(trial_path), trial_error=trial['error'],
                    original_owner_state_refs=[reference(p) for p in state_paths],
                    original_native_readiness_errors=failures,
                    cleanup_verified=not trial['cleanup_errors'] and trial['configuration_before_sha256']==trial['configuration_after_sha256'],
                    observation_timings=[read_checked(reference(p)) for p in (folder/'defended').rglob('observation-timing.json')])
                scenarios.append(item)
                continue
            wire = load_wire(case['scenario'], folder)
            control = load_wire(case['scenario'], folder, 'control')
            all_start, all_end = control['source'][0]['at'], control['source'][-1]['at']+.000001
            item['control_actual'] = _score(control, all_start, all_end)
            item['control_capture_kernel_drops'] = control['kernel_drops']
            item['original_scenario_folder'] = str(folder)
            item['wire_audit_basis'] = wire.get('audit', {}).get('measurement_basis')
            item['legacy_qualification_granted_by_recount'] = False
            states = []
            for p in (folder/'defended/native_leases').glob('*/state.json'):
                states.append((p.parent, read_checked(reference(p))))
            for path in sorted((folder/'defended').rglob('verification.json')):
                ref = reference(path)
                matches = [(p, s) for p, s in states if s.get('verification_ref') == ref]
                if len(matches) > 1:
                    raise ValueError('Multiple leases claim the same original prediction')
                item['episodes'].append(episode(path, wire, matches[0] if matches else None))
            item['episodes'].sort(key=lambda value: value['pre_window'][0])
            item['status'] = 'complete' if item['episodes'] and all(
                e['status'] == 'complete' for e in item['episodes']) else 'incomplete'
            item['cleanup_verified'] = not wire['trial']['cleanup_errors'] and (
                wire['trial']['configuration_before_sha256'] == wire['trial']['configuration_after_sha256'])
            if not item['cleanup_verified']:
                item['status'] = 'incomplete'
        except Exception as exc:
            item.update(status='incomplete', reason=type(exc).__name__+': '+str(exc))
        scenarios.append(item)
    output = root/'analysis'; output.mkdir(exist_ok=False)
    result = {'schema': SCHEMA, 'experiment_ref': reference(root/'experiment.json'), 'scenarios': scenarios,
        'case_selection_ref': reference(case_map) if case_map else None,
        'metric': 'W1 prediction versus three later actual windows; signed percentage-point error',
        'classification': 'Prediction uses upstream labels/B; post-run actuals use private truth. Differences include temporal attack change, detection and model error.',
        'business_metric': 'inbound normal packet missing, not causal attribution or application failure',
        'boundary': 'receipt-confirmed configuration, never first observed drop',
        'whole_scene_rates_are_not_prediction_error': True}
    source = write_once(output/'report.json', result)
    render(output, scenarios)
    return source


def render(output, scenarios):
    fields = ['scenario', 'plan', 'window', 'start', 'end', 'status', 'reason',
              'predicted_leakage', 'actual_leakage', 'leakage_error_pp', 'leakage_absolute_error_pp',
              'predicted_false_positive', 'actual_false_positive', 'false_positive_error_pp',
              'false_positive_absolute_error_pp', 'attack_samples', 'business_samples',
              'preparation_ms', 'upstream_ack_checkpoint_ms', 'range_ms', 'effect_ms',
              'deterministic_prediction_ms', 'verification_total_ms', 'observation_ms',
              'binding_and_admission_gap_ms', 'observation_to_verdict_ms', 'native_apply_ms']
    rows = []
    for case in scenarios:
        if not case.get('episodes'):
            rows.append({'scenario': case['scenario'], 'status': case['status'], 'reason': case.get('reason')})
        for e in case.get('episodes', []):
            prediction = e['prediction'] or {}
            for w in e['post_windows'] or [{'name': '', 'status': e['status'], 'reasons': [e.get('reason', '')]}]:
                actual = w.get('actual', {})
                row = {'scenario': case['scenario'], 'plan': e['native_plan_sha256'], 'window': w['name'],
                    'start': w.get('start'), 'end': w.get('end'), 'status': w['status'], 'reason': '; '.join(w['reasons']),
                    'predicted_leakage': prediction.get('leakage_rate'), 'actual_leakage': actual.get('leakage_rate'),
                    'predicted_false_positive': prediction.get('false_positive_rate'),
                    'actual_false_positive': actual.get('false_positive_rate'),
                    'attack_samples': actual.get('attack', {}).get('samples'),
                    'business_samples': actual.get('business', {}).get('samples')}
                row.update({k: w.get(k) for k in fields if k.endswith('_pp')})
                row.update({k: e['timing'].get(k) for k in fields if k.endswith('_ms')})
                rows.append(row)
    with (output/'summary.csv').open('x') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields); writer.writeheader(); writer.writerows(rows)
    cells = lambda values: ''.join('<td>'+html.escape('—' if v is None else str(v))+'</td>' for v in values)
    content = ['<meta charset="utf-8"><title>一次预测、三个后续窗口</title>',
        '<style>body{font:14px system-ui;margin:24px}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:8px}</style>',
        '<h1>W₁ 预测与 W₂、W₃、W₄ 实测</h1>',
        '<p>比率列为小数，误差为百分点。耗时单位为毫秒；父阶段包含子阶段，不可重复相加。缺失不是0。</p>',
        '<p><a href="report.json">完整计数、边界与证据</a> · <a href="summary.csv">CSV</a></p>',
        '<table><tr>'+''.join('<th>'+f+'</th>' for f in fields)+'</tr>']
    content += ['<tr>'+cells(r.get(f) for f in fields)+'</tr>' for r in rows]
    content.append('</table>')
    with (output/'report.html').open('x') as stream:
        stream.write('\n'.join(content))
