"""Evaluate statistical actions on all W packets, grouped by upstream suspect labels."""
import time
from ..inputs.cohorts import fraction
from ..rules.matching import matches
from .runtime import replay
from .models import ModelUnavailable


def failure(code, message, *, status='fail'):
    return {'status': status, 'summary': message,
            'findings': [{'code': code, 'evidence': message}]}


def _check_loaded(policy, context, traffic, timing_ms=None):
    attacks, business = context['attacks'], context['business']
    rows, gaps, _ = traffic
    if not rows or any('suspect_attacks' not in row for row in rows):
        return failure('EFFECT_LABELS_MISSING', '效果验证需要完整窗口和上游可疑包标记')
    initial_state=context['window'].get('observer_state')
    replay_started = time.perf_counter()
    try:
        simulation = replay(policy, rows, initial_state=initial_state,
                            window_start=context['window'].get('time_range_Client_unix', [None])[0],
                            include_trace=context.get('include_packet_trace', False))
    except ModelUnavailable as exc:
        return failure(exc.code, str(exc), status='unknown')
    if timing_ms is not None:
        timing_ms['effect_replay'] = round((time.perf_counter() - replay_started)*1000, 3)
    dropped = simulation['dropped']
    gaps = [*gaps, *simulation['evidence_gaps']]
    common = {'model': 'state_match_action', 'execution': simulation['execution'],
              'actions': simulation['actions'], 'emitted_events': simulation['emitted_events'],
              'assumptions': simulation['execution']['assumptions'],
              'classification_source': 'upstream_suspicious_packet_offsets'}
    if simulation['state_after']:
        common['state_after'] = simulation['state_after']
    if context.get('include_packet_trace') is True:
        common['packet_trace'] = [{'index': index, 'time_seconds': row['ts'],
                                  'dropped': dropped[index], 'dropped_by': simulation['dropped_by'][index],
                                  'actions': simulation['packet_details'][index]}
                                 for index, row in enumerate(rows)]
    if not business or any(not row.get('match') for row in business):
        return {**failure('EFFECT_GROUP_MISSING', '缺少正常业务模板',
                          status='unknown'), **common}

    def measure(indices):
        lost = sum(dropped[i] for i in indices)
        ratio = lost/len(indices) if indices else None
        return {'metric': 'packets', 'samples': len(indices), 'certain_samples': len(indices),
                'uncertain_samples': 0, 'model_dropped_samples': lost,
                'loss_bounds': (ratio, ratio) if ratio is not None else None}

    attack_results = {}
    for index, attack in enumerate(attacks):
        label = attack.get('observation_index', index)
        attack_results[attack['name']] = measure(
            [i for i, row in enumerate(rows) if label in row['suspect_attacks']])
    totals = {}
    for item in business:
        measured = measure([i for i, row in enumerate(rows)
                            if not row['suspect'] and matches(row, item['match'])])
        totals[item['name']] = {**measured, 'packets': measured['samples'],
                               'model_dropped_packets': measured['model_dropped_samples'],
                               'model_loss_rate': measured['loss_bounds'][0] if measured['loss_bounds'] else None}
    if any(sum(matches(row, item['match']) for item in business) > 1
           for row in rows if not row['suspect']):
        gaps.append('多项正常业务模板重叠')
    samples_ready = all(row['loss_bounds'] is not None for row in [*attack_results.values(), *totals.values()])
    targets_ready = all(fraction(row.get('min_reduction')) for row in attacks) and all(
        fraction(row.get('max_loss')) for row in business)
    if gaps or not samples_ready or not targets_ready:
        status = 'unknown'
        code = 'EFFECT_EVIDENCE_INVALID' if gaps else 'EFFECT_SAMPLE_MISSING' if not samples_ready else 'EFFECT_LIMIT_MISSING'
    else:
        passed = all(attack_results[row['name']]['loss_bounds'][0] >= row['min_reduction'] for row in attacks) and all(
            totals[row['name']]['model_loss_rate'] <= row['max_loss'] for row in business)
        status = 'pass' if passed else 'fail'
        code = 'EFFECT_TARGET_MISSED'
    def percent(row):
        return '无样本' if row['loss_bounds'] is None else f"{row['loss_bounds'][0]:.1%}"
    summary = f'按完整窗口逐包执行{len(policy.actions)}个动作；{len(rows)}包；' + '；'.join(
        f'可疑流量 {name} 模型阻断 {percent(row)}' for name, row in attack_results.items())
    summary += '；' + '；'.join(f'业务 {name} 模型损失 {percent(row)}' for name, row in totals.items())
    first = next(iter(attack_results.values()))
    result = {**common, 'status': status, 'summary': summary, 'attacks': attack_results, 'business': totals,
              'attack_packets': first['samples'], 'model_attack_dropped_packets': first['model_dropped_samples'],
              'model_reduction': first['loss_bounds'][0] if first['loss_bounds'] else None,
              'findings': [] if status == 'pass' else [{'code': code, 'evidence': '；'.join(gaps) or summary}],
              'evidence_gaps': sorted(set(gaps))}
    labels = {a.get('observation_index', j) for j, a in enumerate(attacks)}
    indices = [i for i, row in enumerate(rows) if row['suspect_attacks'] & labels]
    union_lost = sum(dropped[i] for i in indices)
    result['combined'] = {'metric': 'packets', 'attack_packets': len(indices),
                          'model_attack_dropped_packets': union_lost,
                          'model_reduction': union_lost/len(indices) if indices else None,
                          'scope': 'deduplicated_union_of_upstream_suspect_labels', 'business': totals}
    inbound = [i for i in indices if rows[i].get('dstIP') == policy.target]
    inbound_business = {item['name']: measure([i for i, row in enumerate(rows)
        if row.get('dstIP') == policy.target and not row['suspect'] and matches(row, item['match'])])
        for item in business}
    result['inbound'] = {'metric': 'packets', 'attack_packets': len(inbound),
        'model_attack_dropped_packets': sum(dropped[i] for i in inbound),
        'business': inbound_business, 'scope': 'toward_protected_target'}
    if len(policy.actions) == 1:
        result['trigger'] = next(iter(simulation['actions'].values()))['trigger']
    return result
