"""Fixed observation rules. No traffic, model or device operation at import time."""
from __future__ import annotations

import math
from pathlib import Path
import time

SCHEMA = 'one-pre-three-post-1'
SETTINGS = {'schema': SCHEMA, 'post_windows': 3, 'window_length': 'same_as_pre',
            'boundary': 'configuration_ack_upper_clock_bound',
            'defer_attack_revision_until_three_windows': True}


def validate(value):
    if value is None:
        return None
    if value != SETTINGS:
        raise ValueError('The experiment requires exactly one pre-window and three fixed post-windows')
    return dict(SETTINGS)


def post_windows(pre, confirmed):
    start, end = pre
    if any(type(x) not in (int, float) or not math.isfinite(x) for x in (*pre, confirmed)):
        raise ValueError('Window boundaries must be finite')
    length = end - start
    if not 0 < length <= 10 or confirmed < end:
        raise ValueError('Post-windows must follow the pre-window and configuration acknowledgement')
    return [{'name': 'W'+str(i+2), 'start': confirmed+i*length, 'end': confirmed+(i+1)*length}
            for i in range(3)]


def binding_settings(binding):
    from harness_learning_v1.artifacts import read_checked
    review = read_checked(binding['review_ref'])
    context = read_checked(review['context_ref'])
    if 'protocol_ref' not in context and context.get('bootstrap_ref'):
        context = read_checked(context['bootstrap_ref'])
    if not context.get('protocol_ref'):
        return None
    return validate(read_checked(context['protocol_ref']).get('verification_experiment'))


def clock_bounds(samples):
    if not samples:
        raise ValueError('Client/controller clock samples are required')
    lo = max(s['offset_lower'] for s in samples) - .01
    hi = min(s['offset_upper'] for s in samples) + .01
    if not math.isfinite(lo) or not math.isfinite(hi) or lo > hi:
        raise ValueError('Clock uncertainty intervals do not intersect')
    return lo, hi


def prediction(effect):
    combined = effect.get('inbound') or effect.get('combined')
    if not combined:
        return {'status': effect.get('status', 'unknown'), 'reason': effect.get('summary'),
                'leakage_rate': None, 'false_positive_rate': None}
    count = combined['attack_packets']
    # These are the disjoint upstream B cohorts; overlapping B is rejected by evaluation.
    business = list(combined['business'].values())
    normal = sum(b['samples'] for b in business)
    lost = sum(b['model_dropped_samples'] for b in business)
    return {'status': effect['status'], 'attack_samples': count,
            'attack_forwarded': count-combined['model_attack_dropped_packets'],
            'business_samples': normal, 'business_dropped': lost,
            'leakage_rate': (count-combined['model_attack_dropped_packets'])/count if count else None,
            'false_positive_rate': lost/normal if normal else None,
            'classification': 'upstream_suspicious_offsets_and_unmarked_B',
            'business_directions': 'toward_protected_target'}


def declare_episode(campaign, handle):
    from harness_learning_v1.artifacts import read_checked, reference, write_once
    folder = Path(handle['folder'])
    state = read_checked(reference(folder/'state.json'))
    source = state.get('verification_ref')
    if not source:
        raise ValueError('An experiment lease must retain its predeployment verification')
    report = read_checked(source)
    inputs = read_checked(report['input_ref'])
    receipt = read_checked(state.get('activation_receipt_ref') or state['first_receipt_ref'])
    _, upper = clock_bounds(campaign.row['clock_samples'])
    boundary = receipt['received_at_unix'] + upper
    path = folder/'prospective-episode.json'
    if path.exists():
        episode = read_checked(reference(path))
        if episode['verification_ref'] != source:
            raise ValueError('An observation episode cannot change its prediction')
    else:
        episode = {'schema': SCHEMA, 'verification_ref': source,
                   'native_plan_sha256': report['plan_sha256'],
                   'configuration_receipt_ref': state.get('activation_receipt_ref') or state['first_receipt_ref'],
                   'post_windows': post_windows(inputs['window']['time_range_Client_unix'], boundary)}
        write_once(path, episode)
    return episode, reference(path)


def emergency(result):
    return (result.get('failure_locus') in {'business_cost', 'registration_revoked', 'execution_unverified'}
            or result.get('requires_execution_reconciliation')
            or (result.get('cumulative_business_feedback') or {}).get('absolute_budget_exceeded'))


def defer_feedback(campaign, result, ctx):
    """Keep P during three fixed windows; business/ownership failures bypass it."""
    if not validate(campaign.protocol.get('verification_experiment')):
        return result
    from harness_learning_v1.artifacts import read_checked
    lease = ctx.facts['current'].get('lease')
    if not lease:
        return result
    episode, source = declare_episode(campaign, lease['handle'])
    review = read_checked(result['review_ref'])
    pending = review['current_window_Client_unix'][1] < episode['post_windows'][-1]['end']
    urgent = emergency(result)
    return {**result, 'prospective_episode_ref': source,
            'original_needs_revision': result['needs_revision'],
            'post_windows_pending': pending,
            'needs_revision': result['needs_revision'] if urgent or not pending else False,
            'attack_revision_deferred': bool(pending and not urgent and result['needs_revision'])}


def finish_pending(campaign, handle, ctx):
    """A normal graph exit cannot silently truncate the declared three windows.

    No sleeping or device operation here. The durable Runtime reconciles this
    waiting action while original traffic/captures and owner heartbeats continue.
    Program cleanup uses abort=True directly and never goes through this hook.
    """
    if not validate(campaign.protocol.get('verification_experiment')):
        return None
    from harness_learning_v1.artifacts import read_checked, reference
    feedback = ctx.facts['current'].get('feedback') or ctx.facts['current'].get('last_failure_feedback') or {}
    if emergency(feedback) or campaign.source_finished():
        return None
    state = read_checked(reference(Path(handle['folder'])/'state.json'))
    if state.get('phase') in ('closing', 'terminal'):
        return None
    if not state.get('verification_ref') or not (state.get('activation_receipt_ref') or state.get('first_receipt_ref')):
        return None  # A prepared-only ACK observer is not a deployed candidate.
    episode, source = declare_episode(campaign, handle)
    lower, _ = clock_bounds(campaign.row['clock_samples'])
    until = episode['post_windows'][-1]['end']-lower
    latest = read_checked(state.get('latest_receipt_ref') or state['first_receipt_ref'])
    covered = latest['received_at_unix']+lower >= episode['post_windows'][-1]['end']
    if time.time() < until or not covered:
        return {'status': 'waiting', 'handle': handle, 'post_windows_pending': True,
                'prospective_episode_ref': source,
                'reason': 'Waiting for all three fixed windows and a subsequent configuration readback'}
    return None
