"""The single verification entry called by the upstream deployment pipeline."""
from __future__ import annotations

import time

from .pipeline import _verify
from .inputs.window import _context_from_window


def verify_plan(plan, *, window, suspicious, A, B, thresholds=None):
    """Verify native commands with the current upstream W, labels and A/B only."""
    started = time.time()
    try:
        context_started = time.perf_counter()
        context = _context_from_window(window, suspicious, A, B, thresholds)
        timing_ms = {'context': round((time.perf_counter() - context_started) * 1000, 3)}
        report = _verify(plan, context, timing_ms)
        traffic = report.get('traffic_evidence')
        output = {'verification': report, 'timing_ms': timing_ms,
                  'thresholds': thresholds or {}, 'context': context,
                  'plan': plan, 'evidence_refs': [traffic] if traffic else []}
    except Exception as exc:
        invalid_input = isinstance(exc, (ValueError, TypeError, KeyError, AttributeError))
        output = {'verification': {'passed': False,
            'range': {'status': 'fail', 'summary': '验证输入无效，停止下发' if invalid_input else '验证器不可用，停止下发', 'findings': [
                {'code': 'VERIFICATION_INPUT_INVALID' if invalid_input else 'VERIFIER_UNAVAILABLE', 'evidence': str(exc)}]},
            'effect': {'status': 'skipped', 'summary': '验证器未完成', 'findings': []}},
            'plan': plan}
    return {**output, 'schema_version': 'kt2-predeploy-verification-2',
            'started_at_unix': started, 'finished_at_unix': time.time(),
            'scope': 'predeployment_model_check_not_device_effect_or_deployment_authorization'}


def brief(envelope):
    report = envelope['verification']
    labels = {'pass': '通过', 'fail': '失败', 'unknown': '未确定', 'skipped': '未执行'}
    levels = '，'.join(f'{name}{labels[report[key]["status"]]}'
                      for key, name in [('range', '范围'), ('effect', '效果')])
    outcome = '模型验证通过，仍需门禁和实测' if report['passed'] else '阻止下发'
    return f'下发前验证：{levels}；{outcome}'
