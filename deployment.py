"""The single verification entry called by the upstream deployment pipeline."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import time

from .pipeline import _verify
from .inputs.window import _context_from_window

ROOT = Path(__file__).resolve().parent


def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                     separators=(',', ':')).encode()).hexdigest()


def verify_plan(plan, *, window, suspicious, A, B, thresholds=None):
    """Verify native commands with the current upstream W, labels and A/B only."""
    request = dict(plan=plan, window=window, suspicious=suspicious, A=A, B=B,
                   thresholds=thresholds or {})
    started = time.time()
    try:
        context_started = time.perf_counter()
        context = _context_from_window(window, suspicious, A, B, thresholds)
        timing_ms = {'context': round((time.perf_counter() - context_started) * 1000, 3)}
        report = _verify(plan, context, timing_ms)
        traffic = report.get('traffic_evidence')
        source_refs = [{'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
                       for path in sorted(ROOT.rglob('*.py'))
                       if not {'vendor_cache', '.venv', 'tests', 'test_result', '__pycache__', 'experiments'}
                       & set(path.relative_to(ROOT).parts)]
        output = {'verification': report, 'timing_ms': timing_ms,
                  'thresholds': thresholds or {}, 'context': context,
                  'plan_sha256': digest(plan), 'context_sha256': digest(context),
                  'evidence_refs': [traffic] if traffic else [],
                  'verifier_source_refs': source_refs}
    except Exception as exc:
        invalid_input = isinstance(exc, (ValueError, TypeError, KeyError, AttributeError))
        output = {'verification': {'passed': False,
            'range': {'status': 'fail', 'summary': '验证输入无效，停止下发' if invalid_input else '验证器不可用，停止下发', 'findings': [
                {'code': 'VERIFICATION_INPUT_INVALID' if invalid_input else 'VERIFIER_UNAVAILABLE', 'evidence': str(exc)}]},
            'effect': {'status': 'skipped', 'summary': '验证器未完成', 'findings': []}},
            'plan_sha256': digest(plan)}
    return {**output, 'schema_version': 'kt2-predeploy-verification-2',
            'started_at_unix': started, 'finished_at_unix': time.time(),
            'request_sha256': digest(request),
            'scope': 'predeployment_model_check_not_device_effect_or_deployment_authorization'}


def brief(envelope):
    report = envelope['verification']
    labels = {'pass': '通过', 'fail': '失败', 'unknown': '未确定', 'skipped': '未执行'}
    levels = '，'.join(f'{name}{labels[report[key]["status"]]}'
                      for key, name in [('range', '范围'), ('effect', '效果')])
    outcome = '模型验证通过，仍需门禁和实测' if report['passed'] else '阻止下发'
    return f'下发前验证：{levels}；{outcome}'
