"""Dispatch deterministic range checks and statistical packet replay."""
from __future__ import annotations

import time
import dpkt

from .effect.evaluation import _check_loaded
from .inputs.traffic import load_traffic
from .inputs.window import prepare_context
from .rules.native import parse_plan
from .rules.check import _range, _finding, is_static


def _skipped(reason: str) -> dict:
    return {"status": "skipped", "summary": reason, "findings": []}


def _verify(plan: dict, context: dict, timing_ms: dict | None = None) -> dict:
    """Check deterministic ranges, then replay statistical/stateful actions on W."""
    started = time.perf_counter()
    try:
        context, capture, markers = prepare_context(context)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, dpkt.UnpackError) as exc:
        return {'passed': False, 'range': _skipped('上游窗口输入无效'),
                'effect': {'status': 'fail', 'summary': '上游窗口输入无效',
                           'findings': [{'code': 'WINDOW_INPUT_INVALID', 'evidence': str(exc)}]}}
    try:
        parse_started = time.perf_counter()
        policy = parse_plan(plan)
        if policy.target != context['window']['victim_ip']:
            raise ValueError('策略目标与上游窗口目标不一致')
        if timing_ms is not None:
            timing_ms["parse_plan"] = round((time.perf_counter() - parse_started) * 1000, 3)
        range_started = time.perf_counter()
        needs_effect = not is_static(policy) or bool(policy.events)
        if not needs_effect:
            range_result = _range(policy, context, timing_ms)
        else:
            range_result = _skipped('组合策略由统一执行模型计算整体效果')
        if timing_ms is not None:
            timing_ms["range"] = round((time.perf_counter() - range_started) * 1000, 3)
    except (ValueError, KeyError, RuntimeError, TypeError, AttributeError) as exc:
        if timing_ms is not None:
            timing_ms["verify_total"] = round((time.perf_counter() - started) * 1000, 3)
        return {"passed": False,
                "range": {"status": "fail", "summary": "设备命令或范围模型无效", "findings": [
                    _finding("POLICY_OR_RANGE_INVALID", str(exc), "无法可靠解释待下发策略",
                             "修正命令或范围描述后重新验证")]},
                "effect": _skipped("第一级未通过"),
                }
    if range_result['status'] == 'fail':
        return {'passed': False, 'range': range_result,
                'effect': _skipped('第一级未通过')}
    if not needs_effect:
        if timing_ms is not None:
            timing_ms['verify_total'] = round((time.perf_counter() - started) * 1000, 3)
        return {'passed': range_result['status'] == 'pass', 'range': range_result,
                'effect': _skipped('确定性策略已完成范围验证')}
    effect_started = time.perf_counter()
    traffic = None
    try:
        traffic = load_traffic(context, capture=capture, markers=markers)
        if timing_ms is not None:
            timing_ms['effect_read_pcap'] = round((time.perf_counter() - effect_started) * 1000, 3)
        effect_result = _check_loaded(policy, context, traffic, timing_ms)
    except (OSError, ValueError, KeyError, RuntimeError, TypeError, AttributeError, dpkt.UnpackError) as exc:
        effect_result = {'status': 'fail', 'summary': '效果模型输入或执行无效',
                         'findings': [_finding('EFFECT_INVALID', str(exc),
                                              '无法可靠计算组合效果', '修正输入后重试')]}
    if timing_ms is not None:
        timing_ms["effect"] = round((time.perf_counter() - effect_started) * 1000, 3)
        timing_ms["verify_total"] = round((time.perf_counter() - started) * 1000, 3)
    return {"passed": range_result["status"] in {"pass", "skipped"} and effect_result["status"] == "pass",
            "range": range_result, "effect": effect_result,
            **({'traffic_evidence': traffic[2]} if traffic is not None else {})}
