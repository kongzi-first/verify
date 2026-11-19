"""Dispatch deterministic range checks and statistical packet replay."""
from __future__ import annotations

import time
from dataclasses import replace
import dpkt

from .effect.evaluation import _check_loaded
from .inputs.traffic import load_traffic, validate_window
from .inputs.cohorts import attacks as attack_cohorts, business as business_cohorts
from .rules.native import parse_plan
from .rules.check import _range, _finding


def _skipped(reason: str) -> dict:
    return {"status": "skipped", "summary": reason, "findings": []}


def _verify(plan: dict, context: dict, timing_ms: dict | None = None) -> dict:
    """Check deterministic ranges, then replay statistical/stateful actions on W."""
    started = time.perf_counter()
    try:
        validate_window(context)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, dpkt.UnpackError) as exc:
        return {'passed': False, 'range': _skipped('上游窗口输入无效'),
                'effect': {'status': 'fail', 'summary': '上游窗口输入无效',
                           'findings': [{'code': 'WINDOW_INPUT_INVALID', 'evidence': str(exc)}]}}
    try:
        parse_started = time.perf_counter()
        if not isinstance(context, dict):
            raise ValueError('context 必须是字典')
        policy = parse_plan(plan)
        if policy.target != context['window']['victim_ip']:
            raise ValueError('策略目标与上游窗口目标不一致')
        attack_cohorts(context)
        business_cohorts(context)
        if timing_ms is not None:
            timing_ms["parse_plan"] = round((time.perf_counter() - parse_started) * 1000, 3)
        range_started = time.perf_counter()
        deterministic = [(identity, action) for identity, action in zip(policy.action_ids, policy.actions)
                         if action.action in {'static_drop', 'udp_payload_filter',
                                              'ip_fragment_dual_filter', 'icmp_fragment_dual_filter'}
                         and (action.parameters or {}).get('alert_pps', 1) == 1]
        needs_effect = len(deterministic) != len(policy.actions)
        if deterministic:
            subset = replace(policy, action='sequential_combination', rules=(), components=(),
                             actions=tuple(action for _, action in deterministic),
                             action_ids=tuple(identity for identity, _ in deterministic),
                             collateral_checked=True)
            range_result = _range(subset, context, timing_ms)
        else:
            range_result = _skipped('统计性策略的效果在第三级逐包验证')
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
        traffic = load_traffic(context)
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
