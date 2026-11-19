"""Deterministic attack coverage and business overlap checks."""
from __future__ import annotations

from dataclasses import replace
from ..inputs.cohorts import attacks as attack_cohorts, business as business_cohorts
from .native import NativeRule
from .symbolic import compare_spaces


def _finding(code: str, evidence: str, impact: str, suggestion: str, *, example=None) -> dict:
    value = {"code": code, "evidence": evidence, "impact": impact, "suggestion": suggestion}
    if example is not None:
        value["example"] = example
    return value


def _range(policy, context: dict, timing_ms: dict | None = None) -> dict:
    if policy.action == 'sequential_combination' or 'attacks' in context:
        return _range_actions(policy, context, timing_ms)
    if policy.components:
        return _range_components(policy, context, timing_ms)
    attack = context.get("attack") or {}
    business = context.get("business") or []
    attack_match = attack.get("match")
    findings = []
    if not attack_match:
        findings.append(_finding("ATTACK_SPACE_MISSING", "未提供攻击的范围描述",
                                 "无法计算攻击覆盖情况", "补充本次攻击的匹配条件"))
        return {"status": "unknown", "summary": "未提供攻击范围描述", "findings": findings}
    if attack.get('unsupported_fields'):
        return {'status': 'unknown', 'summary': '上游特征包含模型暂不支持的字段',
                'findings': [_finding('RANGE_FIELD_UNSUPPORTED', str(attack['unsupported_fields']),
                                      '无法完整表达范围条件', '扩展字段模型')]}
    described_business = ([item for item in business if item.get("match")]
                          if policy.collateral_checked else [])
    profile = attack.get('packet_profile') or {}
    exact_fragments = isinstance(attack_match, dict) and policy.rules and isinstance(profile, dict) and \
        isinstance(profile.get('first_ip_length'), int) and \
        isinstance(profile.get('last_ip_length'), int) and attack_match.get('frag') in (1, True)
    if exact_fragments:
        compared_parts = {}
        for name, position, key in (('first', 1, 'first_ip_length'),
                                    ('last', 3, 'last_ip_length')):
            described = {**attack_match, 'fragment_position': position,
                         'ip_len': profile[key]}
            part_timing = {} if timing_ms is not None else None
            compared_parts[name] = compare_spaces(policy, described,
                                                   described_business, part_timing)
            if timing_ms is not None:
                timing_ms['range_fragment_' + name] = part_timing
        compared = compared_parts['first']
        outside = next((row['attack_outside'] for row in compared_parts.values()
                        if row['attack_outside'] is not None), None)
        inside = next((row['attack_inside'] for row in compared_parts.values()
                       if row['attack_inside'] is not None), None)
        rule_hits = {row['name']: any(part['rules'][index]['attack_inside'] is not None
                     for part in compared_parts.values())
                     for index, row in enumerate(compared['rules'])}
    else:
        compared = compare_spaces(policy, attack_match, described_business, timing_ms)
        outside, inside = compared['attack_outside'], compared['attack_inside']
        rule_hits = {row['name']: row['attack_inside'] is not None
                     for row in compared['rules']}
    if policy.rules:
        for rule in compared['rules']:
            if not rule_hits[rule['name']]:
                findings.append(_finding(
                    'NATIVE_RULE_ATTACK_DISJOINT',
                    f"规则 {rule['name']}（preference {rule['preference']}）与声明的攻击包范围无交集",
                    '这条规则不会处理声明的攻击包', '检查设备规则或攻击范围'))
    if inside is None:
        findings.append(_finding("ATTACK_OUTSIDE_POLICY", "攻击范围与动作范围没有交集",
                                 "攻击流量完全不会被该动作处理", "修改目标或动作范围",
                                 example=outside))
        status, summary = "fail", "攻击范围完全落在动作范围之外"
    elif outside is None:
        status, summary = "pass", "攻击范围完全被动作覆盖"
    else:
        findings.append(_finding("ATTACK_COVERAGE_PARTIAL", "攻击范围只有部分落入动作范围",
                                 "部分攻击流量可能不会被处理", "收紧攻击描述或改用能覆盖全部攻击的动作",
                                 example=outside))
        status, summary = "unknown", "攻击范围部分覆盖"
    if policy.collateral_checked:
        for row, item in zip(described_business, compared["business_overlap"]):
            if item["overlap"] is not None:
                findings.append(_finding(
                    "BUSINESS_SCOPE_OVERLAP", f"业务 {row['name']} 与动作范围相交",
                    "该业务可能与攻击共享同一动作；是否误伤由效果级判断",
                    "调整确定性规则以避开正常业务", example=item["overlap"]))
                status, summary = 'fail', '确定性策略与正常业务范围相交'
        if not business:
            findings.append(_finding("BUSINESS_SPACE_MISSING", "未提供业务范围描述",
                                     "无法计算潜在误伤范围", "补充目标的业务清单"))
            if status == "pass":
                status = "unknown"
        elif len(described_business) != len(business):
            names = ", ".join(item["name"] for item in business if not item.get("match"))
            findings.append(_finding("BUSINESS_SPACE_MISSING", f"业务 {names} 没有匹配范围",
                                     "无法计算这些业务的潜在误伤范围", "补充业务的匹配条件"))
            if status == "pass":
                status = "unknown"
    if policy.rules:
        summary += '；已分别检查 ' + '、'.join(
            f"{rule['name']}（preference {rule['preference']}）" for rule in compared['rules'])
    return {"status": status, "summary": summary, "findings": findings}


def _range_components(policy, context: dict, timing_ms: dict | None) -> dict:
    """Check candidate packet scopes separately; do not infer stateful drops."""
    declared = (context.get('attack') or {}).get('components') or []
    if not isinstance(declared, list) or any(not isinstance(row, dict) for row in declared):
        raise ValueError('组合攻击描述的 components 必须是列表')
    names = [row.get('name') for row in declared]
    known = {component.name for component in policy.components}
    if any(not isinstance(name, str) for name in names) or \
            len(names) != len(set(names)) or any(name not in known for name in names):
        raise ValueError('组合攻击组件名称重复或不属于计划')
    by_name = {row['name']: row for row in declared}
    business = context.get('business') or []
    if not isinstance(business, list) or any(not isinstance(row, dict) or
                                            not isinstance(row.get('name'), str) or
                                            (row.get('match') is not None and
                                             not isinstance(row['match'], dict))
                                            for row in business):
        raise ValueError('业务范围必须是列表')
    findings = []
    details = {}
    statuses = []
    for component in policy.components:
        attack = by_name.get(component.name)
        if not attack or not attack.get('match'):
            statuses.append('fail')
            details[component.name] = {'status': 'fail',
                                       'summary': '缺少该组件的攻击范围'}
            findings.append(_finding('COMBO_COMPONENT_ATTACK_MISSING',
                                     f'{component.name} 缺少 match',
                                     '无法检查这项动作的候选报文范围',
                                     '为该组件提供攻击范围'))
            continue
        if not isinstance(attack['match'], dict):
            raise ValueError(f'{component.name} 的攻击范围 match 必须是字典')
        described_business = [row for row in business if row.get('match')]
        one = replace(policy, action=component.action, variant=component.variant,
                      command=component.command, match=component.match,
                      rules=(), components=())
        part_timing = {} if timing_ms is not None else None
        compared = compare_spaces(one, attack['match'], described_business, part_timing)
        if timing_ms is not None:
            timing_ms[f'range_{component.name}'] = part_timing
        inside, outside = compared['attack_inside'], compared['attack_outside']
        if inside is None:
            status = 'fail'
            findings.append(_finding('COMBO_COMPONENT_DISJOINT',
                                     f'{component.name} 与声明的攻击包范围无交集',
                                     '该组件不会检查这些包', '核对组件与攻击范围',
                                     example=outside))
        elif outside is not None:
            status = 'fail'
            findings.append(_finding('COMBO_COMPONENT_PARTIAL',
                                     f'{component.name} 只覆盖部分声明的攻击包',
                                     '部分攻击包不在该组件的候选范围内',
                                     '补充更准确的攻击范围', example=outside))
        else:
            status = 'pass'
        if len(described_business) != len(business) or not business:
            status = 'fail'
            findings.append(_finding('BUSINESS_SPACE_MISSING',
                                     f'{component.name} 缺少完整业务范围',
                                     '无法分析潜在业务交集', '补充业务 match'))
        for row, overlap in zip(described_business, compared['business_overlap']):
            if overlap['overlap'] is not None:
                findings.append(_finding('BUSINESS_SCOPE_OVERLAP',
                                         f"{component.name} 与业务 {row.get('name', '')} 范围相交",
                                         '该业务进入组件的候选范围；需由效果级计算损失',
                                         '结合设备实测核对业务影响',
                                         example=overlap['overlap']))
        statuses.append(status)
        details[component.name] = {'status': status,
                                   'summary': '已比较组件的候选包范围'}
    overall = 'fail' if 'fail' in statuses else 'pass'
    return {'status': overall,
            'summary': '分别检查两个有状态组件的候选包范围',
            'findings': findings, 'components': details}


def _range_actions(policy, context, timing_ms):
    rules = (policy.rules if policy.action == 'static_filter' else
             tuple(NativeRule(identity, index + 1, action.match)
                   for index, (identity, action) in enumerate(zip(policy.action_ids, policy.actions))))
    union = replace(policy, action='range_union', rules=rules, components=(), actions=())
    details, findings = {}, []
    for attack in attack_cohorts(context):
        one_timing = {} if timing_ms is not None else None
        result = _range(union, {'attack': attack, 'business': business_cohorts(context)}, one_timing)
        details[attack['name']] = result
        findings.extend(result['findings'])
        if timing_ms is not None:
            timing_ms['range_' + attack['name']] = one_timing
    statuses = [row['status'] for row in details.values()]
    return {'status': 'fail' if 'fail' in statuses else 'unknown' if 'unknown' in statuses else 'pass',
            'summary': '比较各攻击与动作范围并集；候选范围覆盖不等于必然丢弃',
            'findings': findings, 'attacks': details,
            'action_order': list(policy.action_ids)}
