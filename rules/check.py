"""Range analysis of the same rules used by simulation, without stateful-drop inference."""
from .symbolic import compare_spaces, symbolic_supported


def _finding(code, evidence, impact, suggestion, *, example=None):
    value = {'code': code, 'evidence': evidence, 'impact': impact, 'suggestion': suggestion}
    if example is not None: value['example'] = example
    return value


def is_static(policy):
    return all(rule.action in {'drop', 'static_drop'} and
               rule.parameters.get('alert_pps', 1) == 1 and
               rule.parameters.get('ddos_mode', 'detect-clean') == 'detect-clean' and
               symbolic_supported(rule.match) and
               not {'valid_from', 'valid_until'} & rule.parameters.keys()
               for rule in policy.actions)


def _range(policy, context, timing_ms=None):
    attacks, business = context['attacks'], context.get('business', [])
    findings, details = [], {}
    for attack in attacks:
        if not attack.get('match') or attack.get('unsupported_fields'):
            details[attack['name']] = {'status': 'unknown', 'summary': '缺少可表达的攻击范围'}
            continue
        profile = attack.get('packet_profile') or {}
        selector = attack['match']
        fragments = (isinstance(selector, dict) and selector.get('frag') and
                     isinstance(profile.get('first_ip_length'), int) and
                     isinstance(profile.get('last_ip_length'), int))
        scopes = [{**selector, 'fragment_position': position, 'ip_len': profile[field]}
                  for position, field in ((1, 'first_ip_length'), (3, 'last_ip_length'))] if fragments else [selector]
        described = [item for item in business if item.get('match')]
        compared = [compare_spaces(policy, scope, described, timing_ms) for scope in scopes]
        inside = next((part['attack_inside'] for part in compared if part['attack_inside'] is not None), None)
        outside = next((part['attack_outside'] for part in compared if part['attack_outside'] is not None), None)
        status = 'fail' if inside is None else 'unknown' if outside is not None else 'pass'
        if inside is None or outside is not None:
            findings.append(_finding('ATTACK_OUTSIDE_POLICY' if inside is None else 'ATTACK_COVERAGE_PARTIAL',
                '攻击范围未完全覆盖', '部分攻击不被规则匹配', '调整策略范围', example=outside))
        for index, rule in enumerate(policy.actions):
            if not any(part['rules'][index]['attack_inside'] is not None for part in compared):
                findings.append(_finding('NATIVE_RULE_ATTACK_DISJOINT', f'规则 {rule.id} 与攻击范围无交集',
                                         '该规则不处理此攻击分量', '结合其他分量检查规则用途'))
        for item in described:
            overlap = next((entry['overlap'] for part in compared for entry in part['business_overlap']
                            if entry['service'] == item['name'] and entry['overlap'] is not None), None)
            if overlap is not None:
                status = 'fail'
                findings.append(_finding('BUSINESS_SCOPE_OVERLAP', f"业务 {item['name']} 与丢弃范围相交",
                                         '存在确定性业务误伤', '调整规则范围', example=overlap))
        if not business or len(described) != len(business):
            if status == 'pass': status = 'unknown'
            findings.append(_finding('BUSINESS_SPACE_MISSING', '缺少完整业务范围',
                                     '无法检查业务冲突', '提供业务匹配范围'))
        details[attack['name']] = {'status': status, 'summary': '比较攻击覆盖与业务冲突'}
    statuses = [item['status'] for item in details.values()]
    status = 'fail' if 'fail' in statuses else 'unknown' if not statuses or 'unknown' in statuses else 'pass'
    return {'status': status, 'summary': '统一规则的确定性范围分析', 'findings': findings,
            'attacks': details, 'action_order': list(policy.action_ids),
            'rules': [{'id': rule.id, 'priority': rule.priority} for rule in policy.actions]}
