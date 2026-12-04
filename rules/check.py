"""Deterministic attack coverage and business overlap using unified rules."""
from ..feedback import result
from .symbolic import compare_spaces, symbolic_supported
from .matching import matches
from ..effect.runtime import execution_rules


def is_static(policy):
    return all(rule.action in {'drop', 'static_drop'} and
               rule.parameters.get('alert_pps', 1) == 1 and
               rule.parameters.get('ddos_mode', 'detect-clean') == 'detect-clean' and
               symbolic_supported(rule.match) and
               not {'valid_from', 'valid_until'} & rule.parameters.keys()
               for rule in policy.actions)


def describe_packet(packet):
    return '、'.join(f'{key}={value}' for key, value in packet.items())


def _range(policy, context):
    attacks, business, issues = {}, {}, []
    failed = incomplete = False
    # Business overlap does not depend on attack hypotheses: compute once.
    described = [item for item in context.get('business', []) if item.get('match')]
    comparison = compare_spaces(policy, None, described)
    for item in context.get('business', []):
        name = item['name']
        if not item.get('match'):
            business[name] = {'overlap': None}
            incomplete = True
            issues.append({'group': name, 'phenomenon': f'业务{name}未提供匹配范围，本项未验证。'})
            continue
        overlap = next(entry['overlap'] for entry in comparison['business_overlap'] if entry['service'] == name)
        business[name] = {'overlap': overlap is not None}
        if overlap is not None:
            failed = True
            rule = next(rule for rule in execution_rules(policy) if matches(overlap, rule.match))
            issues.append({'group': name, 'phenomenon': f'业务{name}与丢弃范围相交。',
                           'reason': f'{rule.id}的过滤条件覆盖该业务；反例：{describe_packet(overlap)}。'})
    if not context.get('business'):
        incomplete = True
        issues.append({'phenomenon': '未提供业务范围，本次未验证业务冲突。'})
    for attack in context['attacks']:
        name, selector = attack['name'], attack.get('match')
        if not selector or attack.get('unsupported_fields'):
            attacks[name] = {'covered': None}
            incomplete = True
            issues.append({'group': name, 'phenomenon': f'攻击{name}未提供可计算的匹配范围，本项未验证。'})
            continue
        profile = attack.get('packet_profile') or {}
        fragments = (isinstance(selector, dict) and selector.get('frag') and
                     isinstance(profile.get('first_ip_length'), int) and isinstance(profile.get('last_ip_length'), int))
        scopes = [{**selector, 'fragment_position': position, 'ip_len': profile[field]}
                  for position, field in ((1, 'first_ip_length'), (3, 'last_ip_length'))] if fragments else [selector]
        comparisons = [compare_spaces(policy, scope, []) for scope in scopes]
        outside = next((part['attack_outside'] for part in comparisons if part['attack_outside'] is not None), None)
        attacks[name] = {'covered': outside is None}
        if outside is not None:
            failed = True
            issues.append({'group': name, 'phenomenon': f'攻击{name}存在未覆盖范围。',
                           'reason': f'反例未匹配任何丢弃规则：{describe_packet(outside)}。'})
    return result('deterministic', passed=not failed and not incomplete,
                  summary='确定性验证未通过。' if failed else '确定性验证未完成全部检查。' if incomplete else '确定性验证通过。',
                  attacks=attacks, business=business, issues=issues)
