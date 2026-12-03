"""Compile actual command groups, independently of experiment profiles."""
from __future__ import annotations
import ipaddress
import re
from dataclasses import replace
from .model import Rule, Policy

_OBJECT = r'[A-Za-z][A-Za-z0-9_-]{0,63}'


def _ipv4(value, label):
    try:
        return str(ipaddress.IPv4Address(value))
    except (ValueError, TypeError) as exc:
        raise ValueError(label + ' 必须是 IPv4 地址') from exc


def _positive(value, label, maximum=None):
    result = int(value)
    if result <= 0 or maximum is not None and result > maximum:
        raise ValueError(label + ' 超出可解析范围')
    return result


# Group parameters first; command line position does not identify an action.
# Syntax recognition does not establish device support or enforcement semantics.
_PARAMETERS = [
    (r'ip address ([0-9.]+) 32', 'target', str),
    (r'ddos-mode (detect-only|detect-clean)', 'ddos_mode', str),
    (r'anti-ddos (syn|ack|syn-ack)-flood defend alert-(rate|speed) ([1-9][0-9]*)', '{0}:{1}', int),
    (r'anti-ddos (http|tls)-flood concurrent-connection alert-number ([1-9][0-9]*)', '{0}:concurrent', int),
    (r'bandwidth-limit destination-ip type (udp|tcp) mode (strict|loose)', 'bandwidth_mode:{0}', str),
    (r'anti-ddos ack-flood session-check mode (auto|strict)(?: start-delay ([1-9][0-9]*))?', 'ack_mode', str),
    (r'anti-ddos ack-flood session-check alert-rate ([1-9][0-9]*)', 'ack:session_rate', int),
    (r'anti-ddos (syn|syn-ack)-flood source-detect mode (basic|advanced)', '{0}:source_mode', str),
    (r'anti-ddos tcp-connection-flood alert-rate ([1-9][0-9]*)', 'connection:alert-rate', int),
    (r'anti-ddos http-flood defend alert-request ([1-9][0-9]*)', 'http:alert', int),
]
_FLAGS = {'dynamic-blacklist-mode auto', 'anti-ddos dynamic-blacklist action drop',
          'anti-ddos https-flood ssl-defend', 'anti-ddos ack-flood session-check enable',
          'anti-ddos ack-flood session-check',
          'anti-ddos syn-flood source-detect', 'anti-ddos syn-ack-flood source-detect',
          'anti-ddos https-flood ssl-defend incomplete-session enable',
          'anti-ddos https-flood ssl-defend empty-session enable',
          'anti-ddos http-flood illegal-session-check multi-method-check enable'}
_ACTIONS = [
    (r'bandwidth-limit destination-ip type (udp|tcp|udp-fragment|tcp-fragment|icmp|icmp-fragment|other) max-speed ([1-9][0-9]*)', 'bandwidth'),
    (r'anti-ddos dns-request-limit source-ip other on max-rate ([1-9][0-9]*)', 'dns_source'),
    (r'anti-ddos dns-request-limit domain-name ([a-zA-Z0-9.-]+) max-rate ([1-9][0-9]*)', 'dns_domain'),
    (r'anti-ddos dns format-check alert-rate ([1-9][0-9]*)', 'dns_format'),
    (r'anti-ddos first-packet-check (syn|tcp) interval lower-limit ([0-9]+) upper-limit ([0-9]+)', 'first'),
    (r'anti-ddos http-flood slow-attack-check content-length ([1-9][0-9]*) payload-length ([1-9][0-9]*) packet-number ([1-9][0-9]*)', 'http_slow'),
    (r'anti-ddos https-flood ssl-defend (incomplete|empty)-session illegal-session-num ([1-9][0-9]*) interval ([1-9][0-9]*)', 'tls'),
    (r'anti-ddos dynamic-blacklist-item ip ([0-9.]+) time-out ([1-9][0-9]*) zone destination-ip ([0-9.]+)', 'blacklist'),
    (r'undo anti-ddos dynamic-blacklist-item ip ([0-9.]+) zone destination-ip ([0-9.]+)', 'unblacklist'),
    (r'anti-ddos tcp-connection-flood rate-check(?: connection-num ([1-9][0-9]*)(?: interval ([1-9][0-9]*))?)?', 'connection_rate'),
    (r'anti-ddos destination-ip session-limit protocol tcp max-speed ([1-9][0-9]*)', 'session_rate'),
    (r'anti-ddos blacklist-zone-item ip ([0-9.]+)(?: ([0-9.]+))?', 'zone_blacklist'),
    (r'anti-ddos (tcp-abnormal|udp-malformed)-flood(?: alert-rate ([1-9][0-9]*))?', 'protocol_anomaly'),
    (r'anti-ddos http-flood (post|other)-method-check illegal-ratio ([1-9][0-9]*) request-number ([1-9][0-9]*) interval ([1-9][0-9]*) cycle-number ([1-9][0-9]*)', 'http_method'),
    (r'anti-ddos http-flood high-freq-request(?: request-num ([1-9][0-9]*)(?: interval ([1-9][0-9]*))?(?: cycle-number ([1-9][0-9]*))?)?', 'http_frequency'),
    (r'anti-ddos http-flood large-resource resource-size ([1-9][0-9]*) illegal-ratio ([1-9][0-9]*) min-number ([1-9][0-9]*) interval ([1-9][0-9]*)', 'http_resource'),
    (r'anti-ddos http-flood illegal-session-check multi-method-check illegal-session-num ([1-9][0-9]*) interval ([1-9][0-9]*)', 'http_multiple'),
]


def _port_groups(lines):
    """Read nested destination-port contexts before interpreting zone settings."""
    plain, groups, current = [], [], None
    for line in lines:
        line = ' '.join(line.strip().split())
        if match := re.fullmatch(rf'anti-ddos destination-port name ({_OBJECT})', line):
            if current is not None: groups.append(current)
            current = {'name': match[1], 'limits': []}
        elif current is not None:
            if line == 'quit':
                groups.append(current)
                current = None
            elif match := re.fullmatch(r'group-id ([0-9]+)', line):
                current['group_id'] = int(match[1])
            elif match := re.fullmatch(r'port-range ([0-9]+) ([0-9]+)', line):
                lo, hi = map(int, match.groups())
                if not 0 <= lo <= hi <= 65535: raise ValueError('目的端口组范围无效')
                current['ports'] = {'range': [lo, hi]}
            elif match := re.fullmatch(r'source-limit (packets-threshold|bandwidth-threshold) ([1-9][0-9]*)', line):
                current['limits'].append((match[1], int(match[2]), line))
            else: raise ValueError('无法解释的目的端口组命令: ' + line)
        else: plain.append(line)
    if current is not None: groups.append(current)
    for group in groups:
        if 'ports' not in group or not group['limits']: raise ValueError('目的端口组缺少范围或限速动作')
    return plain, groups


def _command_rules(plan):
    lines = plan.get('zone_commands', [])
    if not isinstance(lines, list) or not all(isinstance(line, str) for line in lines):
        raise ValueError('zone_commands 必须是命令列表')
    lines = [' '.join(line.strip().split()) for line in lines]
    lines, port_groups = _port_groups(lines)
    if len(set(lines)) != len(lines): raise ValueError('重复设备命令')
    fields, commands, singles = {}, {}, []
    for line in lines:
        found = False
        if line in _FLAGS:
            key, value, found = line, True, True
        else:
            for pattern, name, convert in _PARAMETERS:
                if m := re.fullmatch(pattern, line):
                    key, value, found = name.format(*m.groups()), convert(m.groups()[-1]), True
                    if key == 'ack_mode':
                        value = m[1]
                        if m[2] is not None:
                            fields['ack_start_delay'] = int(m[2])
                            commands['ack_start_delay'] = line
                    break
        if found:
            if key in fields: raise ValueError('冲突设备命令: ' + line)
            fields[key], commands[key] = value, line
            continue
        for pattern, name in _ACTIONS:
            if m := re.fullmatch(pattern, line):
                singles.append((name, m.groups(), line))
                break
        else: raise ValueError('无法解释的设备命令: ' + line)
    target = _ipv4(fields.get('target', plan.get('target')), '区域目标')
    if plan.get('target') is not None and _ipv4(plan['target'], 'plan.target') != target:
        raise ValueError('plan.target 与区域目标不一致')
    mode = fields.get('ddos_mode', 'detect-clean')
    if plan.get('ddos_mode', mode) != mode: raise ValueError('ddos_mode 与实际命令不一致')
    dynamic = bool(fields.get('dynamic-blacklist-mode auto') and fields.get('anti-ddos dynamic-blacklist action drop'))
    if 'dynamic_blacklist' in plan and plan['dynamic_blacklist'] != dynamic:
        raise ValueError('dynamic_blacklist 与实际命令不一致')
    base, rules = {'dstIP': target}, []
    consumed = {'target', 'ddos_mode', 'dynamic-blacklist-mode auto', 'anti-ddos dynamic-blacklist action drop'}

    def take(key, default=None):
        consumed.add(key)
        return fields.get(key, default)

    def thresholds(kind):
        return {key: value for key, value in [('alert_pps', take(kind + ':rate')),
                ('alert_kbps', take(kind + ':speed'))] if value is not None}

    def add(action, variant, line, selector, params=None, limit=None, unit=None, identity=''):
        rules.append(Rule(target, action, variant, line, {**base, **selector}, limit, unit,
                          parameters={**(params or {}), 'ddos_mode': mode}, id=identity,
                          collateral_checked=action in {'static_drop', 'destination_rate_limit'}))

    for kind, values, line in singles:
        if kind == 'bandwidth':
            protocol, limit = values; limit = int(limit)
            variant = {'udp': 'udp_general', 'other': 'other_ip'}.get(protocol, protocol.replace('-', '_'))
            selector = {'proto': {'not_in': [1, 6, 17]}} if protocol == 'other' else {
                'proto': {'udp': 17, 'tcp': 6, 'icmp': 1}[protocol.split('-')[0]]}
            if protocol.endswith('-fragment'): selector['frag'] = 1
            if protocol == 'udp': selector['dstPort'] = {'not_in': [53, 5060, 443]}
            unit = 'pps' if protocol == 'icmp' else 'Kbps'
            bandwidth_mode = take('bandwidth_mode:' + protocol)
            params = {'native_type': protocol, 'limit': limit, 'unit': unit}
            if bandwidth_mode: params['bandwidth_mode'] = bandwidth_mode
            add('destination_rate_limit', variant, line, selector, params, limit, unit)
        elif kind == 'dns_source':
            rate = int(values[0])
            add('dns_source_query_rate_limit', 'query', line, {'proto': 17, 'dstPort': 53, 'dns_query': 1},
                {'source_query_pps_per_cpu': rate, 'mode': 'on'}, rate, 'pps_per_cpu')
        elif kind == 'dns_domain':
            domain, rate = values[0].rstrip('.').lower(), int(values[1])
            add('dns_exact_domain_query_limit', 'exact_domain', line,
                {'proto': 17, 'dstPort': 53, 'dns_query': 1, 'dns_qname': domain},
                {'domain': domain, 'rate_pps_per_cpu': rate}, rate, 'pps_per_cpu_domain')
        elif kind == 'dns_format':
            add('dns_check', 'format_check', line, {'dstPort': 53, 'proto': {'in': [6, 17]}},
                {'checks': ['dns_malformed'], 'alert_pps': int(values[0]), 'alert_rate_pps': int(values[0])})
        elif kind == 'first':
            packet_kind, lo, hi = values; lo, hi = int(lo), int(hi)
            if lo > hi: raise ValueError('首包重传时间上下限反向')
            variant = 'syn' if packet_kind == 'syn' else 'ack'
            params = {**thresholds(variant), 'lower_ms': lo, 'upper_ms': hi}
            if not {'alert_pps', 'alert_kbps'} & params.keys(): raise ValueError('首包检查缺少触发阈值')
            add('tcp_first_packet_discard', variant, line,
                {'proto': 6, 'tcp_syn': int(variant == 'syn'), 'tcp_ack': int(variant == 'ack'), 'tcp_rst': 0},
                params, identity='ack_first_packet' if variant == 'ack' else 'syn_first_packet')
        elif kind == 'http_slow':
            content, payload, packets = map(int, values)
            concurrent = take('http:concurrent')
            if concurrent is None: raise ValueError('HTTP慢请求检查缺少并发触发阈值')
            add('http_slow_post_check', 'slow_post', line, {'proto': 6, 'dstPort': 80},
                {'concurrent_connections': concurrent, 'content_length_bytes': content,
                 'payload_length_bytes': payload, 'packet_number': packets, 'blacklist': dynamic})
        elif kind == 'tls':
            variant, count, interval = values
            if not take('anti-ddos https-flood ssl-defend') or not take(f'anti-ddos https-flood ssl-defend {variant}-session enable'):
                raise ValueError('TLS会话检查未启用')
            concurrent = take('tls:concurrent')
            if concurrent is None: raise ValueError('TLS会话检查缺少并发触发阈值')
            add('tls_session_anomaly_check', variant, line, {'proto': 6, 'dstPort': 443},
                {'concurrent_connections': concurrent, 'illegal_session_num': int(count),
                 'interval_seconds': int(interval), 'blacklist': dynamic})
        elif kind == 'blacklist':
            source, ttl, destination = values
            if _ipv4(destination, '黑名单目标') != target: raise ValueError('黑名单目标与区域不一致')
            add('address_list', 'temporary', line, {}, {'entries': [{'match': {
                'srcIP': _ipv4(source, '黑名单来源'), 'dstIP': target}, 'ttl': int(ttl)}],
                'list_id': 'native-list:' + source})
        elif kind == 'unblacklist':
            source, destination = values
            if _ipv4(destination, '黑名单目标') != target: raise ValueError('黑名单目标与区域不一致')
            selector = {'srcIP': _ipv4(source, '黑名单来源'), 'dstIP': target}
            rules[:] = [rule for rule in rules if not (rule.action == 'address_list' and
                        rule.variant == 'temporary' and any(entry['match'] == selector
                        for entry in rule.parameters.get('entries', ())))]
            add('address_list', 'remove_dynamic', line, {},
                {'list_id': 'dynamic:' + target, 'remove_entries': [selector], 'generated': True},
                identity='remove_dynamic_' + source)
        elif kind == 'connection_rate':
            number, interval = values
            add('native_connection_check', 'rate_check', line, {'proto': 6},
                {'alert_pps': take('connection:alert-rate', 1000),
                 'connection_num': int(number or 200), 'interval_seconds': int(interval or 5),
                 'blacklist': True, 'blacklist_ttl': 1200, 'group_by': ['srcIP']})
        elif kind == 'session_rate':
            add('connection_limit', 'destination_new_sessions', line, {'proto': 6},
                {'rate': int(values[0]), 'unit': 'pps', 'group_by': ['dstIP']})
        elif kind == 'zone_blacklist':
            network = str(ipaddress.IPv4Network(f'{values[0]}/{values[1] or 32}', strict=False))
            add('address_list', 'zone_static', line, {}, {'list_id': 'zone-static:' + target + ':' + network,
                'entries': [{'match': {'srcIP': network, 'dstIP': target}, 'decision': 'drop'}]})
        elif kind == 'protocol_anomaly':
            protocol, rate = values
            selector = ({'any': [{'tcp_syn': 1, 'tcp_fin': 1}, {'tcp_syn': 1, 'tcp_rst': 1}, {'tcp_flags': 0}]}
                        if protocol == 'tcp-abnormal' else {'udp_malformed': True})
            proto = 6 if protocol == 'tcp-abnormal' else 17
            add('protocol_check', protocol, line, {'proto': proto},
                {'checks': ['tcp_flags' if proto == 6 else 'udp_malformed'], 'alert_pps': int(rate or 1000),
                 'trigger_match': {'all': [base, {'proto': proto}, selector]}})
        else:
            params = {'blacklist': dynamic, 'alert_request_rps': take('http:alert', 4000),
                      'blacklist_ttl': 1200}
            if kind == 'http_method':
                variant = values[0] + '_method'
                params.update(zip(('illegal_ratio_percent', 'request_number', 'interval_seconds', 'cycle_number'), map(int, values[1:])))
            elif kind == 'http_frequency':
                variant = 'high_frequency'
                params.update(zip(('request_number', 'interval_seconds', 'cycle_number'),
                                  [int(value or default) for value, default in zip(values, (80, 5, 1))]))
            elif kind == 'http_resource':
                variant = 'large_resource'
                params.update(zip(('resource_size_kb', 'illegal_ratio_percent', 'min_request_number', 'interval_seconds'), map(int, values)))
            else:
                variant = 'multi_method'
                if not take('anti-ddos http-flood illegal-session-check multi-method-check enable'):
                    raise ValueError('HTTP多消息检查未启用')
                params.update(zip(('illegal_session_num', 'interval_seconds'), map(int, values)))
                if 'http:concurrent' in fields:
                    params['concurrent_connections'] = take('http:concurrent')
            add('native_http_behavior', variant, line, {'proto': 6, 'dstPort': 80}, params)
            rules[-1] = replace(rules[-1], match={'proto': 6, 'any': [
                {'dstIP': target, 'dstPort': 80}, {'srcIP': target, 'srcPort': 80}]})
    ack_enabled = take('anti-ddos ack-flood session-check enable', False)
    ack_enabled |= take('anti-ddos ack-flood session-check', False) or 'ack:session_rate' in fields
    if ack_enabled:
        params = {**thresholds('ack'), 'enabled': True, 'mode': take('ack_mode', 'loose'),
                  'observer_id': plan.get('zone', 'ack:' + target), 'blacklist': dynamic}
        session_rate = take('ack:session_rate')
        if session_rate is not None: params['alert_pps'] = session_rate
        if not {'alert_pps', 'alert_kbps'} & params.keys(): params['alert_pps'] = 20000
        params['start_delay'] = take('ack_start_delay', 3)
        add('tcp_ack_session_check', 'same_observer_auto', 'anti-ddos ack-flood session-check enable',
            {'proto': 6, 'tcp_syn': 0, 'tcp_ack': 1, 'tcp_rst': 0}, params)
    for protocol in ('syn', 'syn-ack'):
        command = f'anti-ddos {protocol}-flood source-detect'
        if fields.get(command) or protocol + ':source_mode' in fields:
            take(command)
            params = {**thresholds(protocol), 'mode': take(protocol + ':source_mode', 'basic')}
            if not {'alert_pps', 'alert_kbps'} & params.keys(): params['alert_pps'] = 2000
            if protocol == 'syn': params['validity'] = 1800
            add('synack_source_detect' if protocol == 'syn-ack' else 'native_syn_source_auth', 'source_detect', command,
                {'proto': 6, 'tcp_syn': 1, 'tcp_ack': int(protocol == 'syn-ack'), 'tcp_rst': 0}, params,
                identity='synack_source_detect' if protocol == 'syn-ack' else '')
    if {'syn:rate', 'syn:speed'} & (fields.keys() - consumed):
        add('tcp_syn_rate_defend', 'target_rate_only', commands.get('syn:rate', commands.get('syn:speed')),
            {'proto': 6, 'tcp_syn': 1, 'tcp_ack': 0}, thresholds('syn'))
    for group in port_groups:
        for kind, limit, command in group['limits']:
            unit = 'pps' if kind == 'packets-threshold' else 'Kbps'
            add('rate_limit', 'destination_port_source', command,
                {'dstPort': group['ports'], 'proto': {'in': [6, 17]}},
                {'rate': limit, 'unit': unit, 'group_by': ['srcIP']},
                identity=group['name'] + ('.pps' if unit == 'pps' else '.bandwidth'))
    unused = fields.keys() - consumed
    if unused: raise ValueError('配置缺少对应处理动作: ' + ', '.join(commands[key] for key in sorted(unused)))
    return target, rules


_ALIASES = {'native_ACK_session_check': 'tcp_ack_session_check', 'dns_malformed_packet_check': 'dns_check',
            'http_post_method_ratio_check': 'native_http_behavior', 'http_other_method_ratio_check': 'native_http_behavior',
            'http_source_high_request_rate_check': 'native_http_behavior', 'http_large_resource_check': 'native_http_behavior',
            'http_multiple_message_body_check': 'native_http_behavior'}


def _global_configuration(plan):
    """Fold static-list updates and read shared mechanism settings."""
    entries, remaining, settings = [], [], {}
    for line in plan.get('global_commands') or []:
        line = ' '.join(line.split())
        if m := re.fullmatch(r'(undo )?anti-ddos (blacklist|bypass)-item ip (all|[0-9.]+)(?: ([0-9.]+))?', line):
            undo, kind, address, mask = m.groups()
            if address == 'all':
                if not undo: raise ValueError('all 仅用于撤销名单')
                entries = [entry for entry in entries if entry['kind'] != kind]
                continue
            network = ipaddress.IPv4Network(f'{address}/{mask or 32}', strict=False)
            selector = {'srcIP': str(network)}
            entries = [entry for entry in entries if not (entry['kind'] == kind and entry['match'] == selector)]
            if not undo:
                entries.append({'match': selector, 'kind': kind, 'decision': 'drop' if kind == 'blacklist' else 'allow',
                                'exempt': [] if kind == 'blacklist' else ['filter', 'rate', 'tcp', 'application',
                                    '__list:dynamic:' + str(plan.get('target'))]})
        elif m := re.fullmatch(r'anti-ddos defend blacklist-timeout ([1-9][0-9]*)(?: protocol (tcp|udp|http|https|dns))?', line):
            settings['blacklist_ttl:' + (m[2] or 'all')] = int(m[1]) * 60
        elif m := re.fullmatch(r'anti-ddos ack-flood check-times-setting (.+)', line):
            tokens = m[1].split()
            if len(tokens) % 2: raise ValueError('ACK检查次数需要参数和值')
            for name, value in zip(tokens[::2], tokens[1::2]):
                if name not in {'retransfer-times', 'fail-times', 'ok-times'}:
                    raise ValueError('未知ACK检查参数: ' + name)
                settings[name.replace('-', '_')] = _positive(value, name)
        elif m := re.fullmatch(r'anti-ddos source-ip detect aging-time ([1-9][0-9]*)', line):
            settings['source_validity'] = int(m[1])
        elif line.startswith(('anti-ddos dynamic-blacklist-item ', 'undo anti-ddos dynamic-blacklist-item ')):
            remaining.append(line)
        elif line in {'firewall defend icmp-fragment enable', 'undo firewall defend icmp-fragment enable'}:
            settings['icmp_fragment'] = not line.startswith('undo ')
        else:
            raise ValueError('无法解释的全局命令: ' + line)
    entries.sort(key=lambda entry: ipaddress.IPv4Network(entry['match']['srcIP']).prefixlen)
    return entries, remaining, settings


def _native(plan):
    from .filters import parse_filters
    original_global = plan.get('global_commands') or []
    entries, global_lines, settings = _global_configuration(plan)
    plan = {**plan, 'zone_commands': [*plan.get('zone_commands', []), *global_lines], 'global_commands': []}
    filter_order = None
    if 'definition_commands' in plan or 'filter_definitions' in plan:
        filtered = parse_filters(plan)
        target, rules = filtered.target, list(filtered.actions)
        filter_order = filtered.order_source
    elif plan.get('zone_commands'):
        target, rules = _command_rules(plan)
    else:
        target, rules = _ipv4(plan.get('target'), 'plan.target'), []
    declared = plan.get('normalized_actions')
    if declared is not None:
        remaining, ordered = list(rules), []
        for item in declared:
            family = _ALIASES.get(item['action'], item['action'])
            candidates = [rule for rule in remaining if rule.action == family and
                          (rule.variant == item.get('variant', '') or family in {'tcp_ack_session_check', 'dns_check'})]
            if len(candidates) > 1:
                candidates = [rule for rule in candidates if all(rule.parameters.get(key) == value
                              for key, value in item.get('parameters', {}).items())]
            if len(candidates) != 1: raise ValueError('动作声明与实际命令不一致: ' + item['action'])
            rule = candidates[0]
            if any(rule.parameters.get(key) != value for key, value in item.get('parameters', {}).items()):
                raise ValueError('动作参数与实际命令不一致: ' + item['action'])
            remaining.remove(rule)
            ordered.append(replace(rule, id=item.get('id', '')))
        if remaining: raise ValueError('normalized_actions 遗漏实际配置动作')
        rules = ordered
    for index, rule in enumerate(rules):
        protocol = ('http' if rule.action in {'native_http_behavior', 'http_slow_post_check'} else
                    'https' if rule.action == 'tls_session_anomaly_check' else 'tcp')
        shared = {key: value for key, value in settings.items() if key in {'retransfer_times', 'fail_times', 'ok_times'}}
        ttl = settings.get('blacklist_ttl:' + protocol, settings.get('blacklist_ttl:all'))
        if ttl is not None: shared['blacklist_ttl'] = ttl
        if rule.action in {'native_syn_source_auth', 'tcp_ack_session_check'}:
            shared['validity'] = settings.get('source_validity', rule.parameters.get('validity', 1800))
        rules[index] = replace(rule, parameters={**rule.parameters, **shared})
    if settings.get('icmp_fragment'):
        rules.append(Rule(target, 'drop', 'icmp_fragment', 'firewall defend icmp-fragment enable',
                          match={'proto': 1, 'frag': 1}, id='icmp_fragments'))
    if entries:
        for entry in entries:
            if entry['decision'] == 'allow':
                entry['exempt'] = ['filter', 'rate', 'tcp', 'application', '__list:dynamic:' + target]
        rules.insert(0, Rule(target, 'address_list', 'static', 'anti-ddos blacklist/bypass-item',
                            parameters={'list_id': 'native-static', 'entries': entries}, id='global_static',
                            priority=0, module='lists'))
    if not rules:
        if plan.get('global_commands') == [] and any(line.startswith('undo ') for line in original_global):
            return Policy(target, (), 'configured_priority_and_default_order')
        raise ValueError('配置没有可执行动作')
    identities = [rule.id or f'action_{i + 1}' for i, rule in enumerate(rules)]
    if len(rules) == 1 and not entries and not filter_order and not (declared and declared[0].get('id')):
        identities = ['action_1']
    policy = _combination(target, rules, identities, 'configured_priority_and_default_order' if entries else
                          filter_order if filter_order else
                          'normalized_actions_order' if declared and len(rules) > 1 else
                          'single_action' if len(rules) == 1 else 'configured_priority_and_default_order')
    execution = plan.get('execution', {})
    application_actions = {'native_http_behavior', 'http_slow_post_check', 'tls_session_anomaly_check',
                           'dns_check', 'dns_source_query_rate_limit', 'dns_exact_domain_query_limit'}
    observers = execution.get('observation_points', {})
    policy = replace(policy, actions=tuple(
        replace(rule, observe_at=observers.get(rule.id, observers.get('application', 'before:application')),
                state_scope='native-application:' + target,
                parameters={**rule.parameters, 'trigger_observe_at': 'local'})
        if rule.action in application_actions else rule for rule in policy.actions), events=tuple(plan.get('events', ())))
    if execution:
        priorities = execution.get('priorities', {})
        policy = replace(policy, actions=tuple(replace(rule, priority=priorities.get(rule.id)) for rule in policy.actions),
                         order_source='configured_priority_and_default_order', stages=tuple(execution.get('stages', ())),
                         priority_direction=execution.get('priority_direction', 'ascending'))
    return policy


def _combination(target, actions, ids, order_source):
    if not actions or len(ids) != len(actions) or len(set(ids)) != len(ids):
        raise ValueError('动作需要非空且ID唯一')
    if any(action.target != target for action in actions): raise ValueError('组合动作必须属于同一目标IP')
    seen, tls_threshold = set(), None
    for rule in actions:
        key = (rule.action, rule.variant, rule.command if rule.action in {'static_drop', 'address_list'} else '')
        if rule.action == 'dns_exact_domain_query_limit': key += (rule.parameters['domain'],)
        if rule.action == 'rate_limit' and rule.variant == 'destination_port_source': key += (rule.id,)
        if key in seen: raise ValueError('重复或冲突的设备动作: ' + rule.action)
        seen.add(key)
        if rule.action == 'tls_session_anomaly_check':
            threshold = rule.parameters['concurrent_connections']
            if tls_threshold is not None and tls_threshold != threshold: raise ValueError('同一目标的TLS并发阈值冲突')
            tls_threshold = threshold
    return Policy(target, tuple(replace(rule, id=identity) for rule, identity in zip(actions, ids)), order_source)


def parse_plan(plan):
    if not isinstance(plan, dict): raise ValueError('plan 必须是字典')
    if plan.get('schema_version') == 'state-match-action-1':
        from .model import parse_model_plan
        return parse_model_plan(plan)
    if plan.get('schema_version') == 'kt2-sequential-plan-1':
        actions, ids, events = [], [], []
        for step in plan['steps']:
            child = parse_plan(step['plan'])
            child_ids = [step['id']] if len(child.actions) == 1 else [step['id'] + '.' + name for name in child.action_ids]
            ids.extend(child_ids)
            renamed = dict(zip(child.action_ids, child_ids))
            points = {prefix + old: prefix + new for old, new in renamed.items() for prefix in ('before:', 'after:')}
            for rule in child.actions:
                params = dict(rule.parameters)
                if 'trigger_observe_at' in params:
                    params['trigger_observe_at'] = points.get(params['trigger_observe_at'], params['trigger_observe_at'])
                if 'exempt' in params:
                    params['exempt'] = [renamed.get(name, name) for name in params['exempt']]
                actions.append(replace(rule, observe_at=points.get(rule.observe_at, rule.observe_at), parameters=params))
            events.extend({**event, 'rule': renamed.get(event['rule'], event['rule'])} for event in child.events)
        if not actions: raise ValueError('steps 不能为空')
        policy = _combination(_ipv4(plan.get('target', actions[0].target), '组合目标'), actions, ids, 'steps_order')
        return replace(policy, events=tuple(events))
    return _native(plan)
