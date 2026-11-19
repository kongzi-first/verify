"""Parse deterministic Huawei IP/TCP/UDP drop filters into ordinary rules.

    A rule's optional fields are conjunctive. Applied rules are ordered by
    preference and scoped by their destination /32 zone. No command is ignored.
"""
from __future__ import annotations

import ipaddress
import re

from .fields import normalize_match
from .native import NativePolicy, NativeRule, _OBJECT, _ipv4, _positive


def _definitions(plan):
    if 'definition_commands' in plan and 'filter_definitions' in plan:
        raise ValueError('只能提供一种过滤器定义格式')
    if 'filter_definitions' in plan:
        blocks = plan['filter_definitions']
        if not isinstance(blocks, list) or not blocks or any(
                not isinstance(block, list) or not block for block in blocks):
            raise ValueError('filter_definitions 必须是非空命令块列表')
        lines = [line for block in blocks for line in block]
    else:
        lines = plan.get('definition_commands')
    if not isinstance(lines, list) or not lines or any(not isinstance(line, str) for line in lines):
        raise ValueError('过滤器定义必须是非空字符串列表')
    return lines


def _body(kind, lines, *, source_port_union=False):
    selector, seen = {}, set()
    protocol = {'tcp': 6, 'udp': 17}.get(kind)
    if protocol is not None:
        selector['proto'] = protocol
    dropped = False
    for line in lines:
        if match := re.fullmatch(r'(source|destination)-ip ip ([0-9.]+) ([0-9]+)', line):
            field = 'srcIP' if match[1] == 'source' else 'dstIP'
            address = _ipv4(match[2], field)
            prefix = int(match[3])
            if not 0 <= prefix <= 32:
                raise ValueError('过滤器 IPv4 前缀长度超出 0–32')
            network = ipaddress.IPv4Network(f'{address}/{prefix}', strict=False)
            value = str(network.network_address) if prefix == 32 else str(network)
        elif match := re.fullmatch(r'(source|destination)-port (equal|range) ([0-9]+)(?: ([0-9]+))?', line):
            field = 'srcPort' if match[1] == 'source' else 'dstPort'
            lower = int(match[3])
            upper = int(match[4]) if match[4] is not None else lower
            if (match[2] == 'equal') != (match[4] is None) or not 0 <= lower <= upper <= 65535:
                raise ValueError('端口需要 equal N 或 range LOW HIGH，范围为 0–65535')
            value = lower if lower == upper else {'range': [lower, upper]}
        elif match := re.fullmatch(r'protocol ([0-9]+)', line):
            field, value = 'proto', int(match[1])
            if not 0 <= value <= 255 or protocol is not None and protocol != value:
                raise ValueError('protocol 与过滤器类型矛盾或超出 0–255')
        elif match := re.fullmatch(r'packet-length min ([0-9]+) max ([0-9]+)', line):
            field = 'ip_len'
            lower, upper = int(match[1]), int(match[2])
            if not 20 <= lower <= upper <= 65535:
                raise ValueError('IP 报文长度区间必须在 20–65535 内且递增')
            value = lower if lower == upper else {'range': [lower, upper]}
        elif match := re.fullmatch(r'fragment (non|first|middle|last)', line):
            field = 'fragment_position'
            value = {'non': 0, 'first': 1, 'middle': 2, 'last': 3}[match[1]]
            selector['frag'] = int(value != 0)
        elif match := re.fullmatch(r'tcp-flag ([0-9]+)', line):
            field, value = 'tcp_flags', int(match[1])
            if not 0 <= value <= 511:
                raise ValueError('tcp-flag 超出 0–511')
        elif line == 'action drop':
            field, value, dropped = 'action', None, True
        else:
            raise ValueError('无法解释的静态过滤器命令: ' + line)
        if source_port_union and field == 'srcPort':
            if not re.fullmatch(r'source-port range [0-9]+ [0-9]+', line):
                raise ValueError('业务补集格式只允许 source-port range 区间')
            selector.setdefault(field, {'in': []})['in'].append(value)
            continue
        if field in seen:
            raise ValueError('过滤器条件重复: ' + field)
        seen.add(field)
        if field != 'action':
            selector[field] = value
    if not dropped:
        raise ValueError('静态过滤器必须显式声明 action drop')
    if 'tcp_flags' in selector:
        if selector.get('proto', 6) != 6:
            raise ValueError('tcp-flag 只能用于 TCP')
        selector['proto'] = 6
        if selector.get('fragment_position') in {2, 3}:
            raise ValueError('非首片不能包含 TCP flags 条件')
    if {'srcPort', 'dstPort'} & selector.keys():
        if 'proto' not in selector:
            selector['proto'] = {'in': [6, 17]}
        elif selector['proto'] not in (6, 17):
            raise ValueError('端口条件只能用于 TCP/UDP')
    return normalize_match(selector)


def _namespace_spec(plan):
    """Only registered compiler dialects declare repeated ports to be a union.

    General filters retain their duplicate-field rejection. Here the command
    intervals must also equal the declared complete complement, never its hull.
    This checks P; the upstream business B is still supplied independently.
    """
    schema = plan.get('schema')
    if schema not in {'UDP-closed-business-complement-native-plan-1',
                      'TCP80-closed-business-complement-native-plan-1'}:
        return None
    udp = schema.startswith('UDP-')
    ports = plan.get('protected_source_ports')
    if (not isinstance(ports, list) or not 1 <= len(ports) <= 256
            or any(type(port) is not int or not 1024 <= port <= (64511 if udp else 65535) for port in ports)
            or ports != sorted(set(ports)) or udp and len(ports) != 3):
        raise ValueError('业务补集的受保护端口格式无效')
    ranges = [];start = 1
    for port in ports:
        if start < port:ranges.append([start, port - 1])
        start = port + 1
    if start <= 65535:ranges.append([start, 65535])
    token = plan.get('token')
    if (not isinstance(token, str) or not re.fullmatch('[0-9a-f]{12}', token)
            or plan.get('filter_name') != 'v2p_f' + token
            or plan.get('zone_name') != 'v2p_z' + token
            or plan.get('source_port_ranges') != ranges or len(ranges) > 16
            or plan.get('port_zero_covered') is not False
            or plan.get('method_id') != ('closed_business_namespace_complement' if udp else 'closed_TCP80_business_namespace_complement')):
        raise ValueError('业务补集声明与编译器区间或对象标识不一致')
    expected = {'proto': 17 if udp else 6,
                'dstIP': _ipv4(plan.get('destination_ip'), 'destination_ip'),
                'dstPort': plan.get('destination_port'), 'frag': 0, 'fragment_position': 0,
                'srcPort': {'in': [lo if lo == hi else {'range': [lo, hi]} for lo, hi in ranges]}}
    if type(expected['dstPort']) is not int or not 0 <= expected['dstPort'] <= 65535:
        raise ValueError('业务补集目标端口无效')
    if udp:expected['srcIP'] = _ipv4(plan.get('source_ip'), 'source_ip')
    elif plan.get('source_scope') != 'all_sources':
        raise ValueError('TCP业务补集必须明确声明全来源范围')
    return 'udp' if udp else 'tcp', expected


def _activation(plan, names):
    lines = plan.get('activation_commands')
    if not isinstance(lines, list) or any(not isinstance(line, str) for line in lines):
        raise ValueError('activation_commands 必须是字符串列表')
    if not lines or not (match := re.fullmatch(rf'ddos-zone name ({_OBJECT})', lines[0])):
        raise ValueError('缺少 ddos-zone 定义')
    zone = match[1]
    for key in ('zone', 'zone_name'):
        if key in plan and plan[key] != zone:
            raise ValueError(key + ' 与激活命令不一致')
    try:
        end = lines.index('quit', 1)
    except ValueError as exc:
        raise ValueError('防护区域命令缺少 quit') from exc
    target = alert = None
    clean = False
    applies = {}
    for line in lines[1:end]:
        if match := re.fullmatch(r'ip address ([0-9.]+) 32', line):
            if target is not None:
                raise ValueError('防护区域目标重复')
            target = _ipv4(match[1], '区域目标')
        elif line == 'ddos-mode detect-clean' and not clean:
            clean = True
        elif match := re.fullmatch(r'anti-ddos filter attack alert-rate ([0-9]+)', line):
            if alert is not None:
                raise ValueError('过滤器告警率重复')
            alert = _positive(match[1], '过滤器告警率')
        elif match := re.fullmatch(rf'apply anti-ddos filter name ({_OBJECT}) preference ([0-9]+)', line):
            if match[1] in applies:
                raise ValueError('过滤器重复应用: ' + match[1])
            applies[match[1]] = _positive(match[2], 'preference')
        else:
            raise ValueError('无法解释的过滤器激活命令: ' + line)
    if target is None or not clean or alert is None:
        raise ValueError('缺少目标 /32、清洗模式或过滤器告警率')
    if set(applies) != set(names) or len(set(applies.values())) != len(applies):
        raise ValueError('定义必须各应用一次，且 preference 必须唯一')
    interface = lines[end + 1:]
    if len(interface) != 4 or re.fullmatch(r'interface [A-Za-z][A-Za-z0-9/._-]*', interface[0]) is None or \
            set(interface[1:3]) != {'anti-ddos flow-statistic enable', 'anti-ddos clean enable'} or interface[3] != 'quit':
        raise ValueError('过滤器入口接口命令无效或未完整解释')
    return target, applies, alert, interface[0].removeprefix('interface ')


def parse_filters(plan):
    namespace = _namespace_spec(plan)
    if plan.get('global_commands') not in (None, []):
        raise ValueError('静态过滤计划不支持额外全局命令')
    for key in ('zone_commands', 'normalized_actions'):
        if plan.get(key) not in (None, []):
            raise ValueError('静态过滤计划包含未解释的 ' + key)
    if 'interface_prerequisites' in plan and (
            not isinstance(plan['interface_prerequisites'], list) or
            any(not isinstance(line, str) for line in plan['interface_prerequisites']) or
            sorted(plan['interface_prerequisites']) !=
            ['anti-ddos clean enable', 'anti-ddos flow-statistic enable']):
        raise ValueError('interface_prerequisites 与静态过滤入口要求不一致')
    lines = _definitions(plan)
    blocks, cursor = [], 0
    while cursor < len(lines):
        header = re.fullmatch(rf'anti-ddos filter name ({_OBJECT}) type (ip|tcp|udp)', lines[cursor])
        if header is None:
            raise ValueError('无法解析 IP/TCP/UDP 过滤器定义头')
        name, kind = header[1], header[2]
        cursor += 1
        start = cursor
        while cursor < len(lines) and lines[cursor] != 'quit':
            cursor += 1
        if cursor == len(lines):
            raise ValueError('过滤器定义缺少 quit')
        if any(old_name == name for old_name, _ in blocks):
            raise ValueError('过滤器名称重复: ' + name)
        selector = _body(kind, lines[start:cursor], source_port_union=namespace is not None)
        if namespace is not None and (kind, selector) != namespace:
            raise ValueError('业务补集实际命令与声明的精确范围不一致')
        blocks.append((name, selector))
        cursor += 1
    if not 1 <= len(blocks) <= 32:
        raise ValueError('静态过滤计划需要 1–32 条规则')
    if namespace is not None and len(blocks) != 1:
        raise ValueError('业务补集格式必须是一个完整过滤器对象')
    target, applies, alert, interface = _activation(plan, [name for name, _ in blocks])
    if 'target' in plan and _ipv4(plan['target'], 'plan.target') != target:
        raise ValueError('plan.target 与区域目标不一致')
    if 'filter_name' in plan and (len(blocks) != 1 or plan['filter_name'] != blocks[0][0]):
        raise ValueError('filter_name 与过滤器定义不一致')
    rules = []
    for name, selector in blocks:
        if 'dstIP' in selector and ipaddress.IPv4Address(target) not in ipaddress.IPv4Network(selector['dstIP']):
            raise ValueError('过滤器目的前缀与区域目标无交集: ' + name)
        # Zone attachment intersects even a broad or omitted destination prefix.
        rules.append(NativeRule(name, applies[name], {**selector, 'dstIP': target}))
    return NativePolicy(target, 'static_filter', 'rules', 'native static drop filters',
                        {'dstIP': target}, rules=tuple(sorted(rules, key=lambda rule: rule.preference)),
                        parameters={'alert_pps': alert, 'interface': interface},
                        scope_note='各规则字段合取，规则范围并集；实际范围与目的 /32 Zone 取交集')
