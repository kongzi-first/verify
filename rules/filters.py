"""Parse deterministic Huawei IP/TCP/UDP drop filters into ordinary rules.

    A rule's optional fields are conjunctive. Applied rules are ordered by
    preference and scoped by their destination /32 zone. No command is ignored.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import replace

from .fields import normalize_match
from .model import Rule, Policy
from .native import _OBJECT, _ipv4, _positive
from .matching import matches


def _fingerprint(line):
    segments = re.findall(r'offset ([0-9]+) content (.*?)(?= offset [0-9]+ content |$)',
                          line.removeprefix('fingerprint '))
    predicates = []
    for offset, content in segments:
        pieces = re.split(r'(\\x[0-9a-fA-F]{2})', content)
        if any('\\x' in piece for piece in pieces[::2]):
            raise ValueError('fingerprint 字节转义必须为 \\xHH')
        data = b''.join(bytes.fromhex(piece[2:]) if index % 2 else piece.encode()
                        for index, piece in enumerate(pieces))
        predicates.append({'hex_at': [int(offset), data.hex()]})
    if not predicates: raise ValueError('fingerprint 缺少 offset/content')
    return predicates[0] if len(predicates) == 1 else {'all': predicates}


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


def _body(kind, lines):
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
        elif match := re.fullmatch(r'fingerprint offset ([0-9]+) content (.+)', line):
            field, value = 'payload', _fingerprint(line)
        elif line == 'action drop':
            field, value, dropped = 'action', None, True
        else:
            raise ValueError('无法解释的静态过滤器命令: ' + line)
        if field in seen:
            if field == 'action': raise ValueError('过滤器处置重复')
            previous = selector[field]
            values = previous['in'] if isinstance(previous, dict) and 'in' in previous else [previous]
            selector[field] = {'in': [*values, value]}
            if field == 'fragment_position':
                selector['frag'] = {'in': sorted({int(position != 0) for position in selector[field]['in']})}
            continue
        seen.add(field)
        if field != 'action':
            selector[field] = value
    if not dropped:
        raise ValueError('静态过滤器必须显式声明 action drop')
    if 'tcp_flags' in selector:
        if selector.get('proto', 6) != 6:
            raise ValueError('tcp-flag 只能用于 TCP')
        selector['proto'] = 6
        positions = selector.get('fragment_position')
        if positions in (2, 3) or isinstance(positions, dict) and {2, 3} & set(positions.get('in', [])):
            raise ValueError('非首片不能包含 TCP flags 条件')
    if {'srcPort', 'dstPort'} & selector.keys():
        if 'proto' not in selector:
            selector['proto'] = {'in': [6, 17]}
        elif (not isinstance(selector['proto'], dict) and selector['proto'] not in (6, 17) or
              isinstance(selector['proto'], dict) and not set(selector['proto'].get('in', [])) <= {6, 17}):
            raise ValueError('端口条件只能用于 TCP/UDP')
    return normalize_match(selector)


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
    extra = []
    mode = None
    applies = {}
    for line in lines[1:end]:
        if match := re.fullmatch(r'ip address ([0-9.]+) 32', line):
            if target is not None:
                raise ValueError('防护区域目标重复')
            target = _ipv4(match[1], '区域目标')
        elif match := re.fullmatch(r'ddos-mode (detect-only|detect-clean)', line):
            if mode is not None: raise ValueError('防护模式重复')
            mode = match[1]
        elif match := re.fullmatch(r'anti-ddos filter attack alert-rate ([0-9]+)', line):
            if alert is not None:
                raise ValueError('过滤器告警率重复')
            alert = _positive(match[1], '过滤器告警率')
        elif match := re.fullmatch(rf'apply anti-ddos filter name ({_OBJECT}) preference ([0-9]+)', line):
            if match[1] in applies:
                raise ValueError('过滤器重复应用: ' + match[1])
            applies[match[1]] = _positive(match[2], 'preference')
        else:
            extra.append(line)
    if target is None or mode is None or alert is None:
        raise ValueError('缺少目标 /32、防护模式或过滤器告警率')
    if set(applies) != set(names) or len(set(applies.values())) != len(applies):
        raise ValueError('定义必须各应用一次，且 preference 必须唯一')
    in_interface = False
    for line in lines[end + 1:]:
        if re.fullmatch(r'interface [A-Za-z][A-Za-z0-9/._-]*', line) and not in_interface:
            in_interface = True
        elif line == 'quit' and in_interface:
            in_interface = False
        elif in_interface and line in {'anti-ddos flow-statistic enable', 'anti-ddos clean enable'}:
            continue
        else:
            raise ValueError('无法解释的接口命令: ' + line)
    if in_interface: raise ValueError('接口命令缺少 quit')
    return target, applies, alert, extra, mode


def parse_filters(plan):
    if plan.get('global_commands') not in (None, []):
        raise ValueError('静态过滤计划不支持额外全局命令')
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
        selector = _body(kind, lines[start:cursor])
        blocks.append((name, selector))
        cursor += 1
    if not blocks:
        raise ValueError('静态过滤计划需要非空规则')
    target, applies, alert, extra, mode = _activation(plan, [name for name, _ in blocks])
    if 'target' in plan and _ipv4(plan['target'], 'plan.target') != target:
        raise ValueError('plan.target 与区域目标不一致')
    if 'filter_name' in plan and plan['filter_name'] not in {name for name, _ in blocks}:
        raise ValueError('filter_name 与过滤器定义不一致')
    rules = []
    for name, selector in blocks:
        if 'dstIP' in selector and not matches({'dstIP': target}, {'dstIP': selector['dstIP']}):
            raise ValueError('过滤器目的前缀与区域目标无交集: ' + name)
        # Zone attachment intersects even a broad or omitted destination prefix.
        rules.append(Rule(target, 'static_drop', 'filter', name,
                          {**selector, 'dstIP': target}, parameters={'alert_pps': alert, 'ddos_mode': mode},
                          id=name, priority=applies[name], module='filter'))
    if alert > 1:
        trigger_match = {'any': [rule.match for rule in rules]}
        rules = [replace(rule, parameters={**rule.parameters, 'trigger_match': trigger_match,
                 'trigger_observe_at': 'before:filter', 'state_scopes': {'trigger': 'filter-zone:' + target}})
                 for rule in rules]
    extra.extend(plan.get('zone_commands') or [])
    if extra:
        from .native import _native
        native_plan = {'target': target, 'zone_commands': list(dict.fromkeys([
            f'ip address {target} 32', 'ddos-mode ' + mode, *extra]))}
        if plan.get('normalized_actions'): native_plan['normalized_actions'] = plan['normalized_actions']
        native = _native(native_plan)
        rules.extend(replace(rule, id='native.' + rule.id) for rule in native.actions)
        return Policy(target, tuple(rules), 'configured_priority_and_default_order')
    if plan.get('normalized_actions'): raise ValueError('动作声明缺少实际命令')
    return Policy(target, tuple(sorted(rules, key=lambda rule: rule.priority)), 'filter_preference_ascending')
