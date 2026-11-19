"""Interpret the commands in one read-only AntiDDoS plan."""

from __future__ import annotations

import re
import ipaddress
from collections import Counter
from dataclasses import dataclass, replace


@dataclass(frozen=True)
class NativeRule:
    name: str
    preference: int
    match: dict
    action: str = "drop"


@dataclass(frozen=True)
class NativeComponent:
    name: str
    action: str
    variant: str
    command: str
    match: dict
    parameters: dict


@dataclass(frozen=True)
class NativePolicy:
    target: str
    action: str
    variant: str
    command: str
    match: dict
    limit: int | None = None
    unit: str | None = None
    scope_note: str = ""
    parameters: dict | None = None
    collateral_checked: bool = True
    rules: tuple[NativeRule, ...] = ()
    components: tuple[NativeComponent, ...] = ()
    actions: tuple[NativePolicy, ...] = ()
    action_ids: tuple[str, ...] = ()
    order_source: str = "single_action"


_GENERAL = re.compile(r"bandwidth-limit destination-ip type (udp|udp-fragment|icmp|other) max-speed ([1-9][0-9]*)\Z")
_DNS = re.compile(r"anti-ddos dns-request-limit source-ip other on max-rate ([1-9][0-9]*)\Z")
_DNS_DOMAIN = re.compile(
    r"anti-ddos dns-request-limit domain-name ([a-z0-9][a-z0-9.-]{0,61}[a-z0-9]) max-rate ([1-9][0-9]*)\Z")
_OBJECT = r'[A-Za-z][A-Za-z0-9_-]{0,63}'


def _ipv4(value: object, label: str) -> str:
    try:
        if not isinstance(value, str):
            raise ValueError
        return str(ipaddress.IPv4Address(value))
    except ValueError as exc:
        raise ValueError(f'{label} 必须是 IPv4 地址') from exc


def _object(value: object, label: str) -> str:
    if not isinstance(value, str) or re.fullmatch(_OBJECT, value) is None:
        raise ValueError(f'{label} 不是可解析的华为对象名')
    return value


def _positive(value: str, label: str, maximum: int | None = None) -> int:
    result = int(value)
    if result <= 0 or maximum is not None and result > maximum:
        raise ValueError(f'{label} 超出可解析范围')
    return result
_KNOWN = [
    re.compile(pattern + r"\Z") for pattern in (
        r"bandwidth-limit destination-ip type udp mode strict",
        r"dynamic-blacklist-mode auto",
        r"anti-ddos dynamic-blacklist action drop",
        r"anti-ddos (syn|ack)-flood defend alert-(rate|speed) [0-9]+",
        r"anti-ddos first-packet-check (syn|tcp) interval lower-limit [0-9]+ upper-limit [0-9]+",
        r"anti-ddos http-flood concurrent-connection alert-number [0-9]+",
        r"anti-ddos http-flood slow-attack-check content-length [0-9]+ payload-length [0-9]+ packet-number 10",
        r"anti-ddos tls-flood concurrent-connection alert-number [0-9]+",
        r"anti-ddos https-flood ssl-defend",
        r"anti-ddos https-flood ssl-defend (incomplete|empty)-session enable",
        r"anti-ddos https-flood ssl-defend (incomplete|empty)-session illegal-session-num [0-9]+ interval [0-9]+",
    )
]


def _parse_native_plan(plan: dict) -> NativePolicy:
    """The command text is authoritative; normalized_actions checks its interpretation."""
    if isinstance(plan.get('normalized_actions'), list) and len(plan['normalized_actions']) > 32:
        raise ValueError('组合最多32个动作')
    schema = plan.get('schema_version')
    if plan.get('profile') == 'kt2-ACK-observation-transition-1':
        return _parse_ack_observation_plan(plan)
    if isinstance(plan.get('normalized_actions'), list) and len(plan['normalized_actions']) > 1:
        return _parse_multiple_actions(plan)
    zone_lines = plan.get('zone_commands')
    if schema in {'v2-ack-synack-combo-research-plan-1',
                  'v2-ack-synack-combo-feedback300-plan-1',
                  'huawei-ack-synack-combo-v1'} or \
            isinstance(zone_lines, list) and \
            'anti-ddos syn-ack-flood source-detect' in zone_lines:
        return _parse_ack_synack_combo_plan(plan)
    if 'definition_commands' in plan or 'filter_definitions' in plan:
        if schema in {'v2-ipfragment-proto253-dual-length-research-plan-1',
                      'v2-icmpfragment-proto1-dual-length-research-plan-1',
                      'huawei-fragment-first-last-v1'}:
            return _parse_dual_fragment_plan(plan)
        # Preserve the calibrated payload dialect and its strict consistency
        # checks. Other payloads require an explicit byte-space model.
        definitions = plan.get('definition_commands')
        if isinstance(plan.get('filter_name'), str) and \
                re.fullmatch(r'v2p_f[0-9a-f]{12}', plan['filter_name']) and \
                isinstance(definitions, list) and any(
                    isinstance(line, str) and line.startswith('fingerprint ') for line in definitions):
            return _known_payload_plan(plan)
        from .filters import parse_filters
        return parse_filters(plan)
    if plan.get('global_commands') not in (None, []):
        raise ValueError('普通原生计划不支持额外全局命令')
    if plan.get("profile") != "kt2-knowledge-v1":
        raise ValueError("不支持这份 plan 的设备配置版本")
    target = _ipv4(plan.get("target"), "plan.target")
    lines = plan.get("zone_commands")
    actions = plan.get("normalized_actions")
    if not isinstance(target, str) or not isinstance(lines, list) or not isinstance(actions, list) or len(actions) != 1:
        raise ValueError("需要一份含单个原生动作的待下发 plan")
    if not all(isinstance(line, str) for line in lines) or \
            lines[:2] != [f"ip address {target} 32", "ddos-mode detect-clean"]:
        raise ValueError("命令中的目标 IP 或防护模式与 plan 不一致")
    rates = []
    dns = []
    dns_domain = []
    for line in lines[2:]:
        if match := _GENERAL.fullmatch(line):
            rates.append((line, match.group(1), int(match.group(2))))
        elif match := _DNS.fullmatch(line):
            dns.append((line, int(match.group(1))))
        elif match := _DNS_DOMAIN.fullmatch(line):
            dns_domain.append((line, match.group(1), int(match.group(2))))
        elif not any(pattern.fullmatch(line) for pattern in _KNOWN):
            raise ValueError("无法解释的设备命令: " + line)
    item = actions[0]
    family, variant = item.get("action"), item.get("variant")
    parameters = item.get("parameters") or {}
    base = {"dstIP": target}
    if family == "destination_rate_limit":
        types = {"udp_general": ("udp", "Kbps"), "udp_fragment": ("udp-fragment", "Kbps"),
                 "icmp": ("icmp", "pps"), "other_ip": ("other", "Kbps")}
        if variant not in types or len(rates) != 1 or dns or dns_domain:
            raise ValueError("目的地址限速命令与动作不一致")
        kind, unit = types[variant]
        line, observed_kind, limit = rates[0]
        if observed_kind != kind or parameters != {"native_type": kind, "limit": limit, "unit": unit}:
            raise ValueError("命令里的限值、类型或单位与 plan 不一致")
        if variant == "udp_general":
            if lines[2:] != [line, "bandwidth-limit destination-ip type udp mode strict"]:
                raise ValueError("普通 UDP 限速命令与 strict 模式不一致")
            return NativePolicy(target, family, variant, line,
                                {**base, "proto": 17, "dstPort": {"not_in": [53, 5060, 443]}},
                                limit, unit,
                                "普通 UDP 限速按目的 IP + UDP，排除 DNS/SIP/QUIC；CPU 分配不影响作用范围")
        if lines[2:] != [line]:
            raise ValueError("设备命令包含与限速动作不符的额外配置")
        if variant == "udp_fragment":
            selector = {**base, "proto": 17, "frag": 1}
            return NativePolicy(target, family, variant, line, selector, limit, unit,
                                "分片识别和限速计数按设备实现处理")
        if variant == "icmp":
            return NativePolicy(target, family, variant, line,
                                {**base, "proto": 1}, limit, unit,
                                "ICMP 限速按目的 IP + ICMP 协议")
        selector = {**base, "proto": {"not_in": [1, 6, 17]}}
        return NativePolicy(target, family, variant, line, selector, limit, unit)
    if rates:
        raise ValueError("设备限速命令与动作类型不一致")
    if family == "dns_source_query_rate_limit" and variant == "query":
        if len(dns) != 1 or lines[2:] != [dns[0][0]] or \
                parameters != {"source_query_pps_per_cpu": dns[0][1], "mode": "on"}:
            raise ValueError("DNS 源限速命令与动作参数不一致")
        return NativePolicy(target, family, variant, dns[0][0],
                            {**base, "proto": 17, "dstPort": 53, "dns_query": 1},
                            dns[0][1], "pps_per_cpu",
                            "DNS 查询按目的 IP + UDP/53 + DPI 识别；每 CPU 每源限速")
    if family == "dns_exact_domain_query_limit" and variant == "exact_domain":
        if (len(dns_domain) != 1 or lines[2:] != [dns_domain[0][0]] or
                parameters != {"domain": dns_domain[0][1],
                               "rate_pps_per_cpu": dns_domain[0][2]} or
                dns_domain[0][2] > 2_000_000 or rates or dns):
            raise ValueError("DNS 域名限速命令与动作参数不一致")
        line, domain, rate = dns_domain[0]
        return NativePolicy(target, family, variant, line,
                            {**base, "proto": 17, "dstPort": 53,
                             "dns_query": 1, "dns_qname": domain},
                            rate, "pps_per_cpu_domain",
                            "DNS 域名限速是每 CPU 的域名阈值；设备实际起效仍需抓包验证",
                            parameters=parameters)
    if dns:
        raise ValueError("DNS 限速命令与动作类型不一致")
    if family == "tcp_syn_rate_defend" and variant == "target_rate_only":
        if len(lines[2:]) != 2:
            raise ValueError("SYN 速率防护必须恰有两条告警命令")
        rate = re.fullmatch(r"anti-ddos syn-flood defend alert-rate ([1-9][0-9]*)", lines[2])
        speed = re.fullmatch(r"anti-ddos syn-flood defend alert-speed ([1-9][0-9]*)", lines[3])
        if not rate or not speed:
            raise ValueError("SYN 速率防护命令次序或数值无效")
        expected = {"alert_pps": int(rate.group(1)), "alert_kbps": int(speed.group(1))}
        if parameters != expected or not 1 <= expected['alert_pps'] <= 100_000_000 or \
                not 1 <= expected['alert_kbps'] <= 100_000_000:
            raise ValueError("SYN 速率防护参数与原生命令不一致")
        return NativePolicy(target, family, variant, lines[2],
                            {**base, "proto": 6, "tcp_syn": 1, "tcp_ack": 0},
                            scope_note="目标 SYN 速率触发与设备实际丢包行为未知；静态范围不能预测正常握手时延",
                            parameters=expected, collateral_checked=False)
    if family == "tcp_first_packet_discard" and variant in {"syn", "ack"}:
        kind = "syn" if variant == "syn" else "tcp"
        matches = ([re.fullmatch(fr"anti-ddos {variant}-flood defend alert-{field} ([0-9]+)", line)
                    for field, line in zip(("rate", "speed"), lines[2:4])] +
                   [re.fullmatch(fr"anti-ddos first-packet-check {kind} interval lower-limit ([0-9]+) upper-limit ([0-9]+)",
                                 lines[4])] if len(lines[2:]) == 3 else [])
        if not matches or not all(matches):
            raise ValueError("缺少 TCP 首包检查命令")
        expected = {"lower_ms": int(matches[2].group(1)), "upper_ms": int(matches[2].group(2)),
                    "alert_pps": int(matches[0].group(1)), "alert_kbps": int(matches[1].group(1))}
        if parameters != expected:
            raise ValueError("TCP 首包检查命令数值与动作参数不一致")
        if variant == "syn":
            match = {**base, "proto": 6, "tcp_syn": 1, "tcp_ack": 0}
        else:
            match = {**base, "proto": 6, "tcp_ack": 1, "tcp_rst": 0}
        return NativePolicy(target, family, variant, "anti-ddos first-packet-check", match,
                            scope_note="首包状态和触发阈值不能在静态范围中表达",
                            parameters=expected, collateral_checked=False)
    if family == "http_slow_post_check" and variant == "slow_post":
        if len(lines[2:]) != 4 or lines[2:4] != ["dynamic-blacklist-mode auto",
                "anti-ddos dynamic-blacklist action drop"]:
            raise ValueError("缺少 HTTP 慢速攻击检查命令")
        concurrent = re.fullmatch(r"anti-ddos http-flood concurrent-connection alert-number ([0-9]+)", lines[4])
        slow = re.fullmatch(r"anti-ddos http-flood slow-attack-check content-length ([0-9]+) payload-length ([0-9]+) packet-number 10", lines[5])
        if not concurrent or not slow:
            raise ValueError("缺少 HTTP 慢速攻击检查命令")
        expected = {"concurrent_connections": int(concurrent.group(1)),
                    "content_length_bytes": int(slow.group(1)),
                    "payload_length_bytes": int(slow.group(2)), "packet_number": 10}
        if parameters != expected:
            raise ValueError("HTTP 慢速攻击检查命令数值与动作参数不一致")
        return NativePolicy(target, family, variant, "anti-ddos http-flood slow-attack-check",
                            {**base, "proto": 6, "dstPort": 80},
                            scope_note="HTTP 慢速检查识别 TCP/80；动态黑名单是命中后的设备动作",
                            parameters=expected, collateral_checked=False)
    if family == "tls_session_anomaly_check" and variant in {"incomplete", "empty"}:
        if len(lines[2:]) != 6 or lines[2:4] != ["dynamic-blacklist-mode auto",
                "anti-ddos dynamic-blacklist action drop"] or \
                lines[5:7] != ["anti-ddos https-flood ssl-defend",
                              f"anti-ddos https-flood ssl-defend {variant}-session enable"]:
            raise ValueError("缺少 TLS 会话检查命令")
        concurrent = re.fullmatch(r"anti-ddos tls-flood concurrent-connection alert-number ([0-9]+)", lines[4])
        sessions = re.fullmatch(
            fr"anti-ddos https-flood ssl-defend {variant}-session illegal-session-num ([0-9]+) interval ([0-9]+)",
            lines[7])
        if not concurrent or not sessions:
            raise ValueError("缺少 TLS 会话检查命令")
        expected = {"concurrent_connections": int(concurrent.group(1)),
                    "illegal_session_num": int(sessions.group(1)), "interval_seconds": int(sessions.group(2))}
        if parameters != expected:
            raise ValueError("TLS 会话检查命令数值与动作参数不一致")
        return NativePolicy(target, family, variant, "anti-ddos https-flood ssl-defend",
                            {**base, "proto": 6, "dstPort": 443},
                            scope_note="TLS 会话检查识别 TCP/443；动态黑名单是命中后的设备动作",
                            parameters=expected, collateral_checked=False)
    raise ValueError("尚不支持这类原生动作")


def _parse_ack_observation_plan(plan: dict) -> NativePolicy:
    """Interpret the actual same-zone compiler dialect; no state is inferred."""
    target = _ipv4(plan.get('target'), 'plan.target')
    zone = plan.get('zone');mode = plan.get('ddos_mode')
    if (type(plan.get('schema')) is not int or plan['schema'] != 1
            or not isinstance(zone, str) or not re.fullmatch(r'pbx_oack[0-9a-f]{12}', zone)
            or mode not in {'detect-only', 'detect-clean'}
            or plan.get('semantic_kind') != 'same_owned_observation_zone_before_flow_birth_then_mode_only_transition'
            or plan.get('dynamic_blacklist') is not False or plan.get('saved_to_startup') is not False
            or plan.get('global_commands') not in (None, [])):
        raise ValueError('ACK观察切换对象、模式或配置版本不一致')
    if any(plan.get(key) not in (None, []) for key in
           ('definition_commands', 'filter_definitions', 'activation_commands')):
        raise ValueError('ACK观察切换计划包含未解释的过滤或激活命令')
    lines = plan.get('zone_commands')
    if (not isinstance(lines, list) or len(lines) != 6
            or lines[:2] != [f'ip address {target} 32', 'ddos-mode ' + mode]
            or lines[4:] != ['anti-ddos ack-flood session-check enable',
                             'anti-ddos ack-flood session-check mode auto']):
        raise ValueError('ACK会话检查命令缺失或含未解释配置')
    rate = re.fullmatch(r'anti-ddos ack-flood defend alert-rate ([1-9][0-9]*)', lines[2])
    speed = re.fullmatch(r'anti-ddos ack-flood defend alert-speed ([1-9][0-9]*)', lines[3])
    if not rate or not speed:
        raise ValueError('ACK观察切换阈值命令无效')
    parameters = {'enabled': True, 'mode': 'auto',
                  'alert_pps': _positive(rate[1], 'ACK告警率', 100_000_000),
                  'alert_kbps': _positive(speed[1], 'ACK告警速率', 100_000_000)}
    if plan.get('normalized_actions') != [{'action': 'native_ACK_session_check',
                                         'variant': 'auto', 'parameters': parameters}]:
        raise ValueError('ACK会话检查动作与实际命令不一致')
    if Counter(plan.get('interface_prerequisites') or []) != Counter(
            ['anti-ddos flow-statistic enable', 'anti-ddos clean enable']):
        raise ValueError('ACK会话检查接口前提不完整')
    return NativePolicy(target, 'tcp_ack_session_check', 'same_observer_auto',
        'anti-ddos ack-flood session-check mode auto',
        {'dstIP': target, 'proto': 6, 'tcp_syn': 0, 'tcp_ack': 1, 'tcp_rst': 0},
        parameters={**parameters, 'ddos_mode': mode, 'observer_id': zone}, collateral_checked=False,
        scope_note='仅解释ACK会话检查命令；同一观察对象在流出生前建立及其持续状态不能由当前有限窗口推断，效果仍需原生资格。')


def _known_payload_plan(plan: dict) -> NativePolicy:
    """Accept only the existing calibrated lab dialect, not arbitrary CLI text."""
    f, z = plan.get('filter_name'), plan.get('zone_name')
    if not isinstance(f, str) or re.fullmatch(r'v2p_f[0-9a-f]{12}', f) is None or z != 'v2p_z' + f[5:]:
        raise ValueError('载荷试验对象标识不匹配')
    target = '192.168.120.20'
    expected = dict(filter_name=f, zone_name=z, global_commands=[],
        definition_commands=[f'anti-ddos filter name {f} type udp',
            f'destination-ip ip {target} 32', 'destination-port equal 18082',
            'fragment non', 'packet-length min 92 max 92',
            'fingerprint offset 0 content ' + 'A' * 64, 'action drop', 'quit'],
        activation_commands=[f'ddos-zone name {z}', f'ip address {target} 32',
            'ddos-mode detect-clean', 'anti-ddos filter attack alert-rate 1',
            f'apply anti-ddos filter name {f} preference 1', 'quit',
            'interface GE0/0/0', 'anti-ddos flow-statistic enable', 'anti-ddos clean enable', 'quit'])
    if plan != expected:
        raise ValueError('载荷试验命令超出已校准的完整A×64模板')
    return NativePolicy(target, 'udp_payload_filter', 'known_a64',
        expected['definition_commands'][5],
        {'dstIP': target, 'proto': 17, 'dstPort': 18082, 'frag': 0,
         'ip_len': 92, 'payload_class': 'a64'},
        scope_note='A×64 载荷模板按完整报文匹配',
        parameters={'payload': 'A' * 64, 'ip_length': 92, 'alert_pps': 1})


def _parse_dual_fragment_plan(plan: dict) -> NativePolicy:
    """Parse two Huawei IP filters from commands, with parameters read from the CLI."""
    lines = plan.get('definition_commands')
    if not isinstance(lines, list) or not all(isinstance(line, str) for line in lines):
        raise ValueError('过滤器定义命令必须是字符串列表')
    blocks = []
    cursor = 0
    while cursor < len(lines):
        header = re.fullmatch(rf'anti-ddos filter name ({_OBJECT}) type ip', lines[cursor])
        if header is None:
            raise ValueError('无法解析过滤器定义头')
        name = _object(header.group(1), '过滤器名')
        cursor += 1
        body = []
        while cursor < len(lines) and lines[cursor] != 'quit':
            body.append(lines[cursor])
            cursor += 1
        if cursor == len(lines):
            raise ValueError('过滤器定义缺少 quit')
        cursor += 1
        if len(body) != 5:
            raise ValueError('过滤器定义必须包含目标、协议、分片、长度和动作')
        fields = {}
        for line in body:
            if match := re.fullmatch(r'destination-ip ip (\d+\.\d+\.\d+\.\d+) 32', line):
                key, value = 'target', _ipv4(match.group(1), '过滤器目标')
            elif match := re.fullmatch(r'protocol ([0-9]+)', line):
                key, value = 'protocol', int(match.group(1))
                if value > 255:
                    raise ValueError('IP 协议号超出 0–255')
            elif match := re.fullmatch(r'fragment (first|last)', line):
                key, value = 'position', match.group(1)
            elif match := re.fullmatch(r'packet-length min ([0-9]+) max ([0-9]+)', line):
                minimum, maximum = map(int, match.groups())
                if not 20 <= minimum <= maximum <= 65535:
                    raise ValueError('IP 报文长度区间无效')
                key, value = 'length_range', (minimum, maximum)
            elif line == 'action drop':
                key, value = 'action', 'drop'
            else:
                raise ValueError('无法解释的过滤器命令: ' + line)
            if key in fields:
                raise ValueError('过滤器命令重复: ' + key)
            fields[key] = value
        if set(fields) != {'target', 'protocol', 'position', 'length_range', 'action'}:
            raise ValueError('过滤器定义缺少必要命令')
        blocks.append({'name': name, **fields})
    if len(blocks) != 2 or {block['position'] for block in blocks} != {'first', 'last'} or \
            len({block['name'] for block in blocks}) != 2 or \
            len({block['target'] for block in blocks}) != 1 or \
            len({block['protocol'] for block in blocks}) != 1:
        raise ValueError('需要同一目标和协议的一条首片及一条末片丢弃规则')
    by_position = {block['position']: block for block in blocks}
    target = blocks[0]['target']
    protocol = blocks[0]['protocol']
    if plan.get('target') is not None and _ipv4(plan['target'], 'plan.target') != target:
        raise ValueError('plan.target 与过滤器目标不一致')
    for key, position in [('first_filter_name', 'first'), ('last_filter_name', 'last')]:
        if key in plan and plan[key] != by_position[position]['name']:
            raise ValueError(f'{key} 与过滤器定义不一致')
    legacy_protocol = {
        'v2-ipfragment-proto253-dual-length-research-plan-1': 253,
        'v2-icmpfragment-proto1-dual-length-research-plan-1': 1,
    }.get(plan.get('schema_version'))
    if legacy_protocol is not None and protocol != legacy_protocol:
        raise ValueError('旧版 plan 的协议标识与华为 protocol 命令不一致')

    active = plan.get('activation_commands')
    if not isinstance(active, list) or not all(isinstance(line, str) for line in active):
        raise ValueError('激活命令必须是字符串列表')
    if len(active) < 9 or not (match := re.fullmatch(rf'ddos-zone name ({_OBJECT})', active[0])):
        raise ValueError('缺少 ddos-zone 定义')
    zone = _object(match.group(1), '防护区域名')
    if 'zone_name' in plan and plan['zone_name'] != zone:
        raise ValueError('plan.zone_name 与命令不一致')
    try:
        zone_end = active.index('quit', 1)
    except ValueError as exc:
        raise ValueError('防护区域命令缺少 quit') from exc
    zone_lines = active[1:zone_end]
    address = f'ip address {target} 32'
    if zone_lines.count(address) != 1 or zone_lines.count('ddos-mode detect-clean') != 1:
        raise ValueError('防护区域目标或清洗模式与过滤器不一致')
    remaining = [line for line in zone_lines if line not in {address, 'ddos-mode detect-clean'}]
    alert = []
    applies = {}
    for line in remaining:
        if match := re.fullmatch(r'anti-ddos filter attack alert-rate ([0-9]+)', line):
            alert.append(_positive(match.group(1), '过滤器告警率'))
        elif match := re.fullmatch(rf'apply anti-ddos filter name ({_OBJECT}) preference ([0-9]+)', line):
            name = match.group(1)
            if name in applies:
                raise ValueError('重复应用同一过滤器')
            applies[name] = _positive(match.group(2), '过滤器 preference')
        else:
            raise ValueError('无法解释的防护区域命令: ' + line)
    if len(alert) != 1 or set(applies) != {block['name'] for block in blocks} or \
            len(set(applies.values())) != 2:
        raise ValueError('两条过滤器必须各应用一次且 preference 不同')
    interface = active[zone_end + 1:]
    if len(interface) != 4 or \
            re.fullmatch(r'interface [A-Za-z][A-Za-z0-9/._-]*', interface[0]) is None or \
            set(interface[1:3]) != {'anti-ddos flow-statistic enable',
                                    'anti-ddos clean enable'} or interface[3] != 'quit':
        raise ValueError('入口接口命令与过滤器激活语法不符')
    if plan.get('global_commands') not in (None, []):
        raise ValueError('这类双过滤器计划不支持额外全局命令')
    common = {'dstIP': target, 'proto': protocol, 'frag': 1}
    def length_selector(block):
        minimum, maximum = block['length_range']
        return minimum if minimum == maximum else {'range': [minimum, maximum]}
    rules = tuple(NativeRule(block['name'], applies[block['name']],
                             {**common,
                              'fragment_position': 1 if block['position'] == 'first' else 3,
                              'ip_len': length_selector(block)})
                  for block in (by_position['first'], by_position['last']))
    action = 'icmp_fragment_dual_filter' if protocol == 1 else 'ip_fragment_dual_filter'
    return NativePolicy(target, action, 'first_last_lengths',
                        'two native IP fragment filters', common,
                        scope_note='逐条解析华为过滤器命令；两个静态丢弃规则按并集作用',
                        parameters={'ip_protocol': protocol,
                                    'first_ip_length': length_selector(by_position['first']),
                                    'last_ip_length': length_selector(by_position['last']),
                                    'alert_pps': alert[0],
                                    'interface': interface[0].removeprefix('interface ')},
                        rules=rules)


def _parse_ack_synack_combo_plan(plan: dict) -> NativePolicy:
    """Read Huawei ACK and SYN-ACK command arguments rather than fixed trial values."""
    _object(plan.get('zone'), '防护区域名')
    lines = plan.get('zone_commands')
    if not isinstance(lines, list) or not all(isinstance(line, str) for line in lines) or len(lines) != 7:
        raise ValueError('ACK/SYN-ACK 组合需要七条区域命令')
    fields = {}
    commands = {}
    for line in lines:
        if match := re.fullmatch(r'ip address (\d+\.\d+\.\d+\.\d+) 32', line):
            key, value = 'target', _ipv4(match.group(1), '区域目标')
        elif line == 'ddos-mode detect-clean':
            key, value = 'mode', 'detect-clean'
        elif match := re.fullmatch(r'anti-ddos ack-flood defend alert-rate ([0-9]+)', line):
            key, value = 'ack_rate', _positive(match.group(1), 'ACK 告警率')
        elif match := re.fullmatch(r'anti-ddos ack-flood defend alert-speed ([0-9]+)', line):
            key, value = 'ack_speed', _positive(match.group(1), 'ACK 告警速度')
        elif match := re.fullmatch(r'anti-ddos first-packet-check tcp interval lower-limit ([0-9]+) upper-limit ([0-9]+)', line):
            lower, upper = map(int, match.groups())
            if lower > upper:
                raise ValueError('TCP 首包检查的时间上下限反向')
            key, value = 'ack_interval', (lower, upper)
        elif match := re.fullmatch(r'anti-ddos syn-ack-flood defend alert-rate ([0-9]+)', line):
            key, value = 'synack_rate', _positive(match.group(1), 'SYN-ACK 告警率')
        elif line == 'anti-ddos syn-ack-flood source-detect':
            key, value = 'source_detect', True
        else:
            raise ValueError('无法解释的组合区域命令: ' + line)
        if key in fields:
            raise ValueError('组合区域命令重复: ' + key)
        fields[key] = value
        commands[key] = line
    required = {'target', 'mode', 'ack_rate', 'ack_speed', 'ack_interval',
                'synack_rate', 'source_detect'}
    if set(fields) != required:
        raise ValueError('组合区域命令缺少必要动作')
    target = fields['target']
    if plan.get('target') is not None and _ipv4(plan['target'], 'plan.target') != target:
        raise ValueError('plan.target 与区域命令不一致')
    readback = plan.get('readback_required')
    if not isinstance(readback, list) or not all(isinstance(line, str) for line in readback) or \
            Counter(readback) != Counter(lines):
        raise ValueError('回读要求与组合区域命令不一致')
    prerequisites = plan.get('interface_prerequisites')
    if not isinstance(prerequisites, list) or \
            not all(isinstance(line, str) for line in prerequisites) or \
            Counter(prerequisites) != Counter(['anti-ddos flow-statistic enable',
                                               'anti-ddos clean enable']):
        raise ValueError('组合入口接口前提命令不完整')
    if plan.get('native_action') not in (None, 'ack_first_packet_plus_synack_source_detect'):
        raise ValueError('native_action 与命令不一致')
    lower, upper = fields['ack_interval']
    components = (
        NativeComponent('ack_first_packet', 'tcp_first_packet_discard', 'ack',
                        commands['ack_interval'],
                        {'dstIP': target, 'proto': 6, 'tcp_syn': 0,
                         'tcp_ack': 1, 'tcp_rst': 0},
                        {'alert_pps': fields['ack_rate'], 'alert_kbps': fields['ack_speed'],
                         'lower_ms': lower, 'upper_ms': upper}),
        NativeComponent('synack_source_detect', 'synack_source_detect', 'source_detect',
                        commands['source_detect'],
                        {'dstIP': target, 'proto': 6, 'tcp_syn': 1,
                         'tcp_ack': 1, 'tcp_rst': 0},
                        {'alert_pps': fields['synack_rate']}),
    )
    return NativePolicy(target, 'ack_first_packet_plus_synack_source_detect',
                        'research_combo', 'ACK first-packet check + SYN-ACK source detect',
                        {'dstIP': target, 'proto': 6},
                        scope_note='逐条解析华为命令；有状态动作在窗口内分别计算',
                        parameters={'ack_alert_pps': fields['ack_rate'],
                                    'ack_alert_kbps': fields['ack_speed'],
                                    'synack_alert_pps': fields['synack_rate']},
                        components=components)


def _command_patterns(action: dict) -> list[str]:
    family, variant = action.get('action'), action.get('variant')
    dynamic = [r'dynamic-blacklist-mode auto', r'anti-ddos dynamic-blacklist action drop']
    if family == 'destination_rate_limit':
        kind = {'udp_general': 'udp', 'udp_fragment': 'udp-fragment',
                'icmp': 'icmp', 'other_ip': 'other'}.get(variant)
        if kind is not None:
            return [rf'bandwidth-limit destination-ip type {kind} max-speed [1-9][0-9]*'] + (
                [r'bandwidth-limit destination-ip type udp mode strict'] if kind == 'udp' else [])
    if family == 'dns_source_query_rate_limit' and variant == 'query':
        return [_DNS.pattern]
    if family == 'tcp_first_packet_discard' and variant in {'syn', 'ack'}:
        kind = 'syn' if variant == 'syn' else 'tcp'
        return [rf'anti-ddos {variant}-flood defend alert-rate [0-9]+',
                rf'anti-ddos {variant}-flood defend alert-speed [0-9]+',
                rf'anti-ddos first-packet-check {kind} interval lower-limit [0-9]+ upper-limit [0-9]+']
    if family == 'http_slow_post_check' and variant == 'slow_post':
        return dynamic + [r'anti-ddos http-flood concurrent-connection alert-number [0-9]+',
                          r'anti-ddos http-flood slow-attack-check content-length [0-9]+ payload-length [0-9]+ packet-number 10']
    if family == 'tls_session_anomaly_check' and variant in {'incomplete', 'empty'}:
        return dynamic + [r'anti-ddos tls-flood concurrent-connection alert-number [0-9]+',
                          r'anti-ddos https-flood ssl-defend',
                          rf'anti-ddos https-flood ssl-defend {variant}-session enable',
                          rf'anti-ddos https-flood ssl-defend {variant}-session illegal-session-num [0-9]+ interval [0-9]+']
    raise ValueError(f'不支持的组合动作: {family}/{variant}')


def _parse_multiple_actions(plan: dict) -> NativePolicy:
    if plan.get('profile') != 'kt2-knowledge-v1' or 'definition_commands' in plan:
        raise ValueError('普通多动作计划必须使用 kt2-knowledge-v1；过滤器请使用 sequential steps')
    target = _ipv4(plan.get('target'), 'plan.target')
    lines, declared = plan.get('zone_commands'), plan['normalized_actions']
    if not isinstance(lines, list) or not all(isinstance(line, str) for line in lines) or \
            lines[:2] != [f'ip address {target} 32', 'ddos-mode detect-clean']:
        raise ValueError('组合命令的目标或清洗模式无效')
    if len(declared) > 32 or len(set(lines)) != len(lines):
        raise ValueError('组合动作最多32项，重复或冲突命令不允许')
    used = set(lines[:2])
    actions, ids = [], []
    for index, item in enumerate(declared):
        if not isinstance(item, dict):
            raise ValueError('normalized_actions 的每一项必须是字典')
        selected = []
        for pattern in _command_patterns(item):
            matches = [line for line in lines[2:] if re.fullmatch(pattern, line)]
            if len(matches) != 1:
                raise ValueError('组合命令缺失、重复或参数冲突: ' + pattern)
            selected.append(matches[0])
        used.update(selected)
        one = _parse_native_plan({**plan, 'zone_commands': lines[:2] + selected,
                                  'normalized_actions': [item]})
        actions.append(one)
        ids.append(item.get('id', f'action_{index + 1}'))
    if used != set(lines):
        raise ValueError('组合中存在未归属的命令: ' + ', '.join(sorted(set(lines) - used)))
    return _combination(target, actions, ids, 'normalized_actions_order')


def _validate_action(policy: NativePolicy) -> None:
    if policy.parameters:
        for key, value in policy.parameters.items():
            if key in {'lower_ms', 'upper_ms', 'alert_pps', 'alert_kbps',
                       'concurrent_connections', 'illegal_session_num', 'interval_seconds',
                       'content_length_bytes', 'payload_length_bytes', 'packet_number'}:
                if type(value) is not int or value < (0 if key == 'lower_ms' else 1):
                    raise ValueError('动作参数必须是有效整数: ' + key)
        if 'lower_ms' in policy.parameters and policy.parameters['lower_ms'] > policy.parameters['upper_ms']:
            raise ValueError('首包重传时间上下限反向')


def _check_conflicts(actions: list[NativePolicy]) -> None:
    seen = set()
    tls_threshold = None
    for action in actions:
        _validate_action(action)
        key = (action.action, action.variant)
        if action.action == 'static_drop':
            # Separate device objects may overlap or even be redundant. Their
            # identity, not their predicate, must be unique in the action chain.
            key += (action.command,)
        if key in seen:
            raise ValueError('重复或冲突的设备动作: ' + '/'.join(map(str, key)))
        seen.add(key)
        if action.action == 'tls_session_anomaly_check':
            threshold = action.parameters['concurrent_connections']
            if tls_threshold is not None and tls_threshold != threshold:
                raise ValueError('同一目标的TLS并发阈值冲突')
            tls_threshold = threshold


def _combination(target, actions, ids, order_source):
    if not actions or len(actions) > 32 or len(ids) != len(actions) or any(not isinstance(i, str) or
            re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', i) is None for i in ids) or len(set(ids)) != len(ids):
        raise ValueError('需要1至32个动作，动作ID必须有效且唯一')
    if any(action.target != target for action in actions):
        raise ValueError('组合动作必须属于同一目标IP')
    _check_conflicts(actions)
    return NativePolicy(target, 'sequential_combination', 'ordered', 'ordered native actions',
                        {'dstIP': target}, actions=tuple(actions), action_ids=tuple(ids),
                        order_source=order_source)


def parse_plan(plan: dict) -> NativePolicy:
    """Parse existing dialects or an explicitly ordered list of existing native plans.

    Order describes the offline model, never a claim about device module order.
    """
    if not isinstance(plan, dict):
        raise ValueError('plan 必须是字典')
    if plan.get('schema_version') == 'kt2-sequential-plan-1':
        if set(plan) - {'schema_version', 'target', 'steps'}:
            raise ValueError('顺序组合计划包含未解释的字段')
        steps = plan.get('steps')
        if not isinstance(steps, list) or not 1 <= len(steps) <= 32:
            raise ValueError('steps 必须包含1至32项')
        actions, ids = [], []
        for step in steps:
            if not isinstance(step, dict) or set(step) != {'id', 'plan'} or \
                    not isinstance(step['id'], str) or not isinstance(step['plan'], dict):
                raise ValueError('每个step必须包含id和原生plan')
            if step['plan'].get('schema_version') == 'kt2-sequential-plan-1':
                raise ValueError('不支持嵌套steps；请展平组合')
            child = parse_plan(step['plan'])
            actions.extend(child.actions)
            ids.extend([step['id']] if len(child.actions) == 1 else
                       [step['id'] + '.' + name for name in child.action_ids])
        target = _ipv4(plan.get('target', actions[0].target), '组合目标')
        return _combination(target, actions, ids, 'steps_order')
    policy = _parse_native_plan(plan)
    if policy.actions:
        return policy
    if policy.components:
        actions = [NativePolicy(policy.target, c.action, c.variant, c.command, c.match,
                                parameters=c.parameters) for c in policy.components]
        ids = [c.name for c in policy.components]
        order = 'legacy_components_order'
    elif policy.rules:
        variant = 'filter' if policy.action == 'static_filter' else 'fragment'
        actions = [NativePolicy(policy.target, 'static_drop', variant, rule.name, rule.match,
                                parameters={'alert_pps': policy.parameters['alert_pps']})
                   for rule in sorted(policy.rules, key=lambda rule: rule.preference)]
        ids = [rule.command for rule in actions]
        order = 'filter_preference_ascending'
    else:
        _validate_action(policy)
        actions, ids, order = [policy], ['action_1'], 'single_action'
    _check_conflicts(actions)
    return replace(policy, actions=tuple(actions), action_ids=tuple(ids), order_source=order)
