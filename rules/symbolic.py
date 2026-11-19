"""NDD/MCP set operations for policy, attack hypothesis and business spaces."""

from __future__ import annotations

import ipaddress
import time

from ..vendor.ndd import AntiDDPolicyModeler as NDDModeler
from ..vendor.mcp import AntiDDPolicyModeler as MCPModeler
from .fields import TCP_BITS, normalize_match


_PAYLOAD_CLASS_NAMES = {0: "none", 1: "a64"}


def _extra_fields(matches: list[dict]) -> dict[str, int]:
    built_in = {"srcIP", "dstIP", "srcPort", "dstPort", "proto",
                "tcp_syn", "tcp_ack", "tcp_rst", "frag",
                "dns_query", "ip_len", "payload_class"}
    fields = set().union(*(match.keys() for match in matches)) - built_in
    extra = {}
    for field in TCP_BITS:
        if field in fields:
            extra[field] = 1
            fields.remove(field)
    if 'fragment_position' in fields:
        extra['fragment_position'] = 2  # 0=nonfragment, 1=first, 2=middle, 3=last
        fields.remove('fragment_position')
    if 'dns_qname' in fields:
        extra['dns_qname'] = 16  # Enumerate exact names in this comparison; 0/others remain distinct.
        fields.remove('dns_qname')
    if fields:
        raise ValueError("符号范围包含不支持的字段: " + ", ".join(sorted(fields)))
    return extra


def _witness(values: dict, fields: set[str], dns_names: dict[int, str] | None = None) -> dict:
    keys = ("srcIP", "dstIP", "proto", "srcPort", "dstPort", "frag", "fragment_position",
            "tcp_syn", "tcp_ack", "tcp_rst", "dns_query", "dns_qname",
            "ip_len", "payload_class", *TCP_BITS)
    result = {key: values[key] for key in keys
              if key in fields and key in values}
    for key in ("srcIP", "dstIP"):
        if key in result:
            result[key] = str(ipaddress.IPv4Address(result[key]))
    if "payload_class" in result:
        result["payload_class"] = _PAYLOAD_CLASS_NAMES.get(
            result["payload_class"], result["payload_class"])
    if "dns_qname" in result:
        result["dns_qname"] = (dns_names or {}).get(result["dns_qname"], "<other-dns-name>")
    if set(TCP_BITS) <= fields:
        result['tcp_flags'] = sum(values.get(field, 0) * bit for field, bit in TCP_BITS.items())
    return result


def compare_spaces(policy, attack: dict | list[dict] | None, business: list[dict],
                   timing_ms: dict | None = None) -> dict:
    """Compare both engines; return only findings useful to the caller."""
    rule_matches = [rule.match for rule in policy.rules] if policy.rules else [policy.match]
    attack_matches = attack if isinstance(attack, list) else ([attack] if attack else [])
    matches = [normalize_match(match) for match in
               [*rule_matches, *attack_matches, *(row["match"] for row in business)]]
    fields = set().union(*(match.keys() for match in matches))
    extra_fields = _extra_fields(matches)
    named_domains = sorted({match['dns_qname'] for match in matches if 'dns_qname' in match})
    if any(not isinstance(name, str) or not name for name in named_domains) or len(named_domains) >= 65535:
        raise ValueError('DNS 名称范围需要可枚举的精确字符串')
    name_ids = {name: index + 1 for index, name in enumerate(named_domains)}
    id_names = {value: key for key, value in name_ids.items()}
    symbolic_matches = [{**match, **({'dns_qname': name_ids[match['dns_qname']]}
                                  if 'dns_qname' in match else {})} for match in matches]
    # Restrict the synthetic position field to physically coherent packets.
    valid_positions = ([{'frag': 0, 'fragment_position': 0}] +
                       [{'frag': 1, 'fragment_position': value} for value in (1, 2, 3)]
                       if 'fragment_position' in extra_fields else [])
    outcomes = []
    for backend in ("ndd", "mcp"):
        started = time.perf_counter()
        modeler = (NDDModeler if backend == "ndd" else MCPModeler)(extra_fields=extra_fields)
        if backend == "ndd":
            mgr = modeler.mgr
            all_roots = [modeler.match_ndd(match) for match in [*symbolic_matches, *valid_positions]]
            intersect = lambda x, y: mgr.apply("and", x, y)
            union = lambda x, y: mgr.apply("or", x, y)
            diff = lambda x, y: mgr.apply("diff", x, y)
            empty = lambda x: mgr.bdd.is_zero(mgr.to_bdd(x))
            witness = modeler.witness_packet
        else:
            labels = [modeler.register_match(match) for match in [*symbolic_matches, *valid_positions]]
            mgr = modeler.mcp
            mgr.partition()
            all_roots = [mgr.encode_match(label) for label in labels]
            intersect, union, diff, empty, witness = (
                mgr.and_, mgr.or_, mgr.diff, mgr.is_zero, mgr.witness)
        roots = all_roots[:len(matches)]
        if valid_positions:
            valid_root = all_roots[len(matches)]
            for root in all_roots[len(matches) + 1:]:
                valid_root = union(valid_root, root)
            roots = [intersect(root, valid_root) for root in roots]
        rule_roots = roots[:len(rule_matches)]
        policy_root = rule_roots[0]
        for root in rule_roots[1:]:
            policy_root = union(policy_root, root)
        cursor = len(rule_matches)
        attack_root = roots[cursor] if attack_matches else None
        for root in roots[cursor + 1:cursor + len(attack_matches)]:
            attack_root = union(attack_root, root)
        cursor += len(attack_matches)
        business_roots = roots[cursor:]

        def check(root):
            return None if empty(root) else _witness(witness(root), fields, id_names)

        attack_outside = check(diff(attack_root, policy_root)) if attack_root is not None else None
        attack_inside = check(intersect(attack_root, policy_root)) if attack_root is not None else None
        overlaps = []
        for row, root in zip(business, business_roots):
            overlaps.append({"service": row["name"],
                             "overlap": check(intersect(root, policy_root))})
        rule_details = []
        if policy.rules:
            for rule, root in zip(policy.rules, rule_roots):
                rule_details.append({
                    'name': rule.name,
                    'preference': rule.preference,
                    'attack_inside': check(intersect(attack_root, root)) if attack_root is not None else None,
                    'business_overlap': [
                        {'service': row['name'], 'overlap': check(intersect(service, root))}
                        for row, service in zip(business, business_roots)],
                })
        outcomes.append({"attack_outside": attack_outside,
                         "attack_inside": attack_inside,
                         "business_overlap": overlaps,
                         "rules": rule_details})
        if timing_ms is not None:
            timing_ms[backend] = round((time.perf_counter() - started) * 1000, 3)
    first, second = outcomes
    def shape(result):
        return (result["attack_outside"] is not None,
                result["attack_inside"] is not None,
                tuple(item["overlap"] is not None for item in result["business_overlap"]),
                tuple(item['attack_inside'] is not None for item in result['rules']),
                tuple(tuple(overlap['overlap'] is not None for overlap in item['business_overlap'])
                      for item in result['rules']))
    if shape(first) != shape(second):
        raise RuntimeError("NDD 与 MCP 对范围是否为空得出不同结果")
    return first
