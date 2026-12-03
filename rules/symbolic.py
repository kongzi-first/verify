"""NDD/MCP set operations for policy, attack hypothesis and business spaces."""

from __future__ import annotations

import ipaddress
import time

from ..vendor.ndd import AntiDDPolicyModeler as NDDModeler
from .fields import TCP_BITS, normalize_match
from .model import Rule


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


def symbolic_supported(selector):
    known = {'srcIP', 'dstIP', 'srcPort', 'dstPort', 'proto', 'frag', 'dns_query',
             'ip_len', 'payload_class', 'fragment_position', 'dns_qname', *TCP_BITS}
    if isinstance(selector, list):
        return all(symbolic_supported(part) for part in selector)
    if not isinstance(selector, dict): return False
    return all((all(symbolic_supported(part) for part in value) if key in {'any', 'all'} else
                symbolic_supported(value) if key == 'not' else key in known)
               for key, value in selector.items())


def _expression(selector, leaves):
    if isinstance(selector, list):
        return 'or', [_expression(part, leaves) for part in selector]
    fields = {key: value for key, value in selector.items() if key not in {'any', 'all', 'not'}}
    parts = []
    if fields or not selector:
        parts.append(('leaf', len(leaves)))
        leaves.append(normalize_match(fields))
    for name, operation in (('any', 'or'), ('all', 'and')):
        if name in selector:
            parts.append((operation, [_expression(part, leaves) for part in selector[name]]))
    if 'not' in selector: parts.append(('not', _expression(selector['not'], leaves)))
    return 'and', parts


def _address_predicate(value):
    if isinstance(value, dict):
        return {key: ([_address_predicate(part) for part in item] if key in {'all', 'in', 'not_in'}
                      else [int(ipaddress.IPv4Address(part)) for part in item] if key == 'range'
                      else int(ipaddress.IPv4Address(item)) if key in {'lt', 'le', 'gt', 'ge'}
                      else _address_predicate(item)) for key, item in value.items()}
    return value


def compare_spaces(policy, attack, business, timing_ms=None, *, backend='ndd'):
    """Compare unified rule scopes with one selected engine (NDD by default)."""
    rules = (policy,) if isinstance(policy, Rule) else policy.actions
    leaves = []
    rule_exprs = [_expression(rule.match, leaves) for rule in rules]
    attack_expr = _expression(attack, leaves) if attack else None
    business_exprs = [_expression(item['match'], leaves) for item in business]
    fields = set().union(*(leaf.keys() for leaf in leaves))
    extra_fields = _extra_fields(leaves)
    domains = sorted({leaf['dns_qname'] for leaf in leaves if 'dns_qname' in leaf})
    if any(not isinstance(name, str) for name in domains):
        raise ValueError('符号DNS匹配当前只支持精确域名')
    name_ids = {name: index + 1 for index, name in enumerate(domains)}
    id_names = {value: key for key, value in name_ids.items()}
    matches = [{key: name_ids[value] if key == 'dns_qname' else
                _address_predicate(value) if key in {'srcIP', 'dstIP'} else value
                for key, value in leaf.items()} for leaf in leaves]
    valid_positions = ([{'frag': 0, 'fragment_position': 0}] +
                       [{'frag': 1, 'fragment_position': value} for value in (1, 2, 3)]
                       if 'fragment_position' in fields else [])
    started = time.perf_counter()
    if backend == 'ndd':
        modeler = NDDModeler(extra_fields=extra_fields)
        mgr = modeler.mgr
        roots = [modeler.match_ndd(match) for match in [*matches, {}, *valid_positions]]
        intersect = lambda a, b: mgr.apply('and', a, b)
        union = lambda a, b: mgr.apply('or', a, b)
        diff = lambda a, b: mgr.apply('diff', a, b)
        empty = lambda root: mgr.bdd.is_zero(mgr.to_bdd(root))
        witness = modeler.witness_packet
    elif backend == 'mcp':
        from ..vendor.mcp import AntiDDPolicyModeler as MCPModeler
        modeler = MCPModeler(extra_fields=extra_fields)
        labels = [modeler.register_match(match) for match in [*matches, {}, *valid_positions]]
        mgr = modeler.mcp
        mgr.partition()
        roots = [mgr.encode_match(label) for label in labels]
        intersect, union, diff, empty, witness = mgr.and_, mgr.or_, mgr.diff, mgr.is_zero, mgr.witness
    else:
        raise ValueError('符号计算后端必须为ndd或mcp')
    universe = roots[len(matches)]
    zero = diff(universe, universe)

    def reduce_roots(values, operation, identity):
        result = identity
        for value in values: result = operation(result, value)
        return result

    def compile_expr(expression):
        operation, value = expression
        if operation == 'leaf': return roots[value]
        if operation == 'not': return diff(universe, compile_expr(value))
        return reduce_roots((compile_expr(part) for part in value),
                            intersect if operation == 'and' else union,
                            universe if operation == 'and' else zero)

    valid = reduce_roots(roots[len(matches) + 1:], union, zero) if valid_positions else universe
    rule_roots = [intersect(compile_expr(expr), valid) for expr in rule_exprs]
    policy_root = reduce_roots(rule_roots, union, zero)
    attack_root = intersect(compile_expr(attack_expr), valid) if attack_expr else None
    business_roots = [intersect(compile_expr(expr), valid) for expr in business_exprs]

    def check(root):
        return None if empty(root) else _witness(witness(root), fields, id_names)

    result = {
        'attack_outside': check(diff(attack_root, policy_root)) if attack_root is not None else None,
        'attack_inside': check(intersect(attack_root, policy_root)) if attack_root is not None else None,
        'business_overlap': [{'service': item['name'], 'overlap': check(intersect(root, policy_root))}
                             for item, root in zip(business, business_roots)],
        'rules': [{'name': rule.id, 'preference': rule.priority,
                   'attack_inside': check(intersect(attack_root, root)) if attack_root is not None else None,
                   'business_overlap': [{'service': item['name'], 'overlap': check(intersect(other, root))}
                                        for item, other in zip(business, business_roots)]}
                  for rule, root in zip(rules, rule_roots)]}
    if timing_ms is not None: timing_ms[backend] = round((time.perf_counter() - started) * 1000, 3)
    return result
