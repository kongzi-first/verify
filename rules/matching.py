"""Concrete packet predicates matching the symbolic field language."""
import ipaddress
from functools import lru_cache
from .fields import TCP_BITS, normalize_match


@lru_cache(maxsize=4096)
def _network(expected):
    return ipaddress.IPv4Network(
        str(ipaddress.IPv4Address(expected)) + "/32" if isinstance(expected, int) else expected,
        strict=False)


def matches(packet, selector):
    if selector is None:
        return False
    if 'tcp_flags' in selector:
        selector = normalize_match(selector)
    def test(field, actual, expected):
        if isinstance(expected, dict):
            if len(expected) != 1:
                raise ValueError('字段条件只能包含一个运算符')
            op, value = next(iter(expected.items()))
            if op == 'all': return all(test(field, actual, part) for part in value)
            if op == 'eq': return test(field, actual, value)
            if op == 'ne': return not test(field, actual, value)
            if op == 'in': return any(test(field, actual, part) for part in value)
            if op == 'not_in': return not any(test(field, actual, part) for part in value)
            if op in {'range', 'lt', 'le', 'gt', 'ge'}:
                if field in {'srcIP', 'dstIP'}:
                    actual = int(ipaddress.IPv4Address(actual))
                elif field == 'payload_class':
                    actual = {'none': 0, 'a64': 1}.get(actual, actual)
            if op == 'range': return value[0] <= actual <= value[1]
            if op == 'lt': return actual < value
            if op == 'le': return actual <= value
            if op == 'gt': return actual > value
            if op == 'ge': return actual >= value
            raise ValueError('不支持的字段运算符: ' + op)
        if field in {'srcIP', 'dstIP'}:
            return ipaddress.IPv4Address(actual) in _network(expected)
        if isinstance(expected, (tuple, list)):
            return expected[0] <= actual <= expected[1]
        if field == 'proto' and isinstance(expected, str):
            expected = {'tcp': 6, 'udp': 17, 'icmp': 1, 'gre': 47, 'icmpv6': 58}.get(expected, expected)
        if field == 'payload_class' and isinstance(expected, int):
            expected = {0: 'none', 1: 'a64'}.get(expected, expected)
        return actual == expected
    def actual(field):
        if field in TCP_BITS and packet.get('tcp_flags') is not None:
            return int(bool(packet['tcp_flags'] & TCP_BITS[field]))
        return packet.get(field)
    return all(actual(field) is not None and test(field, actual(field), value)
               for field, value in selector.items())
