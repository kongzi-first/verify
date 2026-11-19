"""Anti-DDoS policy modeler built on the MCP preprocessing engine.

The public interface mirrors :mod:`ndd.policy`: a Huawei-style anti-DDoS
rule list is compiled into MCP labels, partitioned into equivalence classes,
and every action is returned as one flat bit-vector BDD.  Priority and
action remain metadata on :class:`Rule`; only the *match* space lives in the
MCP encoding.

Every integer field supports inclusive ranges and structured eq/ne/in/not_in,
lt/le/gt/ge/all predicates. Custom CIC fields represent encoded flow statistics,
not packet TCP flag masks. See jianmo/config.py and persisted feature schema.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field as dataclass_field
from typing import Dict, List, Optional, Tuple

from .mcp import MCP

__all__ = [
    "Action",
    "Rule",
    "AntiDDPolicyModeler",
    "ip_to_int",
    "int_to_ip",
    "parse_ip_prefix",
]

# Keep the MCP policy vocabulary aligned with NDD and the strategy verifier.
ALLOWED_ACTIONS = frozenset({
    "permit", "drop", "blackhole", "rate-limit", "dst-bw-limit",
    "port-limit", "src-limit", "syn-cookie", "verify-code", "fingerprint",
    "consistency", "session-detect", "large-resource", "slowloris",
})


class Action:
    """Defense actions used by Huawei-style anti-DDoS policies."""

    PERMIT = "permit"
    DROP = "drop"
    RATE_LIMIT = "rate-limit"
    SYN_COOKIE = "syn-cookie"
    VERIFY_CODE = "verify-code"
    BLACKHOLE = "blackhole"


_PROTO = {
    "icmp": 1,
    "tcp": 6,
    "udp": 17,
    "gre": 47,
    "icmpv6": 58,
}

_PAYLOAD_CLASS = {"none": 0, "a64": 1}

_TCP_FLAGS = {
    "fin": 0x01,
    "syn": 0x02,
    "rst": 0x04,
    "psh": 0x08,
    "ack": 0x10,
    "urg": 0x20,
    "ece": 0x40,
    "cwr": 0x80,
}


def ip_to_int(ip) -> int:
    if isinstance(ip, int):
        return ip
    return struct.unpack("!I", socket.inet_aton(ip.strip()))[0]


def int_to_ip(value: int) -> str:
    return socket.inet_ntoa(struct.pack("!I", value))


def parse_ip_prefix(spec: str) -> Tuple[int, int]:
    spec = spec.strip()
    if "/" in spec:
        ip, plen = spec.split("/", 1)
        plen = int(plen)
        if not 0 <= plen <= 32:
            raise ValueError("IPv4 prefix length must be in [0, 32]")
        return ip_to_int(ip), plen
    return ip_to_int(spec), 32


@dataclass
class Rule:
    """One anti-DDoS policy rule.

    ``encoded`` is populated after partitioning with the flat bit-vector BDD
    for this rule's match space; ``_labels`` holds the raw per-field labels.
    """

    match: Dict[str, object]
    action: str
    priority: int = 0
    attack_type: Optional[str] = None
    name: Optional[str] = None

    encoded: object = dataclass_field(default=None, repr=False)
    _labels: Dict[str, object] = dataclass_field(default_factory=dict, repr=False)


class AntiDDPolicyModeler:
    """Compile an anti-DDoS rule list into per-action MCP-encoded spaces."""

    DEFAULT_FIELDS = [
        ("srcIP", 32),
        ("dstIP", 32),
        ("srcPort", 16),
        ("dstPort", 16),
        ("proto", 8),
        ("tcp_syn", 1),
        ("tcp_ack", 1),
        ("tcp_rst", 1),
        ("frag", 1),
        ("dns_query", 1),
        ("ip_len", 16),
        ("payload_class", 8),
    ]

    def __init__(self, extra_fields: Optional[Dict[str, int]] = None):
        self.mcp = MCP()
        self.field_order: List[str] = []
        self.rules: List[Rule] = []
        for name, bits in self.DEFAULT_FIELDS:
            self.add_field(name, bits)
        for name, bits in (extra_fields or {}).items():
            self.add_field(name, bits)

    # ------------------------------------------------------------------ fields
    def add_field(self, name: str, bits: int):
        self.mcp.declare_domain(name, bits)
        self.field_order.append(name)

    # ------------------------------------------------------------------ rules
    def add_rule(self, rule: Rule) -> Rule:
        """Add a rule and register its match labels with the MCP."""
        if rule.action not in ALLOWED_ACTIONS:
            raise ValueError("unsupported policy action {!r}".format(rule.action))
        self._check_match(rule.match)
        rule._labels = self._compile_labels(rule.match)
        self.rules.append(rule)
        return rule

    def add(self, match, action, priority=0, attack_type=None, name=None) -> Rule:
        return self.add_rule(Rule(match, action, priority, attack_type, name))

    def _check_match(self, match):
        for name in match:
            if name not in self.mcp._domain_index:
                raise KeyError("unknown field {!r} (known: {})".format(
                    name, sorted(self.mcp._domain_index)))

    # ------------------------------------------------------------- compilation
    def register_match(self, match) -> Dict[str, object]:
        """Register a traffic-space match and return its raw labels."""
        self._check_match(match)
        return self._compile_labels(match)

    def match_ndd(self, match) -> object:
        """Compile a match dict into the flat MCP-encoded BDD."""
        labels = self.register_match(match)
        self.mcp.partition()
        return self.mcp.encode_match(labels)

    def _compile_labels(self, match) -> Dict[str, object]:
        labels = {}
        for name, spec in match.items():
            label = self._field_label(name, spec)
            labels[name] = label
            self.mcp.add_label(name, label)
        return labels

    def _field_label(self, name, spec):
        domain = self.mcp.domain(name)
        w = len(domain.bit_vars)
        if isinstance(spec, dict):
            if len(spec) != 1:
                raise ValueError("a field predicate must have exactly one operator")
            op, value = next(iter(spec.items()))
            if op == "all":
                acc = self.mcp.raw_true()
                for part in value:
                    acc = self.mcp.raw_and(acc, self._field_label(name, part))
                return acc
            if op in ("eq", "ne"):
                label = self._field_label(name, value)
                return self.mcp.raw_not(label) if op == "ne" else label
            if op in ("in", "not_in"):
                acc = self.mcp.raw_false()
                for item in value:
                    acc = self.mcp.raw_or(acc, self._field_label(name, item))
                return self.mcp.raw_not(acc) if op == "not_in" else acc
            maximum = (1 << w) - 1
            if op == "range":
                lo, hi = map(self._integer, value)
            elif op in ("lt", "le", "gt", "ge"):
                threshold = self._integer(value)
                lo = threshold + (op == "gt") if op in ("gt", "ge") else 0
                hi = threshold - (op == "lt") if op in ("lt", "le") else maximum
                lo, hi = max(0, lo), min(maximum, hi)
            else:
                raise ValueError("unknown field predicate {!r}".format(op))
            return self._range_bdd(domain, lo, hi)
        if isinstance(spec, (tuple, list)):
            lo, hi = map(self._integer, spec)
            return self._range_bdd(domain, lo, hi)
        if name in ("srcIP", "dstIP"):
            if isinstance(spec, str):
                ip, plen = parse_ip_prefix(spec)
                return self._prefix_bdd(domain, ip >> (32 - plen), plen)
            return self._prefix_bdd(domain, spec, 32)
        if name in ("srcPort", "dstPort"):
            if isinstance(spec, tuple):
                lo, hi = spec
                return self._range_bdd(domain, lo, hi)
            return self._prefix_bdd(domain, spec, w)
        if name == "proto":
            value = _PROTO.get(spec, spec) if isinstance(spec, str) else spec
            return self._prefix_bdd(domain, value, 8)
        if name == "payload_class":
            value = _PAYLOAD_CLASS.get(spec, spec) if isinstance(spec, str) else spec
            return self._prefix_bdd(domain, self._integer(value), w)
        if name == "frag":
            return self._prefix_bdd(domain, self._integer(spec), 1)
        return self._prefix_bdd(domain, self._integer(spec), w)

    @staticmethod
    def _integer(value):
        integer = int(value)
        if not isinstance(value, str) and integer != value:
            raise ValueError("field values must be integers, got {!r}".format(value))
        return integer

    @staticmethod
    def _flags_value(spec) -> int:
        if isinstance(spec, int):
            return spec
        value = 0
        for token in spec.lower().split("|"):
            token = token.strip()
            if not token:
                continue
            if token not in _TCP_FLAGS:
                raise ValueError("unknown tcp flag {!r}".format(token))
            value |= _TCP_FLAGS[token]
        return value

    def _prefix_bdd(self, domain, value, nbits):
        value = self._integer(value)
        if not 0 <= value < (1 << nbits):
            raise ValueError("value {} does not fit {} bits".format(value, nbits))
        acc = self.mcp.raw_true()
        for i in range(nbits):
            bit = (value >> (nbits - 1 - i)) & 1
            literal = self.mcp.raw_var(domain.bit_vars[i])
            if not bit:
                literal = self.mcp.raw_not(literal)
            acc = self.mcp.raw_and(acc, literal)
        return acc

    def _range_bdd(self, domain, lo, hi):
        w = len(domain.bit_vars)
        acc = self.mcp.raw_false()
        if lo > hi:
            return acc
        if lo < 0 or hi >= (1 << w):
            raise ValueError("range [{}, {}] does not fit {} bits".format(lo, hi, w))
        while lo <= hi:
            k = 0
            while (lo & ((1 << (k + 1)) - 1)) == 0 and lo + (1 << (k + 1)) - 1 <= hi:
                k += 1
            acc = self.mcp.raw_or(acc, self._prefix_bdd(domain, lo >> k, w - k))
            lo += 1 << k
        return acc

    # ------------------------------------------------------------- the model
    def encoded_rule(self, rule: Rule) -> object:
        """Flat MCP-encoded BDD for one rule (after ``partition()``)."""
        return self.mcp.encode_match(rule._labels)

    def model(self) -> Dict[str, object]:
        """Return ``{action: encoded BDD}`` (same action OR-ed together)."""
        self.mcp.partition()
        groups: Dict[str, object] = {}
        for rule in self.rules:
            enc = self.encoded_rule(rule)
            rule.encoded = enc
            groups[rule.action] = self.mcp.or_(groups.get(rule.action, self.mcp.FALSE), enc)
        return groups

    def effective_model(self, include_fallthrough=True) -> Dict[str, object]:
        """Priority-resolved per-action encoded spaces, mutually exclusive."""
        self.mcp.partition()
        ordered = sorted(self.rules, key=lambda r: -r.priority)
        groups: Dict[str, object] = {}
        higher = self.mcp.FALSE
        for rule in ordered:
            enc = self.encoded_rule(rule)
            rule.encoded = enc
            effective = self.mcp.diff(enc, higher)
            groups[rule.action] = self.mcp.or_(
                groups.get(rule.action, self.mcp.FALSE), effective)
            higher = self.mcp.or_(higher, enc)
        if include_fallthrough:
            fallthrough = self.mcp.diff(self.mcp.TRUE, higher)
            groups[Action.PERMIT] = self.mcp.or_(
                groups.get(Action.PERMIT, self.mcp.FALSE), fallthrough)
        return groups

    # --------------------------------------------------------------- classify
    def packet(self, srcIP="0.0.0.0", dstIP="0.0.0.0", srcPort=0, dstPort=0,
               proto=0, tcp_flags=0, frag=0, **extra) -> Dict[str, int]:
        pkt = {
            "srcIP": ip_to_int(srcIP),
            "dstIP": ip_to_int(dstIP),
            "srcPort": int(srcPort),
            "dstPort": int(dstPort),
            "proto": _PROTO.get(proto, proto) if isinstance(proto, str) else int(proto),
            "tcp_flags": self._flags_value(tcp_flags) if isinstance(tcp_flags, str) else int(tcp_flags),
            "frag": int(frag),
        }
        pkt.update({k: int(v) for k, v in extra.items()})
        return pkt

    def _label_matches(self, name, label, packet: Dict[str, int]) -> bool:
        domain = self.mcp.domain(name)
        return self.mcp.eval_label(domain, label, packet.get(name, 0))

    def matches(self, packet: Dict[str, int]) -> List[Rule]:
        matched = []
        for rule in self.rules:
            if all(self._label_matches(name, label, packet)
                   for name, label in rule._labels.items()):
                matched.append(rule)
        matched.sort(key=lambda rule: -rule.priority)
        return matched

    def classify(self, packet: Dict[str, int]) -> Tuple[str, Optional[Rule]]:
        matched = self.matches(packet)
        if matched:
            return matched[0].action, matched[0]
        return Action.PERMIT, None

    def witness_packet(self, encoded) -> Dict[str, int]:
        """Decode one concrete packet from a satisfiable encoded BDD."""
        return self.mcp.witness(encoded)

    # ------------------------------------------------------------- utilities
    def node_counts(self):
        return {
            "ecs_per_domain": dict(self.mcp.ec_stats),
            "flat_bdd": self.mcp.node_count(roots=[
                self.encoded_rule(rule) for rule in self.rules]),
        }
