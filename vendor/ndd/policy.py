"""Anti-DDoS policy modeler built on NDD.

Huawei AntiDDoS devices express a defense policy as a priority-ordered list
of rules.  Each rule matches a few packet fields (5-tuple, TCP flags, fragment
bit) and maps to a defense action (permit / drop / rate-limit / syn-cookie /
verify-code / blackhole).  This module compiles such rule lists into
NDDs: every action gets one canonical NDD root, so policy questions
("does the whitelist survive?", "is this flow dropped?") become NDD set
operations (and / diff / eval).

The matcher language is field-oriented and deliberately Huawei-like:

    srcIP      "10.0.0.0/8"   or an int   (IPv4 prefix / host)
    dstIP      "203.0.113.7"  or an int
    srcPort    1024           or (lo, hi) (range)
    dstPort    80             or (8000, 9000)
    proto      "tcp" | "udp" | "icmp" | int
    tcp_flags  "syn" | "syn|ack" | int    (exact 8-bit flags value)
    frag       0 | 1
    <custom>   (extra field added via ``add_field``)

All integer fields also accept (lo, hi), [lo, hi], or one structured operator:
{"range": [lo, hi]}, {"eq": value}, {"ne": value}, {"in": [...]},
{"not_in": [...]}, {"lt"/"le"/"gt"/"ge": threshold}, {"all": [predicates]}.
Flow statistics use explicitly registered fields, never packet tcp_flags.

Rules with a higher ``priority`` are evaluated first, which reproduces
Huawei's "whitelist before blacklist before per-attack defense" semantics.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field as dataclass_field
from typing import Dict, Optional, Tuple

from .ndd import NDD

__all__ = [
    "Action",
    "Rule",
    "AntiDDPolicyModeler",
    "ip_to_int",
    "int_to_ip",
    "parse_ip_prefix",
]

# The policy modeler is also used by the flow-level strategy verifier, so it
# accepts the complete action vocabulary used by generated strategies.  An
# action outside this set is rejected at insertion time instead of becoming
# an unvalidated metadata value.
ALLOWED_ACTIONS = frozenset({
    "permit", "drop", "blackhole", "rate-limit", "dst-bw-limit",
    "port-limit", "src-limit", "syn-cookie", "verify-code", "fingerprint",
    "consistency", "session-detect", "large-resource", "slowloris",
})


class Action:
    """Defense actions used by Huawei-style anti-DDoS policies."""

    PERMIT = "permit"          # whitelist: forward untouched
    DROP = "drop"              # blacklist / black-hole the traffic
    RATE_LIMIT = "rate-limit"  # CAR: source / destination bps/pps limiting
    SYN_COOKIE = "syn-cookie"  # source authentication for SYN floods
    VERIFY_CODE = "verify-code"  # HTTP/CC challenge
    BLACKHOLE = "blackhole"    # BGP black-hole route


# Protocol numbers (IANA) used by the shorthand strings.
_PROTO = {
    "icmp": 1,
    "tcp": 6,
    "udp": 17,
    "gre": 47,
    "icmpv6": 58,
}

_PAYLOAD_CLASS = {"none": 0, "a64": 1}

# TCP header flag bits (RFC 793).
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
    """Convert ``"10.0.0.1"`` to a 32-bit integer (ints pass through)."""
    if isinstance(ip, int):
        return ip
    return struct.unpack("!I", socket.inet_aton(ip.strip()))[0]


def int_to_ip(value: int) -> str:
    """Convert a 32-bit integer back to dotted-quad notation."""
    return socket.inet_ntoa(struct.pack("!I", value))


def parse_ip_prefix(spec: str) -> Tuple[int, int]:
    """Parse ``"10.0.0.0/8"`` or ``"10.0.0.1"`` into ``(ip_int, prefix_len)``."""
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

    ``match`` maps a field name to a value spec (see module docstring).
    ``action`` is one of :class:`Action`.
    """

    match: Dict[str, object]
    action: str
    priority: int = 0
    attack_type: Optional[str] = None
    name: Optional[str] = None

    # Populated by the modeler when the rule is added.
    ndd: object = dataclass_field(default=None, repr=False)


class AntiDDPolicyModeler:
    """Compile a priority-ordered anti-DDoS rule list into per-action NDDs.

    The default field layout is the classic 5-tuple plus TCP flags and the
    fragment bit (113 bits in total).  Because NDD keeps one decision-diagram
    namespace per field, the bit width does not cause a flat-BDD blow-up.

        srcIP(32) < dstIP(32) < srcPort(16) < dstPort(16)
        < proto(8) < tcp_flags(8) < frag(1)
    """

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
        self.mgr = NDD()
        self.vars = {}        # field name -> Var
        self.field_order = []  # ordered field names (NDD variable order)
        self.rules = []       # Rule objects, in insertion order
        for name, bits in self.DEFAULT_FIELDS:
            self.add_field(name, bits)
        for name, bits in (extra_fields or {}).items():
            self.add_field(name, bits)

    # ------------------------------------------------------------------ fields
    def add_field(self, name: str, bits: int):
        """Append an extra field (e.g. an application-layer feature)."""
        var = self.mgr.create_var(name, bits)
        self.vars[name] = var
        self.field_order.append(name)
        return var

    # ------------------------------------------------------------------ rules
    def add_rule(self, rule: Rule) -> Rule:
        """Add a rule and pre-compile it to an NDD (``rule.ndd``)."""
        if rule.action not in ALLOWED_ACTIONS:
            raise ValueError("unsupported policy action {!r}".format(rule.action))
        self._check_match(rule.match)
        rule.ndd = self._build_rule(rule.match)
        self.rules.append(rule)
        return rule

    def add(self, match, action, priority=0, attack_type=None, name=None) -> Rule:
        """Convenience wrapper around :meth:`add_rule`."""
        return self.add_rule(Rule(match, action, priority, attack_type, name))

    def _check_match(self, match):
        for name in match:
            if name not in self.vars:
                raise KeyError("unknown field {!r} (known: {})".format(name, sorted(self.vars)))

    # ------------------------------------------------------------- compilation
    def _build_rule(self, match) -> object:
        return self._build(self.field_order, match)

    def match_ndd(self, match) -> object:
        """Compile a traffic-space ``match`` dict into an NDD (no action).

        This is the same predicate compiler used for rules, exposed so attack
        scenarios and normal-business baselines can share the representation.
        """
        self._check_match(match)
        return self._build_rule(match)

    def _build(self, fields, match):
        if not fields:
            return self.mgr.TRUE
        field = fields[0]
        if field in match:
            label = self._field_bdd(field, match[field])
        else:
            label = self.mgr.bdd.true
        succ = self._build(fields[1:], match)
        return self.mgr.mk(self.vars[field], {succ: label})

    def _field_bdd(self, name, spec):
        var = self.vars[name]
        w = len(var.bits)
        # Structured field predicates are shared with the MCP matcher. Numeric
        # values here are encoded integers (e.g. persisted CIC bin identifiers).
        if isinstance(spec, dict):
            if len(spec) != 1:
                raise ValueError("a field predicate must have exactly one operator")
            op, value = next(iter(spec.items()))
            if op == "all":
                acc = self.mgr.bdd.true
                for part in value:
                    acc = self.mgr.bdd.and_(acc, self._field_bdd(name, part))
                return acc
            if op in ("eq", "ne"):
                label = self._field_bdd(name, value)
                return self.mgr.bdd.not_(label) if op == "ne" else label
            if op in ("in", "not_in"):
                acc = self.mgr.bdd.false
                for item in value:
                    acc = self.mgr.bdd.or_(acc, self._field_bdd(name, item))
                return self.mgr.bdd.not_(acc) if op == "not_in" else acc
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
            return self._range_bdd(var, lo, hi)
        if isinstance(spec, (tuple, list)):
            lo, hi = map(self._integer, spec)
            return self._range_bdd(var, lo, hi)
        if name in ("srcIP", "dstIP"):
            if isinstance(spec, str):
                ip, plen = parse_ip_prefix(spec)
                return self._prefix_bdd(var, ip >> (32 - plen), plen)
            return self._prefix_bdd(var, spec, 32)
        if name in ("srcPort", "dstPort"):
            if isinstance(spec, tuple):
                lo, hi = spec
                return self._range_bdd(var, lo, hi)
            return self._prefix_bdd(var, spec, w)
        if name == "proto":
            value = _PROTO.get(spec, spec) if isinstance(spec, str) else spec
            return self._prefix_bdd(var, value, 8)
        if name == "payload_class":
            value = _PAYLOAD_CLASS.get(spec, spec) if isinstance(spec, str) else spec
            return self._prefix_bdd(var, self._integer(value), w)
        if name == "frag":
            return self._prefix_bdd(var, self._integer(spec), 1)
        # custom integer field (tcp_syn/tcp_ack/tcp_rst/dns_query/ip_len/...)
        return self._prefix_bdd(var, self._integer(spec), w)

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

    def _prefix_bdd(self, var, value, nbits):
        """BDD for the top ``nbits`` bits of a field equal to ``value``.

        ``var.bits[0]`` is the most-significant bit (the same convention used
        by the ``pattern`` helpers in the examples).
        """
        value = self._integer(value)
        if not 0 <= value < (1 << nbits):
            raise ValueError("value {} does not fit {} bits".format(value, nbits))
        acc = self.mgr.bdd.true
        for i in range(nbits):
            bit = (value >> (nbits - 1 - i)) & 1
            literal = self.mgr.bdd.var_node(var.bits[i])
            if not bit:
                literal = self.mgr.bdd.not_(literal)
            acc = self.mgr.bdd.and_(acc, literal)
        return acc

    def _range_bdd(self, var, lo, hi):
        """BDD for an inclusive integer interval, decomposed into prefixes.

        ``[lo, hi]`` is split into a logarithmic number of power-of-two aligned
        blocks, each of which is a single prefix; the blocks are OR-ed.
        """
        w = len(var.bits)
        acc = self.mgr.bdd.false
        if lo > hi:
            return acc
        if lo < 0 or hi >= (1 << w):
            raise ValueError("range [{}, {}] does not fit {} bits".format(lo, hi, w))
        while lo <= hi:
            k = 0
            while (lo & ((1 << (k + 1)) - 1)) == 0 and lo + (1 << (k + 1)) - 1 <= hi:
                k += 1
            acc = self.mgr.bdd.or_(acc, self._prefix_bdd(var, lo >> k, w - k))
            lo += 1 << k
        return acc

    # ------------------------------------------------------------- the model
    def model(self) -> Dict[str, object]:
        """Return ``{action: NDD}``: one canonical NDD per defense action.

        Rules with the same action are OR-ed together.
        """
        groups: Dict[str, list] = {}
        for rule in self.rules:
            groups.setdefault(rule.action, []).append(rule)
        ndds = {}
        for action, rules in groups.items():
            acc = self.mgr.FALSE
            for rule in rules:
                acc = self.mgr.apply("or", acc, rule.ndd)
            ndds[action] = acc
        return ndds

    def ndd_for(self, action: str):
        """The NDD of all traffic matched by ``action``."""
        return self.model()[action]

    def effective_model(self, include_fallthrough=True) -> Dict[str, object]:
        """Return ``{action: NDD}`` for the *priority-resolved* policy.

        A rule only takes effect on the traffic that no higher-priority rule
        has already consumed.  For each rule, ``match - (all higher matches)``
        is therefore OR-ed into its action, making the returned action NDDs
        mutually exclusive and complete.  With ``include_fallthrough=True`` the
        remaining unclassified traffic is added to ``Action.PERMIT``.
        """
        ordered = sorted(self.rules, key=lambda r: -r.priority)
        groups: Dict[str, object] = {}
        higher = self.mgr.FALSE
        for rule in ordered:
            effective = self.mgr.apply("diff", rule.ndd, higher)
            groups[rule.action] = self.mgr.apply(
                "or", groups.get(rule.action, self.mgr.FALSE), effective)
            higher = self.mgr.apply("or", higher, rule.ndd)
        if include_fallthrough:
            fallthrough = self.mgr.apply("diff", self.mgr.TRUE, higher)
            groups[Action.PERMIT] = self.mgr.apply(
                "or", groups.get(Action.PERMIT, self.mgr.FALSE), fallthrough)
        return groups

    def atomize(self):
        """Atomize every action NDD at once (paper Alg. 3), return the dict."""
        ndds = self.model()
        roots = list(ndds.values())
        atomized = self.mgr.atomize(roots)
        return {action: a for action, a in zip(ndds, atomized)}

    # --------------------------------------------------------------- classify
    def packet(self, srcIP="0.0.0.0", dstIP="0.0.0.0", srcPort=0, dstPort=0,
               proto=0, tcp_flags=0, frag=0, **extra) -> Dict[str, int]:
        """Build a fully-populated packet dict (all default fields filled)."""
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

    def matches(self, packet: Dict[str, int]) -> List[Rule]:
        """Return every rule matching ``packet``, ordered by descending priority."""
        assignment = self._assignment(packet)
        matched = [rule for rule in self.rules if self.mgr.eval(rule.ndd, assignment)]
        matched.sort(key=lambda rule: -rule.priority)
        return matched

    def classify(self, packet: Dict[str, int]) -> Tuple[str, Optional[Rule]]:
        """Return ``(action, rule)`` of the highest-priority matching rule.

        Packets not covered by any rule fall through to ``Action.PERMIT``
        (the same default as a defensive device).
        """
        matched = self.matches(packet)
        if matched:
            return matched[0].action, matched[0]
        return Action.PERMIT, None

    def _assignment(self, packet) -> Dict[int, bool]:
        assignment = {}
        for name, var in self.vars.items():
            value = packet.get(name, 0)
            for i, bit in enumerate(var.bits):
                assignment[bit] = bool((value >> (len(var.bits) - 1 - i)) & 1)
        return assignment

    def witness_packet(self, ndd) -> Dict[str, int]:
        """Extract one packet (as integer field values) from a satisfiable NDD."""
        assignment = self.mgr.sat_one(ndd)
        packet = {}
        for name, var in self.vars.items():
            value = 0
            for bit in var.bits:
                value = (value << 1) | (1 if assignment.get(bit, False) else 0)
            packet[name] = value
        return packet

    # ------------------------------------------------------- rule queries
    def eval(self, ndd, assignment):
        """Evaluate a compiled rule/model NDD under a full packet assignment."""
        return self.mgr.eval(ndd, assignment)

    def apply(self, op, a, b):
        """Apply a logical operation to two NDDs (convenience passthrough)."""
        return self.mgr.apply(op, a, b)

    # ------------------------------------------------------------- utilities
    def node_counts(self):
        """Node counts for the model: per-action NDD and the flattened BDD."""
        ndds = self.model()
        return {
            "per_action": {a: self.mgr.node_count(roots=[n]) for a, n in ndds.items()},
            "flat_bdd": self.mgr.bdd.node_count(roots=[self.mgr.to_bdd(n) for n in ndds.values()]),
        }
