"""Multi-round Constraint Preprocessor (MCP) engine.

This reproduces the preprocessing idea from *AccessRefinery* while using the
``dd`` BDD library already installed in the environment as the decision
procedure.  No custom BDD code is kept here.

Pipeline
--------
1. Every anti-DDoS field is a *domain*; every match condition is a *label*
   (a BDD over the field's bits).
2. ``partition()`` computes each domain's equivalence classes (ECs) with
   Algorithm 1 from the paper: start from ``true`` and repeatedly split ``c``
   into ``label ∧ c`` and ``¬label ∧ c``.
3. Each EC receives an integer id and ``ceil(log2 N)`` bit-vector bits; a
   label becomes the disjunction of its EC bit-vectors, turning multi-domain
   constraints into one flat BDD.
4. Verification is then BDD set algebra; ``witness`` decodes one satisfying
   bit-vector back into concrete packet fields.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List

from dd import bdd as _dd_bdd

__all__ = ["MCP", "Domain", "EncodedSpace"]


def _bits_needed(n: int) -> int:
    """Number of binary digits needed to address ``n`` equivalence classes."""
    return 0 if n <= 1 else (n - 1).bit_length()


@dataclass
class Domain:
    """One field (domain) of the traffic space.

    ``bit_vars`` are the original field bits (``dd`` variable names) used to
    build labels and ECs.  ``enc_bits`` are the bit-vector variable names
    assigned after partitioning; each combination selects one EC in ``ecs``.
    """

    name: str
    bits: int
    bit_vars: List[str] = field(default_factory=list)
    labels: List[object] = field(default_factory=list)
    ecs: List[object] = field(default_factory=list)
    enc_bits: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class EncodedSpace:
    """A root tied to its manager and EC encoding version; never a raw BDD."""

    manager: object
    generation: int
    root: int

    def resolve(self, manager):
        if manager is not self.manager:
            raise ValueError("MCP space belongs to a different manager")
        if not manager._partitioned or self.generation != manager.generation:
            raise ValueError("stale MCP space: register all predicates and recompile together")
        return self.root


class MCP:
    """Manager for domains, labels, equivalence classes, and encodings."""

    def __init__(self):
        self.bdd = _dd_bdd.BDD()
        self._var_counter = 0
        self.domains: List[Domain] = []
        self._domain_index: Dict[str, Domain] = {}
        self._partitioned = False
        self.ec_stats: Dict[str, int] = {}
        self.generation = 0
        self._valid_encoding = self.bdd.true

    # ------------------------------------------------------------ properties
    @property
    def TRUE(self):
        # Unused EC identifiers (e.g. code 3 for three ECs) are not traffic.
        return self._valid_encoding if self._partitioned else self.bdd.true

    @property
    def FALSE(self):
        return self.bdd.false

    def _new_var(self) -> str:
        name = "v{}".format(self._var_counter)
        self.bdd.add_var(name)
        self._var_counter += 1
        return name

    # ----------------------------------------------------------- raw helpers
    def raw_true(self):
        return self.bdd.true

    def raw_false(self):
        return self.bdd.false

    def raw_var(self, name: str):
        return self.bdd.var(name)

    def raw_and(self, a, b):
        return self.bdd.apply("and", a, b)

    def raw_or(self, a, b):
        return self.bdd.apply("or", a, b)

    def raw_not(self, a):
        return self.bdd.apply("not", a)

    def raw_diff(self, a, b):
        return self.bdd.apply("diff", a, b)

    def raw_is_zero(self, a) -> bool:
        return a == self.bdd.false

    # -------------------------------------------------------------- domains
    def declare_domain(self, name: str, bits: int) -> Domain:
        """Declare a field and allocate its original ``bits`` BDD variables."""
        if name in self._domain_index:
            raise ValueError("domain {!r} already declared".format(name))
        domain = Domain(name, bits, bit_vars=[self._new_var() for _ in range(bits)])
        self.domains.append(domain)
        self._domain_index[name] = domain
        self._partitioned = False
        return domain

    def domain(self, name: str) -> Domain:
        return self._domain_index[name]

    def add_label(self, name: str, label) -> None:
        """Register one label of a domain for later EC partitioning."""
        domain = self.domain(name)
        if label not in domain.labels:
            domain.labels.append(label)
            self._partitioned = False

    # ---------------------------------------------------------- partitioning
    def partition(self) -> Dict[str, int]:
        """Compute per-domain ECs and allocate their bit-vector encodings.

        Returns ``{domain: number_of_ECs}``. Repeated calls without new labels
        preserve the encoding. New labels require full/batch preprocessing.
        """
        if self._partitioned:
            return dict(self.ec_stats)
        for domain in self.domains:
            domain.ecs = self._compute_ecs(domain.labels)
            domain.enc_bits = [self._new_var()
                               for _ in range(_bits_needed(len(domain.ecs)))]
        self._partitioned = True
        self.generation += 1
        self.ec_stats = {d.name: len(d.ecs) for d in self.domains}
        self._valid_encoding = self.bdd.true
        for domain in self.domains:
            valid = self.bdd.false
            for index in range(len(domain.ecs)):
                valid = self.raw_or(valid, self._encode_ec(domain, index))
            self._valid_encoding = self.raw_and(self._valid_encoding, valid)
        return dict(self.ec_stats)

    def _compute_ecs(self, labels) -> List[object]:
        """Algorithm 1: split ``true`` by every label into disjoint atoms."""
        ecs = [self.bdd.true]
        for label in labels:
            refined = []
            for c in ecs:
                hit = self.raw_and(label, c)
                miss = self.raw_diff(c, label)
                if not self.raw_is_zero(hit):
                    refined.append(hit)
                if not self.raw_is_zero(miss):
                    refined.append(miss)
            ecs = refined
        return ecs

    # -------------------------------------------------------------- encoding
    def _encode_ec(self, domain: Domain, index: int):
        """Bit-vector for the ``index``-th EC of ``domain``."""
        acc = self.bdd.true
        width = len(domain.enc_bits)
        for pos, var in enumerate(domain.enc_bits):
            bit = (index >> (width - 1 - pos)) & 1
            literal = self.bdd.var(var)
            if not bit:
                literal = self.raw_not(literal)
            acc = self.raw_and(acc, literal)
        return acc

    def encode_label(self, domain: Domain, label) -> object:
        """Encode a raw field label as the disjunction of its EC bit-vectors."""
        if not self._partitioned:
            raise RuntimeError("call partition() before encode_label()")
        acc = self.bdd.false
        for index, ec in enumerate(domain.ecs):
            hit = self.raw_and(ec, label)
            if not self.raw_is_zero(hit) and not self.raw_is_zero(self.raw_diff(ec, label)):
                raise ValueError("label cuts an EC: register it before partition()")
            if self.raw_is_zero(self.raw_diff(ec, label)):
                acc = self.raw_or(acc, self._encode_ec(domain, index))
        return acc

    def encode_match(self, labels: Dict[str, object]) -> object:
        """Encode a conjunction of field labels as one flat BDD.

        Domains absent from ``labels`` are wildcards (``true``).
        """
        if not self._partitioned:
            raise RuntimeError("call partition() before encode_match()")
        acc = self.TRUE
        for domain in self.domains:
            if domain.name in labels:
                enc = self.encode_label(domain, labels[domain.name])
            else:
                enc = self.bdd.true
            acc = self.raw_and(acc, enc)
        return acc

    # -------------------------------------------------------- set operations
    def and_(self, a, b):
        return self.raw_and(a, b)

    def or_(self, a, b):
        return self.raw_or(a, b)

    def not_(self, a):
        return self.raw_diff(self.TRUE, a)

    def diff(self, a, b):
        return self.raw_diff(a, b)

    def is_zero(self, a) -> bool:
        return self.raw_is_zero(a)

    def space(self, root) -> EncodedSpace:
        """Wrap an encoded root for safe use with PolicyVerifier."""
        self.validate_encoded(root)
        return EncodedSpace(self, self.generation, root)

    def validate_encoded(self, root):
        if not self._partitioned:
            raise ValueError("partition() must precede encoded-space use")
        if not isinstance(root, int):
            raise TypeError("MCP requires an encoded BDD, not an NDD node")
        variables = {v for domain in self.domains for v in domain.enc_bits}
        if not self.bdd.support(root).issubset(variables):
            raise ValueError("BDD uses raw or stale EC variables")

    def contains(self, root, values: Dict[str, int]) -> bool:
        """Evaluate an encoded set on original integer field values."""
        if isinstance(root, EncodedSpace):
            root = root.resolve(self)
        self.validate_encoded(root)
        assignment = {}
        for domain in self.domains:
            value = values.get(domain.name, 0)
            if not 0 <= value < (1 << domain.bits):
                return False
            index = next(i for i, ec in enumerate(domain.ecs)
                         if self.eval_label(domain, ec, value))
            for position, var in enumerate(domain.enc_bits):
                assignment[var] = bool((index >> (len(domain.enc_bits) - 1 - position)) & 1)
        return self.bdd.let(assignment, root) == self.bdd.true

    # ------------------------------------------------------------ witnesses
    def sat_one(self, a) -> Dict[str, bool]:
        """One satisfying assignment as ``{dd_var_name: bool}``."""
        picked = self.bdd.pick(a)
        if picked is None:
            raise ValueError("BDD is unsatisfiable")
        return picked

    def witness(self, encoded) -> Dict[str, int]:
        """Decode one concrete packet from a satisfiable encoded BDD.

        The encoding bits select one EC per domain; a representative original
        field value is then extracted from that EC's raw bit-level BDD.
        """
        encoded = self.and_(encoded, self.TRUE)
        if self.is_zero(encoded):
            raise ValueError("encoded BDD is unsatisfiable")
        assignment = self.sat_one(encoded)
        packet: Dict[str, int] = {}
        for domain in self.domains:
            index = 0
            for var in domain.enc_bits:
                index = (index << 1) | (1 if assignment.get(var, False) else 0)
            ec = domain.ecs[index]
            raw = self.bdd.pick(ec) or {}
            value = 0
            for var in domain.bit_vars:
                value = (value << 1) | (1 if raw.get(var, False) else 0)
            packet[domain.name] = value
        return packet

    # ------------------------------------------------------------- raw eval
    def eval_label(self, domain: Domain, label, value: int) -> bool:
        """Evaluate a raw field label under a concrete integer value."""
        assignment = {}
        width = len(domain.bit_vars)
        for pos, var in enumerate(domain.bit_vars):
            assignment[var] = bool((value >> (width - 1 - pos)) & 1)
        return self.bdd.let(assignment, label) == self.bdd.true

    # ------------------------------------------------------------ debugging
    def node_count(self, roots=None) -> int:
        if roots is not None:
            # Count reachable non-terminal nodes from ``roots``.
            seen = set()
            stack = list(roots)
            while stack:
                u = stack.pop()
                key = abs(u)
                if key in seen:
                    continue
                level, low, high = self.bdd._succ[key]
                if low is None and high is None:
                    continue
                seen.add(key)
                stack.append(low)
                stack.append(high)
            return len(seen)
        return sum(1 for level, low, high in self.bdd._succ.values()
                   if low is not None or high is not None)
