"""ROBDD backend backed by the ``dd`` package (low-level ``dd.bdd.BDD``).

This module exposes exactly the same tiny interface as :mod:`ndd.bdd`, so the
NDD layer is agnostic about whether the bit-level engine is the built-in
minimal ROBDD or the ``dd`` package.

``dd`` represents a BDD node as a Python ``int`` (negative integers are
complement edges).  Integers are value objects, not identity objects, and
Python only interns the small range ``[-5, 256]``, so ``is`` would become
unreliable for managers with many nodes.  The NDD layer relies on ``is`` to
recognise canonical nodes (in particular in :meth:`NDD._update_rec`).
Therefore every node is wrapped in a flyweight :class:`_NodeRef`, one
instance per integer node id, restoring object identity.
"""

from __future__ import annotations

__all__ = ["DD_BDD"]


class _NodeRef:
    """Flyweight wrapper for one low-level ``dd`` node id (``int``)."""

    __slots__ = ("value",)

    def __init__(self, value):
        self.value = value

    def __repr__(self):
        return "dd_node({})".format(self.value)

    def __hash__(self):
        return hash(self.value)

    def __eq__(self, other):
        if isinstance(other, _NodeRef):
            return self.value == other.value
        return NotImplemented


class DD_BDD:
    """Minimal ROBDD manager facade over ``dd.bdd.BDD``.

    The public surface is intentionally identical to :class:`ndd.bdd.BDD`:

    ``new_var``, ``num_vars``, ``var_node``, ``and_``, ``or_``, ``not_``,
    ``diff``, ``is_zero``, ``is_one``, ``is_terminal``, ``true``, ``false``,
    ``eval``, ``sat_count``, ``exist``, ``exist_many``, ``node_count``.
    """

    def __init__(self):
        from dd import bdd as _low

        self._low = _low.BDD()
        self._cache = {}            # int node id -> _NodeRef (identity table)
        self._n_vars = 0
        self._level_by_bit = {}     # bit index -> dd level

    # ------------------------------------------------------------------ vars
    def new_var(self):
        """Create a new boolean variable and return its id (0, 1, 2, ...)."""
        bit = self._n_vars
        level = self._low.add_var("v{}".format(bit))
        self._level_by_bit[bit] = level
        self._n_vars += 1
        return bit

    @property
    def num_vars(self):
        return self._n_vars

    # --------------------------------------------------------------- terminals
    @property
    def true(self):
        return self._wrap(self._low.true)

    @property
    def false(self):
        return self._wrap(self._low.false)

    def is_terminal(self, u):
        return abs(self._unwrap(u)) == 1

    def is_zero(self, u):
        return self._unwrap(u) == self._low.false

    def is_one(self, u):
        return self._unwrap(u) == self._low.true

    # ---------------------------------------------------------- construction
    def var_node(self, var):
        """BDD for the single boolean variable ``var``."""
        level = self._level_by_bit[var]
        return self._wrap(self._low.var(self._low._level_to_var[level]))

    # -------------------------------------------------------- logical operations
    def and_(self, u, v):
        return self._wrap(self._low.apply("and", self._unwrap(u), self._unwrap(v)))

    def or_(self, u, v):
        return self._wrap(self._low.apply("or", self._unwrap(u), self._unwrap(v)))

    def not_(self, u):
        return self._wrap(self._low.apply("not", self._unwrap(u)))

    def diff(self, u, v):
        return self._wrap(self._low.apply("diff", self._unwrap(u), self._unwrap(v)))

    # ---------------------------------------------------------- quantification
    def exist(self, u, var):
        """Existential quantification over a single boolean variable."""
        return self.exist_many(u, [var])

    def exist_many(self, u, variables):
        """Existential quantification over a set of boolean variables."""
        levels = {self._level_by_bit[v] for v in variables if v in self._level_by_bit}
        if not levels:
            return u
        return self._wrap(self._low.quantify(self._unwrap(u), levels, forall=False))

    # ------------------------------------------------------------- introspection
    def eval(self, u, assignment):
        """Evaluate under ``assignment`` (dict var -> bool)."""

        def rec(value, negated):
            if abs(value) == 1:
                result = value > 0
                return (not result) if negated else result
            level, low_child, high_child = self._low._succ[abs(value)]
            bit = self._level_to_bit[level]
            truth = bool(assignment[bit])
            if value < 0:
                negated = not negated
            return rec(high_child if truth else low_child, negated)

        return rec(self._unwrap(u), False)

    def sat_one(self, u):
        """Return one satisfying assignment as a ``dict(var -> bool)``."""
        picked = self._low.pick(self._unwrap(u))
        if picked is None:
            raise ValueError("BDD is unsatisfiable")
        out = {}
        for name, value in picked.items():
            # Variables are declared as ``v0``, ``v1``, ... by ``new_var``.
            out[int(name[1:])] = value
        return out


    def node_count(self, roots=None):
        """Number of non-terminal BDD nodes reachable from ``roots``."""
        if roots is None:
            return len(self._cache)
        seen = set()
        stack = [self._unwrap(r) for r in roots]
        while stack:
            u = stack.pop()
            key = abs(u)
            if key in seen:
                continue
            level, low_child, high_child = self._low._succ[key]
            if low_child is None and high_child is None:
                continue  # terminal: the NDD layer counts non-terminal nodes
            seen.add(key)
            stack.append(low_child)
            stack.append(high_child)
        return len(seen)

    # ------------------------------------------------------------------ internals
    def _wrap(self, value):
        ref = self._cache.get(value)
        if ref is None:
            ref = _NodeRef(value)
            self._cache[value] = ref
        return ref

    @staticmethod
    def _unwrap(u):
        if isinstance(u, _NodeRef):
            return u.value
        return u

    @property
    def _level_to_bit(self):
        return {level: bit for bit, level in self._level_by_bit.items()}
