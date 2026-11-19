"""Minimal reduced ordered binary decision diagram (ROBDD).

This module is the *bit-level* backend for the NDD library.  It implements
the standard ROBDD construction (Bryant 1986): variables are totally
ordered, and every non-terminal node is unique and reduced (no node has
``low == high``).

The NDD layer (``ndd/ndd.py``) only calls the small public interface below,
so this backend can be swapped for ``dd`` / CUDD / JDD / BuDDy in a normal
(networked) environment without touching the NDD code.
"""

from __future__ import annotations

__all__ = ["BDD"]


class _Node:
    """A non-terminal BDD node ``(var, low, high)``.

    Nodes are hash-consed by :class:`BDD`, therefore value equality and
    object identity coincide, and hashing can use object ids of ``low`` and
    ``high``.
    """

    __slots__ = ("var", "low", "high", "_hash")

    def __init__(self, var, low, high):
        self.var = var
        self.low = low
        self.high = high
        self._hash = hash((var, id(low), id(high)))

    def __hash__(self):
        return self._hash

    def __eq__(self, other):
        if self is other:
            return True
        if not isinstance(other, _Node):
            return False
        return self.var == other.var and self.low is other.low and self.high is other.high

    def __repr__(self):  # pragma: no cover - debugging aid
        return "BDDNode(var={}, low={!r}, high={!r})".format(self.var, self.low, self.high)


class BDD:
    """ROBDD manager.  Terminals are the Python singletons ``False``/``True``."""

    def __init__(self):
        self._unique = {}       # (var, id(low), id(high)) -> _Node
        self._op_cache = {}     # (op, id(a), id(b)) -> node
        self._n_vars = 0

    # ------------------------------------------------------------------ vars
    def new_var(self):
        """Create a new boolean variable and return its id (0, 1, 2, ...)."""
        v = self._n_vars
        self._n_vars += 1
        return v

    @property
    def num_vars(self):
        return self._n_vars

    # --------------------------------------------------------------- terminals
    true = True
    false = False

    @staticmethod
    def is_terminal(u):
        return u is True or u is False

    @staticmethod
    def is_zero(u):
        """Whether ``u`` is the ``false`` terminal."""
        return u is False

    @staticmethod
    def is_one(u):
        """Whether ``u`` is the ``true`` terminal."""
        return u is True

    # ---------------------------------------------------------- node construction
    def var_node(self, var):
        """BDD for the single boolean variable ``var``."""
        return self._mk(var, False, True)

    def _mk(self, var, low, high):
        if low is high:
            return low
        key = (var, id(low), id(high))
        node = self._unique.get(key)
        if node is None:
            node = _Node(var, low, high)
            self._unique[key] = node
        return node

    # -------------------------------------------------------- logical operations
    def and_(self, u, v):
        return self._apply("and", u, v)

    def or_(self, u, v):
        return self._apply("or", u, v)

    def not_(self, u):
        return self._not(u)

    def diff(self, u, v):
        """Set difference ``u \\ v == u ∧ ¬v``."""
        return self._apply("and", u, self._not(v))

    def _apply(self, op, u, v):
        if u is v:
            return u
        if op == "and":
            if u is False or v is False:
                return False
            if u is True:
                return v
            if v is True:
                return u
        else:  # "or"
            if u is True or v is True:
                return True
            if u is False:
                return v
            if v is False:
                return u
        key = (op, id(u), id(v))
        cached = self._op_cache.get(key)
        if cached is not None:
            return cached

        # After the terminal shortcuts above, both u and v are non-terminal.
        var_u = u.var
        var_v = v.var
        if var_u == var_v:
            low = self._apply(op, u.low, v.low)
            high = self._apply(op, u.high, v.high)
            top = var_u
        elif var_u < var_v:
            low = self._apply(op, u.low, v)
            high = self._apply(op, u.high, v)
            top = var_u
        else:
            low = self._apply(op, u, v.low)
            high = self._apply(op, u, v.high)
            top = var_v

        result = self._mk(top, low, high)
        self._op_cache[key] = result
        return result

    def _not(self, u):
        if u is True:
            return False
        if u is False:
            return True
        key = ("not", id(u))
        cached = self._op_cache.get(key)
        if cached is not None:
            return cached
        result = self._mk(u.var, self._not(u.low), self._not(u.high))
        self._op_cache[key] = result
        return result

    # ---------------------------------------------------------- quantification
    def exist(self, u, var):
        """Existential quantification over a single boolean variable."""
        if u is True or u is False:
            return u
        if u.var == var:
            return self.or_(self.exist(u.low, var), self.exist(u.high, var))
        if u.var < var:
            return self._mk(u.var, self.exist(u.low, var), self.exist(u.high, var))
        return u

    def exist_many(self, u, variables):
        """Existential quantification over a set of boolean variables."""
        for v in variables:
            u = self.exist(u, v)
        return u

    # ------------------------------------------------------------- introspection
    def eval(self, u, assignment):
        """Evaluate under ``assignment`` (dict var -> bool)."""
        while isinstance(u, _Node):
            u = u.high if assignment[u.var] else u.low
        return u

    def sat_count(self, u):
        """Number of satisfying assignments over all declared variables."""
        return self._sat_count(u, self._n_vars)

    def sat_one(self, u):
        """Return one satisfying assignment as a ``dict(var -> bool)``."""
        if u is True:
            return {}
        if u is False:
            raise ValueError("BDD is unsatisfiable")
        # Prefer the low branch; if it is zero, the high branch is non-zero.
        if self.is_zero(u.low):
            child, bit = u.high, True
        else:
            child, bit = u.low, False
        result = self.sat_one(child)
        result[u.var] = bit
        return result

    def _sat_count(self, u, n):
        if u is True:
            return 1 << n
        if u is False:
            return 0
        return self._sat_count(u.low, n - 1) + self._sat_count(u.high, n - 1)

    def node_count(self, roots=None):
        """Number of non-terminal BDD nodes reachable from ``roots``.

        With ``roots=None`` the total number of live nodes is returned.
        """
        if roots is None:
            return len(self._unique)
        seen = set()
        stack = list(roots)
        while stack:
            u = stack.pop()
            if isinstance(u, _Node) and id(u) not in seen:
                seen.add(id(u))
                stack.append(u.low)
                stack.append(u.high)
        return len(seen)
