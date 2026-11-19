"""Network Decision Diagram (NDD) library.

A faithful Python implementation of the NDD data structure and operations
described in:

    NDD: A Decision Diagram for Network Verification
    Zechun Li, Peng Zhang, Yichi Zhang, Hongkun Yang

The implementation follows the paper closely:

* Definition 1           -- NDD (field node, edges labelled with BDD predicates)
* Reduced Ordered NDD    -- uniqueness (C1), no redundant node (C2),
                            no redundant edge (C3)
* Table 1                -- createVar, apply, not, exist, atomize, update
* Appendix B, Alg. 1     -- apply
* Appendix B, Alg. 2     -- exist
* Appendix B, Alg. 3     -- atomize
* Appendix B, Alg. 4     -- update
* Section 4.2            -- per-field unique table, operation cache,
                            removal of the false NDD node

Design notes
------------
* Edge labels are either ``bdd`` nodes (a non-atomized NDD) or ``frozenset``
  of atom ids (an atomized NDD).  The two cases share one implementation,
  mirroring the paper: in the atomized case, logical operations on labels
  become set operations.
* ``or`` and ``diff`` are derived from ``and`` and ``not`` (De Morgan /
  ``a - b == a ∧ ¬b``).  This is the "minor modification" the paper mentions
  when the ``false`` NDD node is removed (Section 4.2): with reduced nodes
  the complement region is implicit, so ``not`` restores an explicit edge to
  the ``true`` terminal.
* The false NDD node is removed by default (Section 4.2).  A node's edge
  labels are mutually exclusive and the uncovered region of the field
  implicitly evaluates to ``false``.
"""

from __future__ import annotations

from .bdd import BDD as _BuiltinBDD

try:  # prefer the battle-tested `dd` package when it is installed
    import dd  # noqa: F401
except Exception:  # pragma: no cover - exercised only without `dd`
    _HAVE_DD = False
else:
    from .dd_backend import DD_BDD as _DDBackend
    _HAVE_DD = True

__all__ = ["NDD", "Var", "Node", "TERMINAL_TRUE", "TERMINAL_FALSE"]


class _Terminal:
    __slots__ = ("name",)

    def __init__(self, name):
        self.name = name

    def __repr__(self):
        return self.name


TERMINAL_TRUE = _Terminal("true")
TERMINAL_FALSE = _Terminal("false")


class Var:
    """An NDD variable: one network field spanning one or more bits.

    ``order`` is the position of the field in the global field ordering
    (lower means "earlier" / higher priority).
    """

    __slots__ = ("manager", "name", "bits", "order")

    def __init__(self, manager, name, bits):
        self.manager = manager
        self.name = name
        self.bits = tuple(bits)
        self.order = len(manager.vars)
        manager.vars.append(self)

    def __repr__(self):
        return "Var({!r}, {} bits, order={})".format(self.name, len(self.bits), self.order)


class Node:
    """A non-terminal NDD node: a field plus a set of labelled edges."""

    __slots__ = ("var", "edges")

    def __init__(self, var, edges):
        self.var = var
        self.edges = edges  # dict: label -> Node  (label: bdd node | frozenset[int])

    def __repr__(self):
        return "Node({}, {} edges)".format(self.var.name, len(self.edges))


class NDD:
    """Manager for NDDs.

    Terminals are the module-level singletons ``TERMINAL_TRUE`` and
    ``TERMINAL_FALSE``, exposed as ``self.TRUE`` / ``self.FALSE``.
    """

    def __init__(self):
        if _HAVE_DD:
            self.bdd = _DDBackend()
            self.backend = "dd"
        else:
            self.bdd = _BuiltinBDD()
            self.backend = "builtin"
        self.vars = []
        self.TRUE = TERMINAL_TRUE
        self.FALSE = TERMINAL_FALSE

        self._unique = {}        # var.order -> {frozenset((label, succ)): Node}
        self._op_cache = {}      # (op, id(a), id(b)) -> Node

        # Atom book-keeping (populated by atomize / update).
        self._atom_bdd = {}      # atom_id -> BDD
        self._atom_var = {}      # atom_id -> Var
        self._atoms_by_var = {}  # var.order -> list[atom_id]
        self._next_atom_id = 0
        self._atomized_roots = []

    # ------------------------------------------------------------------- vars
    def create_var(self, name, nbits):
        """Create an NDD variable (field) of ``nbits`` bits (Table 1)."""
        bits = tuple(self.bdd.new_var() for _ in range(nbits))
        return Var(self, name, bits)

    # --------------------------------------------------------------- terminals
    @staticmethod
    def is_terminal(n):
        return n is TERMINAL_TRUE or n is TERMINAL_FALSE

    # --------------------------------------------------------- label operations
    def _is_atomized_node(self, n):
        return isinstance(n, Node) and any(isinstance(l, frozenset) for l in n.edges)

    def _label_empty(self, label):
        if isinstance(label, frozenset):
            return len(label) == 0
        return self.bdd.is_zero(label)

    def _label_full(self, label, var):
        if isinstance(label, frozenset):
            return label == frozenset(self._atoms_by_var[var.order])
        return self.bdd.is_one(label)

    def _label_and(self, a, b):
        if isinstance(a, frozenset):
            return a & b
        return self.bdd.and_(a, b)

    def _label_or(self, a, b):
        if isinstance(a, frozenset):
            return a | b
        return self.bdd.or_(a, b)

    def _label_not(self, label, var):
        if isinstance(label, frozenset):
            return frozenset(self._atoms_by_var[var.order]) - label
        return self.bdd.not_(label)

    def _label_to_bdd(self, label, var):
        if isinstance(label, frozenset):
            acc = self.bdd.false
            for atom_id in label:
                acc = self.bdd.or_(acc, self._atom_bdd[atom_id])
            return acc
        return label

    def _label_eval_true(self, label, var, assignment):
        if isinstance(label, frozenset):
            for atom_id in self._atoms_by_var[var.order]:
                if self.bdd.eval(self._atom_bdd[atom_id], assignment):
                    return atom_id in label
            return False
        return bool(self.bdd.eval(label, assignment))

    # ------------------------------------------------------- canonical mk (C1-C3)
    def _add_edge(self, by_succ, label, succ):
        if self._label_empty(label):
            return
        if succ in by_succ:
            by_succ[succ] = self._label_or(by_succ[succ], label)
        else:
            by_succ[succ] = label

    def _mk_in_table(self, var, by_succ, table):
        edges = {}
        for succ, label in by_succ.items():
            if self._label_empty(label):
                continue
            edges[label] = succ

        if not edges:
            return self.FALSE

        # (C2) no redundant node: a single edge whose label covers the whole
        # field is redundant.
        if len(edges) == 1:
            (label, succ), = edges.items()
            if self._label_full(label, var):
                return succ

        # (C1) uniqueness via hash-consing; the frozenset key is order
        # independent (associative & commutative), as required in Section 4.2.
        # (C3) no redundant edges is maintained by `_add_edge` (same successor
        # edges are merged with a disjunction).
        key = frozenset(edges.items())
        sub_table = table.setdefault(var.order, {})
        node = sub_table.get(key)
        if node is None:
            node = Node(var, edges)
            sub_table[key] = node
        return node

    def mk(self, var, by_succ):
        """Build / look-up the canonical node for ``by_succ`` (``{succ: label}``)."""
        return self._mk_in_table(var, by_succ, self._unique)

    # -------------------------------------------------------------- apply (Alg. 1)
    def apply(self, op, a, b):
        """Logical operation ``op ∈ {'and', 'or', 'diff'}`` on two NDDs."""
        if op == "and":
            return self._and(a, b)
        if op == "or":
            return self._or(a, b)
        if op == "diff":
            return self._diff(a, b)
        raise ValueError("unknown op: {!r}".format(op))

    def _and(self, a, b):
        # handleTrivialCases (Alg. 1, lines 1-2)
        if a is self.FALSE or b is self.FALSE:
            return self.FALSE
        if a is self.TRUE:
            return b
        if b is self.TRUE:
            return a
        if a is b:
            return a

        key = ("and", id(a), id(b))
        cached = self._op_cache.get(key)
        if cached is not None:
            return cached

        if a.var.order == b.var.order:
            by_succ = {}
            for la, sa in a.edges.items():
                for lb, sb in b.edges.items():
                    label = self._label_and(la, lb)          # Alg. 1 line 6
                    if not self._label_empty(label):          # Alg. 1 line 7
                        succ = self._and(sa, sb)              # Alg. 1 line 8
                        self._add_edge(by_succ, label, succ)  # Alg. 1 line 9
            result = self.mk(a.var, by_succ)
        elif a.var.order < b.var.order:
            by_succ = {}
            for la, sa in a.edges.items():
                succ = self._and(sa, b)                      # Alg. 1 lines 13-14
                self._add_edge(by_succ, la, succ)            # Alg. 1 line 15
            result = self.mk(a.var, by_succ)
        else:
            result = self._and(b, a)                          # Alg. 1 line 12 (swap)

        self._op_cache[key] = result
        return result

    def _not(self, a):
        if a is self.TRUE:
            return self.FALSE
        if a is self.FALSE:
            return self.TRUE

        key = ("not", id(a))
        cached = self._op_cache.get(key)
        if cached is not None:
            return cached

        by_succ = {}
        union = None
        for label, succ in a.edges.items():
            nsucc = self._not(succ)
            self._add_edge(by_succ, label, nsucc)
            union = label if union is None else self._label_or(union, label)

        # Reduced nodes omit the false edge; the uncovered region evaluates to
        # false, so after negation it must map to the true terminal.
        complement = self._label_not(union, a.var)
        if not self._label_empty(complement):
            self._add_edge(by_succ, complement, self.TRUE)

        result = self.mk(a.var, by_succ)
        self._op_cache[key] = result
        return result

    def _or(self, a, b):
        return self._not(self._and(self._not(a), self._not(b)))

    def _diff(self, a, b):
        return self._and(a, self._not(b))

    def not_(self, a):
        """Logical negation of an NDD (Table 1)."""
        return self._not(a)

    # -------------------------------------------------------------- exist (Alg. 2)
    def exist(self, a, field):
        """Existential quantification of ``field`` on ``a`` (Alg. 2)."""
        if a is self.TRUE or a is self.FALSE:
            return a
        if a.var.order > field.order:
            return a                                        # Alg. 2 lines 1-2
        if a.var.order == field.order:
            result = self.FALSE
            for succ in a.edges.values():                   # Alg. 2 lines 4-7
                result = self._or(result, succ)
            return result
        by_succ = {}
        for label, succ in a.edges.items():                 # Alg. 2 lines 8-12
            nsucc = self.exist(succ, field)
            self._add_edge(by_succ, label, nsucc)
        return self.mk(a.var, by_succ)

    # ------------------------------------------------------------- atomize (Alg. 3)
    def atomize(self, nodes):
        """Compute per-field atoms and return atomized NDDs (Alg. 3)."""
        labels_by_var = {}
        stack = list(nodes)
        seen = set()
        while stack:
            n = stack.pop()
            if not isinstance(n, Node) or id(n) in seen:
                continue
            seen.add(id(n))
            bucket = labels_by_var.setdefault(n.var.order, set())
            for label in n.edges:
                if not isinstance(label, frozenset):
                    bucket.add(label)
            stack.extend(n.edges.values())

        atoms_bdd = {}
        for order in range(len(self.vars)):
            labels = list(labels_by_var.get(order, set()))
            atoms_bdd[order] = self._compute_atoms(labels)

        # (Re)build the atom registry.
        self._atom_bdd.clear()
        self._atom_var.clear()
        self._atoms_by_var.clear()
        self._next_atom_id = 0
        for order, bdd_list in atoms_bdd.items():
            ids = []
            for b in bdd_list:
                aid = self._next_atom_id
                self._next_atom_id += 1
                self._atom_bdd[aid] = b
                self._atom_var[aid] = self.vars[order]
                ids.append(aid)
            self._atoms_by_var[order] = ids

        result = []
        for n in nodes:
            atomized = self._atomize_ndd(n)
            result.append(atomized)
        self._atomized_roots = list(result)
        return result

    def _compute_atoms(self, labels):
        # Classic atomic-predicate partitioning (as in AP Verifier, used by NDD).
        atoms = [self.bdd.true]
        for p in labels:
            new_atoms = []
            for a in atoms:
                hit = self.bdd.and_(a, p)
                miss = self.bdd.diff(a, p)
                if not self.bdd.is_zero(hit):
                    new_atoms.append(hit)
                if not self.bdd.is_zero(miss):
                    new_atoms.append(miss)
            atoms = new_atoms
        return atoms

    def _atomize_ndd(self, n):
        if n is self.TRUE or n is self.FALSE:
            return n
        atom_ids = self._atoms_by_var[n.var.order]
        by_succ = {}
        for label, succ in n.edges.items():
            nsucc = self._atomize_ndd(succ)
            # an atom a belongs to the edge iff a ⇒ label, i.e. a ∧ ¬label = false
            aset = frozenset(
                aid
                for aid in atom_ids
                if self.bdd.is_zero(self.bdd.diff(self._atom_bdd[aid], label))
            )
            self._add_edge(by_succ, aset, nsucc)
        return self.mk(n.var, by_succ)

    # -------------------------------------------------------------- update (Alg. 4)
    def update(self, delta, a):
        """Incrementally refine atoms so ``delta`` becomes atomizable (Alg. 4).

        ``a`` must be an atomized NDD produced by :meth:`atomize` and must
        satisfy ``delta ⇒ a``.  Returns ``(a, atomized_delta)`` where ``a`` is
        the rewritten (still logically equivalent) atomized NDD.
        """
        if a is self.TRUE:
            # Degenerate case: ``delta ⇒ true``.  Refining against the trivial
            # NDD is pointless; atomize ``delta`` from scratch.
            delta_atomized = self.atomize([delta])[0]
            return a, delta_atomized

        while True:
            split = {}
            self._update_rec(delta, a, split)
            if not split:
                break
            self._split_atoms(split)
            a = self._last_memo.get(id(a), a)

        delta_atomized = self._atomize_ndd(delta)
        self._atomized_roots.append(delta_atomized)
        return a, delta_atomized

    def _update_rec(self, delta, a, split):
        if delta is self.TRUE or delta is self.FALSE:
            return
        if a is self.TRUE or a is self.FALSE:
            # `a` is a terminal: delta is subsumed by the whole (or empty)
            # region, so there is no atomized structure to align with; refine
            # every atom touched by delta directly.
            self._refine_delta(delta, split)
            return

        if delta.var.order == a.var.order:
            for ld, sd in delta.edges.items():
                for la, sa in a.edges.items():
                    hit = False
                    for ap in la:
                        t = self.bdd.and_(self._atom_bdd[ap], ld)
                        if not self.bdd.is_zero(t):
                            hit = True
                            if t is not self._atom_bdd[ap]:
                                rest = self.bdd.diff(self._atom_bdd[ap], t)
                                split[ap] = (t, rest)
                    if hit:
                        self._update_rec(sd, sa, split)
        elif delta.var.order < a.var.order:
            for ld, sd in delta.edges.items():
                for ap in self._atoms_by_var[delta.var.order]:
                    t = self.bdd.and_(self._atom_bdd[ap], ld)
                    if not self.bdd.is_zero(t) and t is not self._atom_bdd[ap]:
                        rest = self.bdd.diff(self._atom_bdd[ap], t)
                        split[ap] = (t, rest)
                self._update_rec(sd, a, split)
        else:
            # var(delta) > var(a): delta does not constrain `a`'s top field,
            # so delta ⇒ a implies delta ⇒ s for every successor s of `a`.
            for sa in a.edges.values():
                self._update_rec(delta, sa, split)

    def _refine_delta(self, delta, split):
        """Split every atom that a (non-atomized) NDD's labels intersect."""
        if not isinstance(delta, Node):
            return
        for label, succ in delta.edges.items():
            for ap in self._atoms_by_var.get(delta.var.order, []):
                atom = self._atom_bdd[ap]
                t = self.bdd.and_(atom, label)
                if not self.bdd.is_zero(t) and t is not atom:
                    rest = self.bdd.diff(atom, t)
                    split[ap] = (t, rest)
            self._refine_delta(succ, split)

    def _split_atoms(self, split):
        mapping = {}
        for old_id, (t, rest) in split.items():
            var = self._atom_var[old_id]
            n1 = self._new_atom(var, t)
            n2 = self._new_atom(var, rest)
            mapping[old_id] = (n1, n2)
            ids = self._atoms_by_var[var.order]
            idx = ids.index(old_id)
            ids[idx:idx + 1] = [n1, n2]

        new_unique = {}
        memo = {}
        new_roots = []
        for root in self._atomized_roots:
            new_roots.append(self._rebuild_atomized(root, mapping, memo, new_unique))

        # Non-atomized nodes are untouched by the split; carry their canonical
        # entries over unchanged (same Node objects).
        for order, sub_table in self._unique.items():
            for key, node in sub_table.items():
                if self._is_atomized_node(node):
                    continue
                new_unique.setdefault(order, {})[key] = node

        self._unique = new_unique
        self._op_cache = {}
        self._atomized_roots = new_roots
        self._last_memo = memo

    def _new_atom(self, var, bdd_node):
        aid = self._next_atom_id
        self._next_atom_id += 1
        self._atom_bdd[aid] = bdd_node
        self._atom_var[aid] = var
        return aid

    def _rebuild_atomized(self, node, mapping, memo, table):
        if node is self.TRUE or node is self.FALSE:
            return node
        if id(node) in memo:
            return memo[id(node)]
        by_succ = {}
        for label, succ in node.edges.items():
            nsucc = self._rebuild_atomized(succ, mapping, memo, table)
            nlabel = self._expand_atom_label(label, mapping)
            self._add_edge(by_succ, nlabel, nsucc)
        result = self._mk_in_table(node.var, by_succ, table)
        memo[id(node)] = result
        return result

    @staticmethod
    def _expand_atom_label(label, mapping):
        out = set()
        for aid in label:
            pair = mapping.get(aid)
            if pair is None:
                out.add(aid)
            else:
                out.update(pair)
        return frozenset(out)

    # ------------------------------------------------------------- introspection
    def to_bdd(self, n):
        """Flatten an NDD into an equivalent (field-partition-agnostic) BDD."""
        if n is self.TRUE:
            return self.bdd.true
        if n is self.FALSE:
            return self.bdd.false
        result = self.bdd.false
        for label, succ in n.edges.items():
            succ_bdd = self.to_bdd(succ)
            label_bdd = self._label_to_bdd(label, n.var)
            result = self.bdd.or_(result, self.bdd.and_(label_bdd, succ_bdd))
        return result

    def eval(self, n, assignment):
        """Evaluate an NDD under a full bit assignment (dict bdd_var -> bool)."""
        while isinstance(n, Node):
            matched = False
            for label, succ in n.edges.items():
                if self._label_eval_true(label, n.var, assignment):
                    n = succ
                    matched = True
                    break
            if not matched:
                return False
        return n is self.TRUE

    def sat_one(self, n):
        """Return one satisfying bit assignment for ``n`` (``dict(bit -> bool)``).

        Unconstrained fields are simply omitted from the returned dict; callers
        can fill them with zero.
        """
        if n is self.TRUE:
            return {}
        if n is self.FALSE:
            raise ValueError("NDD is unsatisfiable")
        for label, succ in n.edges.items():
            if not self._ndd_satisfiable(succ):
                continue
            field_assignment = self._label_sat_one(label, n.var)
            if field_assignment is None:
                continue
            rest = self.sat_one(succ)
            rest.update(field_assignment)
            return rest
        raise ValueError("NDD is unsatisfiable")

    def _ndd_satisfiable(self, n):
        memo = {}

        def rec(x):
            if x is self.TRUE:
                return True
            if x is self.FALSE or not isinstance(x, Node):
                return False
            key = id(x)
            if key in memo:
                return memo[key]
            memo[key] = False  # break cycles conservatively
            for label, succ in x.edges.items():
                if self._label_empty(label):
                    continue
                if rec(succ):
                    memo[key] = True
                    break
            return memo[key]

        return rec(n)

    def _label_sat_one(self, label, var):
        if isinstance(label, frozenset):
            for atom_id in label:
                return self.bdd.sat_one(self._atom_bdd[atom_id])
            return None
        return self.bdd.sat_one(label)

    def node_count(self, roots=None):
        """Number of NDD (field-level) nodes reachable from ``roots``."""
        if roots is None:
            return sum(len(t) for t in self._unique.values())
        seen = set()
        stack = list(roots)
        while stack:
            n = stack.pop()
            if isinstance(n, Node) and id(n) not in seen:
                seen.add(id(n))
                stack.extend(n.edges.values())
        return len(seen)
