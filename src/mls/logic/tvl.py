"""Three-valued encoding of spec predicates (SEMANTICS §1).

Every predicate becomes a pair (T, F) of boolean terms: T = "is TRUE", F = "is FALSE";
UNKNOWN is ¬T ∧ ¬F.  Column values are integers (`row.col`), with a null flag (`row.col.null`)
for nullable columns.  Context values are `ctx.name`, never NULL unless optional (`ctx.name.null`).  Text/uuid constants are
interned to distinct integers.  Relations are uninterpreted predicates `rel.<name>` (optionally
tagged, e.g. `rel.<name>@before`, to talk about two states of one relation).  A composed relation
(D56) is its base relation read through one lookup per hop: `hop.<table>.<value>` (a row with that
value exists) and `hop.<table>.<value>.<key>` (its key), functions because the hop's value is a key
of its table; `(k, v) ∈ base . T(key, value)` is `hop.T.value(v) ∧ base(k, hop.T.value.key(v))`,
quantifier-free like `in_group`'s unrolled parent.  An array column's value is an integer too
(equal arrays are one value), read through `arr.has(v, label)` and `arr.has_null(v)` (D88).
Opaque blocks are
pairs of uninterpreted predicates over their declared inputs, with ¬(T ∧ F) as a side condition.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from itertools import count
from typing import Iterator

from mls.logic.term import (
    FALSE, TRUE, FunDecl, Sort, Term, Var, and_, bool_var, eq, fun, ge, iff, int_var, le, lt, not_, or_, IntVal,
)
from mls.spec.chain import base_name, cond_tag, hop_prefix, is_lookup, levels, up_name, value_type
from mls.spec.model import (
    CONTEXT_NOW, And, ColRef, Const, CtxRef, Cmp, Has, InGroup, IsNull, Length, Lit, Lower, Member, NewRef, Not,
    NowBetween, OldRef, OpaqueRef, Or, Pred, Spec,
)

# #63: the one key of a set relation's facts: `v ∈ R` is `R(SET_KEY, v)`, so a set relation, its row
# axioms, the chains composed from it and the diff's ties are a relation's with a constant key
SET_KEY = IntVal(0)


# The opaque blocks encoded as *free* (#27): each occurrence an independent three-valued value
# instead of an uninterpreted function of the block's declared inputs.  A proof that still holds
# does not depend on the block (not even on its reading only its signature), so it is not
# conditional on it.  Set by the runner's re-check, never for a verdict.
_FREE_OPAQUES: ContextVar[frozenset[str]] = ContextVar("free_opaques", default=frozenset())
_FREE_IDS = count()


@contextmanager
def free_opaques(names: set[str] | frozenset[str]) -> Iterator[None]:
    token = _FREE_OPAQUES.set(frozenset(names))
    try:
        yield
    finally:
        _FREE_OPAQUES.reset(token)


# Every opaque block encoded as UNKNOWN (neither TRUE nor FALSE), for the lint's exposure finding
# (#150): no literal of a block is then TRUE, so T(p) of any predicate is at its least over the
# blocks' values, and a row admitted under it is admitted whatever the blocks return.
_UNKNOWN_OPAQUES: ContextVar[bool] = ContextVar("unknown_opaques", default=False)


@contextmanager
def unknown_opaques() -> Iterator[None]:
    token = _UNKNOWN_OPAQUES.set(True)
    try:
        yield
    finally:
        _UNKNOWN_OPAQUES.reset(token)


def col_value_var(row: str, col: str) -> Var:
    return int_var(f"{row}.{col}")


def col_null_var(row: str, col: str) -> Var:
    return bool_var(f"{row}.{col}.null")


ARRAY_HAS = fun("arr.has", Sort.INT, Sort.INT)  # D88: (array value, interned label) -> an element equals it
ARRAY_HAS_NULL = fun("arr.has_null", Sort.INT)   # D88: the array has a NULL element
ARRAY_EMPTY = fun("arr.empty", Sort.INT)  # #121: the array has no element (`NULL = any('{}')` is FALSE)
TEXT_LENGTH = fun("text.length", Sort.INT, ret=Sort.INT)  # #112: a text value's number of characters
TEXT_LOWER = fun("text.lower", Sort.INT, ret=Sort.INT)  # #135: a text value in lower case


def ctx_var(name: str) -> Var:
    return int_var(f"ctx.{name}")


def ctx_null_var(name: str) -> Var:
    """#75: an optional context value is NULL for a caller who lacks it."""
    return bool_var(f"ctx.{name}.null")


def rel_fun(name: str, tag: str | None = None) -> FunDecl:
    return fun(f"rel.{name}" + (f"@{tag}" if tag else ""), Sort.INT, Sort.INT)


def hop_exists_fun(table: str, value: str, tag: str = "") -> FunDecl:
    """hop.T.v(x): a row of T has v = x (D56); `hop.T.v#c(x)`: and the hop's condition is TRUE for
    it (#101, `chain.cond_tag`)."""
    return fun(f"hop.{table}.{value}{tag}", Sort.INT)


def hop_key_fun(table: str, key: str, value: str) -> FunDecl:
    """hop.T.v.k(x): the k of the row of T whose v = x (meaningful where hop.T.v(x))."""
    return fun(f"hop.{table}.{value}.{key}", Sort.INT, ret=Sort.INT)


def some_fun(relation: str, tag: str | None = None) -> FunDecl:
    """some.R(k): a value of R for the key k, a witness (#101): `R(k, _)` is `R(k, some.R(k))`.
    Free, so a proof holds for every choice of it, the real one among them (a value of R for k
    when there is one); `obligations.some_axioms` ties it to the facts an obligation reads."""
    return fun(f"some.{relation}" + (f"@{tag}" if tag else ""), Sort.INT, ret=Sort.INT)


def up_witness_fun(name: str, tag: str | None = None) -> FunDecl:
    """#101: for a pair (k, a) of a way up a hierarchy, a group of the base relation at or below a."""
    return fun(f"upw.{name}" + (f"@{tag}" if tag else ""), Sort.INT, Sort.INT, ret=Sort.INT)


def up_fun(name: str, tag: str | None = None) -> FunDecl:
    """up.<chain>(k, v): (k, v) is in the chain cut after an upward hop (#43), an uninterpreted
    relation tied to the stored rows of that hop's table by `obligations.up_row_axioms`."""
    return fun(f"up.{name}" + (f"@{tag}" if tag else ""), Sort.INT, Sort.INT)


def parent_fun(hierarchy: str, tag: str | None = None) -> FunDecl:
    """parent(x): the parent node of x (meaningful where has_parent(x))."""
    return fun(f"hier.{hierarchy}" + (f"@{tag}" if tag else "") + ".parent", Sort.INT, ret=Sort.INT)


def has_parent_fun(hierarchy: str, tag: str | None = None) -> FunDecl:
    return fun(f"hier.{hierarchy}" + (f"@{tag}" if tag else "") + ".has_parent", Sort.INT)


UUID_BASE = 2 ** 64  # past every interned text id (1000 + n), below which no uuid constant falls


def _uuid_value(value: str) -> int | None:
    """The 128-bit value of a canonical (lower-case, hyphenated) uuid literal, else None: a text
    that only looks like a uuid in another case is another text value."""
    import uuid
    try:
        u = uuid.UUID(value)
    except ValueError:
        return None
    return u.int if str(u) == value else None


@dataclass
class Encoder:
    spec: Spec
    rel_tags: dict[str, str] = field(default_factory=dict)  # relation -> tag (state copy)
    opaque_tags: dict[str, str] = field(default_factory=dict)  # opaque -> tag (a different definition)
    hier_tags: dict[str, str] = field(default_factory=dict)  # hierarchy -> tag (a different tree)
    hierarchies_used: set[str] = field(default_factory=set)
    consts: dict[str, int] = field(default_factory=dict)    # interned text/uuid constants
    lengths_used: bool = False  # #112: some term is a char_length (constants then get their lengths)
    lowers_used: bool = False  # #135: some term is a lower (ASCII constants then get their lower case)
    const_types: dict[str, set[str]] = field(default_factory=dict)  # constant -> column types it met
    side_conditions: list[Term] = field(default_factory=list)
    opaque_deps: set[str] = field(default_factory=set)
    opaque_axioms: set[Term] = field(default_factory=set)  # `not (T and F)` per block use: no dependency
    hops_used: set[tuple[str, str, str, str]] = field(default_factory=set)  # (table, key, value, cond tag) read by a chain
    rels_used: set[str] = field(default_factory=set)  # base relations whose symbol was emitted
    ups_used: set[tuple[str, int]] = field(default_factory=set)  # (relation, upward hop) read (#43)
    # #101: (symbol, base relation, hierarchy) of each way up a hierarchy a chain read
    aboves_used: set[tuple[str, str, str]] = field(default_factory=set)
    # its applications to terms with no bound variable: (symbol, base relation, hierarchy, key, group)
    above_apps: list[tuple[str, str, str, Term, Term]] = field(default_factory=list)
    # #101: the existential memberships read, (relation, key term), and every chain fact encoded
    somes: list[tuple[str, Term]] = field(default_factory=list)
    facts_seen: list[tuple[str, Term, Term]] = field(default_factory=list)
    # (table, array column) -> the labels a `has` tested on it (D88): what a scenario lists
    array_labels: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    # #121: array context value -> the (row, table, column) values a `has` tested against it
    ctx_elements: dict[str, set[tuple[str, str, str]]] = field(default_factory=dict)
    # #123: array context value -> the constants a `has` tested against it
    ctx_consts: dict[str, set] = field(default_factory=dict)
    # #83: the role the formula speaks for (#98: a context value says per role whether it is set)
    role: str | None = None
    # #98: the diff's common null flag of a context value whose availability differs between the versions
    ctx_nulls: dict[str, Term] = field(default_factory=dict)

    # ------------------------------------------------------------------ symbols
    def rel(self, name: str) -> FunDecl:
        self.rels_used.add(name)
        return rel_fun(name, self.rel_tags.get(name))

    def _fold_citext(self, t, other, table: str):
        """#73: a constant compared with a citext column is its lower-case value, so that 'Bob' and
        'bob' are one value there (the checker admits ASCII constants only, which fold alike in
        Python and Postgres)."""
        if isinstance(t, Const) and isinstance(t.const, str) and not isinstance(t.const, bool) \
                and isinstance(other, (ColRef, OldRef, NewRef)) and self._type_of(other, table) == "citext":
            return Const(const=t.const.lower())
        return t

    def _scale_numeric(self, t, other, table: str):
        """#117: a constant compared with a numeric(p, s) column is its value times 10^s, an integer
        (the checker admits at most s decimal places), as the column's values are."""
        if not isinstance(t, Const) or isinstance(t.const, bool) or not isinstance(other, (ColRef, OldRef, NewRef)):
            return t
        name = other.col if isinstance(other, ColRef) else other.old if isinstance(other, OldRef) else other.new
        col = self.spec.tables[table].columns.get(name)
        if col is None or col.type != "numeric":
            return t
        from decimal import Decimal
        return Const(const=int(Decimal(str(t.const)).scaleb(col.scale)))

    def const_id(self, value: str) -> int:
        if value not in self.consts:
            u = _uuid_value(value)
            # #113: a uuid in its canonical form is its 128-bit value, past every interned id, so that
            # `<` on uuids is Postgres's (bytewise, the order of those values); other text is interned
            self.consts[value] = UUID_BASE + u if u is not None else 1000 + len(self.consts)
            if self.lengths_used:
                self._length_of_const(value)
            if self.lowers_used:
                self._lower_of_const(value)
        return self.consts[value]

    def _length_of_const(self, value: str) -> None:
        self.side_conditions.append(eq(TEXT_LENGTH(IntVal(self.consts[value])), IntVal(len(value))))

    def _lower_of_const(self, value: str) -> None:
        if value.isascii() and _uuid_value(value) is None:  # its lower case is the one locales agree on
            self.side_conditions.append(eq(TEXT_LOWER(IntVal(self.consts[value])), IntVal(self.const_id(value.lower()))))

    def _lower(self, v: Term) -> Term:
        """#135: `lower` of a text value: uninterpreted, exact on the ASCII text constants (`lower('Admin')`
        is 'admin'), so a value the rules name keeps its case, and any other value may fold to anything.
        The checker compares lower(c) with lower-case ASCII constants only."""
        if not self.lowers_used:
            self.lowers_used = True
            for c in list(self.consts):
                self._lower_of_const(c)
        return TEXT_LOWER(v)

    def _length(self, v: Term) -> Term:
        """#112: `char_length` of a text value: uninterpreted, never negative, exact on the text
        constants (each one is a value of its own length)."""
        if not self.lengths_used:
            self.lengths_used = True
            for c in self.consts:
                self._length_of_const(c)
        self.side_conditions.append(ge(TEXT_LENGTH(v), IntVal(0)))
        return TEXT_LENGTH(v)

    def term(self, t, row: str, table: str) -> tuple[Term, Term]:
        """(value, is_null)"""
        if isinstance(t, ColRef):
            return self._col(row, table, t.col)
        if isinstance(t, OldRef):
            return self._col("old", table, t.old)
        if isinstance(t, NewRef):
            return self._col("new", table, t.new)
        if isinstance(t, CtxRef):
            return ctx_var(t.ctx), self.ctx_null(t.ctx)
        if isinstance(t, Length):
            v, n = self.term(t.char_length, row, table)
            return self._length(v), n
        if isinstance(t, Lower):
            v, n = self.term(t.lower, row, table)
            return self._lower(v), n
        if isinstance(t, Const):
            v = t.const
            if isinstance(v, bool):
                return IntVal(1 if v else 0), FALSE
            if isinstance(v, int):
                return IntVal(v), FALSE
            return IntVal(self.const_id(v)), FALSE
        raise TypeError(t)

    def ctx_null(self, name: str) -> Term:
        """The null flag of a context value: TRUE where the role's sessions never have it, free where
        they may lack it (#75), else FALSE (#98; a formula for no one role covers both states, #85)."""
        if name in self.ctx_nulls:
            return self.ctx_nulls[name]
        cv = self.spec.identity.context.get(name)
        if cv is None:
            return FALSE
        a = cv.availability(self.role)
        return TRUE if a == "unset" else ctx_null_var(name) if a == "optional" else FALSE

    def _type_of(self, t, table: str) -> str | None:
        cols = self.spec.tables[table].columns
        if isinstance(t, ColRef):
            return cols[t.col].type
        if isinstance(t, OldRef):
            return cols[t.old].type
        if isinstance(t, NewRef):
            return cols[t.new].type
        if isinstance(t, CtxRef):
            return self.spec.context_type(t.ctx)
        return None

    def _note_const_types(self, l, r, table: str) -> None:
        for a, b in ((l, r), (r, l)):
            if isinstance(a, Const) and isinstance(a.const, str):
                ty = self._type_of(b, table)
                if ty:
                    self.const_types.setdefault(a.const, set()).add(ty)

    def _col(self, row: str, table: str, col: str) -> tuple[Term, Term]:
        nullable = self.spec.tables[table].columns[col].nullable
        return col_value_var(row, col), (col_null_var(row, col) if nullable else FALSE)

    # ------------------------------------------------------------------ predicates
    def tf(self, p: Pred, row: str, table: str) -> tuple[Term, Term]:
        if isinstance(p, Lit):
            return (TRUE, FALSE) if p.lit else (FALSE, TRUE)
        if isinstance(p, And):
            pairs = [self.tf(a, row, table) for a in p.and_]
            return and_(*[t for t, _ in pairs]), or_(*[f for _, f in pairs])
        if isinstance(p, Or):
            pairs = [self.tf(a, row, table) for a in p.or_]
            return or_(*[t for t, _ in pairs]), and_(*[f for _, f in pairs])
        if isinstance(p, Not):
            t, f = self.tf(p.not_, row, table)
            return f, t
        if isinstance(p, IsNull):
            _, n = self.term(p.is_null, row, table)
            return n, not_(n)
        if isinstance(p, Has) and isinstance(p.has[0], CtxRef):  # #121: SQL `col = any(@ctx)`, exact
            arr, elem = p.has
            a, an = self.term(arr, row, table)
            v, vn = self.term(elem, row, table)
            if isinstance(elem, Const):  # #123: `'admin' = any(@roles)`, interned with the list's element type
                self.const_types.setdefault(elem.const, set()).add(self.spec.identity.context[arr.ctx].type)
                self.ctx_consts.setdefault(arr.ctx, set()).add(elem.const)
            else:
                name = elem.col if isinstance(elem, ColRef) else elem.old if isinstance(elem, OldRef) else elem.new
                r = row if isinstance(elem, ColRef) else "old" if isinstance(elem, OldRef) else "new"
                self.ctx_elements.setdefault(arr.ctx, set()).add((r, table, name))
            has, empty = ARRAY_HAS(a, v), ARRAY_EMPTY(a)
            # TRUE: an element equals the value.  FALSE: the array is empty, or the value is set, no
            # element equals it and none is NULL.  UNKNOWN otherwise (a NULL array, value or element)
            return (and_(not_(an), not_(vn), not_(empty), has),
                    and_(not_(an), or_(empty, and_(not_(vn), not_(has), not_(ARRAY_HAS_NULL(a))))))
        if isinstance(p, Has):  # D88: SQL `label = any(col)`, exact
            col, label = p.has
            v, n = self.term(col, row, table)
            elem = "enum" if self._type_of(col, table) == "enum[]" else "text"
            self.const_types.setdefault(label.const, set()).add(elem)
            name = col.col if isinstance(col, ColRef) else col.old if isinstance(col, OldRef) else col.new
            self.array_labels.setdefault((table, name), set()).add(label.const)
            has = ARRAY_HAS(v, IntVal(self.const_id(label.const)))
            return and_(not_(n), has), and_(not_(n), not_(has), not_(ARRAY_HAS_NULL(v)))
        if isinstance(p, Cmp):
            l, op, r = p.cmp
            l, r = self._fold_citext(l, r, table), self._fold_citext(r, l, table)
            l, r = self._scale_numeric(l, r, table), self._scale_numeric(r, l, table)
            self._note_const_types(l, r, table)
            (lv, ln), (rv, rn) = self.term(l, row, table), self.term(r, row, table)
            core = {"=": eq(lv, rv), "<>": not_(eq(lv, rv)), "<": lt(lv, rv), "<=": le(lv, rv),
                    ">": lt(rv, lv), ">=": le(rv, lv)}[op]
            ok = not_(or_(ln, rn))
            return and_(ok, core), and_(ok, not_(core))
        if isinstance(p, Member):
            m = p.member
            lv = levels(self.spec, m.relation)
            for t_, ty in ((m.key, None if lv[0].key is None else self.spec.tables[lv[0].table].columns[lv[0].key].type),
                           (m.value, value_type(self.spec, m.relation))):  # #101: an element's type
                if isinstance(t_, Const) and isinstance(t_.const, str):
                    self.const_types.setdefault(t_.const, set()).add(ty)
            kv, kn = (SET_KEY, FALSE) if m.key is None else self.term(m.key, row, table)
            if m.value is None:  # #101: the key has some value: the witness's
                vv, vn = self.some_witness(m.relation, kv), FALSE
                if (m.relation, kv) not in self.somes:
                    self.somes.append((m.relation, kv))
            else:
                vv, vn = self.term(m.value, row, table)
            ok = not_(or_(kn, vn))
            fact = self.chain_fact(m.relation, kv, vv)
            return and_(ok, fact), and_(ok, not_(fact))
        if isinstance(p, InGroup):
            return self._in_group(p, row, table)
        if isinstance(p, NowBetween):
            now = ctx_var(CONTEXT_NOW)
            parts = []
            if p.now_between.from_ is not None:
                fv, fn = self.term(p.now_between.from_, row, table)
                parts.append(or_(fn, le(fv, now)))
            if p.now_between.until is not None:
                uv, un = self.term(p.now_between.until, row, table)
                parts.append(or_(un, lt(now, uv)))
            t = and_(*parts)
            return t, not_(t)
        if isinstance(p, OpaqueRef):
            return self._opaque(p.opaque, row, table)
        raise TypeError(p)

    def some_witness(self, relation: str, kv: Term) -> Term:
        return some_fun(relation, self.rel_tags.get(base_name(self.spec, relation)))(kv)

    def chain_fact(self, relation: str, kv: Term, vv: Term, bound: bool = False) -> Term:
        """(kv, vv) ∈ relation, for non-NULL terms.  D56: from the value back to the base relation's
        value, one lookup per hop; #43, #33: a hop up a foreign key or through a membership table
        has no lookup back, so the chain up to the last such hop is its own relation symbol (`up_fun`)."""
        self.facts_seen.append((relation, kv, vv))
        lv = levels(self.spec, relation)
        node: Term = vv
        guards: list[Term] = []
        for i in range(len(lv) - 1, 0, -1):
            h = lv[i]
            if not is_lookup(self.spec, h):
                self.ups_used.add((relation, i))
                base = base_name(self.spec, relation)
                return and_(*guards, up_fun(up_name(self.spec, relation, i), self.rel_tags.get(base))(kv, node))
            self.hops_used.add((h.table, h.key, h.value, cond_tag(h.where)))
            guards.append(hop_exists_fun(h.table, h.value, cond_tag(h.where))(node))
            node = hop_key_fun(h.table, h.key, h.value)(node)
        base = base_name(self.spec, relation)
        if lv[0].up is not None:  # #101: the base values and every group above them, `obligations.above_axioms`
            self.rel(base)  # so that its stored rows are tied to it
            sym = up_name(self.spec, relation, 0)
            self.aboves_used.add((sym, base, lv[0].up))
            if not bound:  # `bound`: kv is a quantified variable (`obligations.up_row_axioms`)
                self.above_apps.append((sym, base, lv[0].up, kv, node))
                self.hierarchies_used.add(lv[0].up)  # its parent functions, tied to the stored rows
            return and_(*guards, up_fun(sym, self.rel_tags.get(base))(kv, node))
        return and_(*guards, self.rel(base)(kv, node))

    def _in_group(self, p: InGroup, row: str, table: str) -> tuple[Term, Term]:
        """key ∈ members(ancestor_i(value)) for some i ≤ max_depth, where ancestor_0 = value and
        ancestor_{i+1} = parent(ancestor_i) exists.  Unrolled to the declared depth (D5): with the
        depth CHECK no chain is longer, so the unrolling is exact (SEMANTICS §7)."""
        g = p.in_group
        h = self.spec.hierarchies[g.hierarchy]
        self.hierarchies_used.add(g.hierarchy)
        kv, kn = self.term(g.key, row, table)
        vv, vn = self.term(g.value, row, table)
        ok = not_(or_(kn, vn))
        rel = self.rel(h.members)
        tag = self.hier_tags.get(g.hierarchy)
        par, has = parent_fun(g.hierarchy, tag), has_parent_fun(g.hierarchy, tag)
        node: Term = vv
        chain: Term = TRUE
        alts = [and_(chain, rel(kv, node))]
        for _ in range(h.max_depth):
            chain = and_(chain, has(node))
            node = par(node)
            alts.append(and_(chain, rel(kv, node)))
        hit = or_(*alts)
        return and_(ok, hit), and_(ok, not_(hit))

    def _opaque(self, name: str, row: str, table: str) -> tuple[Term, Term]:
        o = self.spec.opaques[name]
        self.opaque_deps.add(name)
        if _UNKNOWN_OPAQUES.get() and o.means is None:  # #168: a block with a meaning is not unknown
            return FALSE, FALSE
        if name in _FREE_OPAQUES.get():
            k = next(_FREE_IDS)
            t, f = bool_var(f"opaque.{name}.T#{k}"), bool_var(f"opaque.{name}.F#{k}")
            self.side_conditions.append(not_(and_(t, f)))
            self.opaque_axioms.add(self.side_conditions[-1])
            return t, f
        args: list[Term] = []
        sorts: list[Sort] = []
        for c in o.columns:
            v, n = self._col(row, table, c)
            args.append(v)
            sorts.append(Sort.INT)
            if self.spec.tables[table].columns[c].nullable:
                args.append(n)
                sorts.append(Sort.BOOL)
        for c in o.context:
            args.append(ctx_var(c))
            sorts.append(Sort.INT)
            if (n := self.ctx_null(c)) is not FALSE:  # #75: the block sees whether it is set
                args.append(n)
                sorts.append(Sort.BOOL)
        for r in o.relations:  # the block reads this relation: its value depends on the state copy
            args.append(int_var(f"state.{r}" + (f"@{self.rel_tags[r]}" if r in self.rel_tags else "")))
            sorts.append(Sort.INT)
        # #160: a block for each table is one predicate per table (the arguments' sorts are its columns')
        sym = (name if o.table is not None else f"{name}%{table}") + (
            f"@{self.opaque_tags[name]}" if name in self.opaque_tags else "")
        tf = fun(f"opaque.{sym}.T", *sorts)
        ff = fun(f"opaque.{sym}.F", *sorts)
        t, f = tf(*args), ff(*args)
        self.side_conditions.append(not_(and_(t, f)))
        self.opaque_axioms.add(self.side_conditions[-1])
        if o.means is not None:  # #168: the declared meaning, tied to this application of the symbol
            mt, mf = self.tf(o.means, row, table)
            self.side_conditions.append(and_(iff(t, mt), iff(f, mf)))
            self.opaque_axioms.add(self.side_conditions[-1])
        return t, f

    def T(self, p: Pred, row: str, table: str) -> Term:
        return self.tf(p, row, table)[0]

    def F(self, p: Pred, row: str, table: str) -> Term:
        return self.tf(p, row, table)[1]
