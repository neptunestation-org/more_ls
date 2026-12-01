"""The concrete model: a Python interpreter of the spec semantics used as the oracle in
differential tests.  It must agree with SEMANTICS.md and therefore with the SMT encoding.

Values: Python ints, bools, strs (text/uuid), datetimes (timestamp), or None (NULL).
Predicates evaluate to True / False / None (UNKNOWN).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from mls.props.effective import (
    effective, inclusion_pred, row_constraints, simple_fks, transition_constraints,
)
from decimal import Decimal

from mls.spec.model import (
    CONTEXT_NOW, And, ColRef, ColumnRule, Const, CtxRef, Cmp, Has, InclusionRule, InGroup, IsNull, Length, Lit, Lower,
    Member, NewRef, Not, NowBetween, OldRef, OpaqueRef, Or, Pred, Spec,
)

Row = dict[str, Any]


class CIText(str):
    """#73: a citext value: equal to a string, and hashed, ignoring case (ASCII, as the checker
    admits only ASCII constants), as Postgres compares it."""

    def __eq__(self, other: object) -> bool:
        return isinstance(other, str) and self.lower() == other.lower()

    def __ne__(self, other: object) -> bool:
        return not self == other

    def __hash__(self) -> int:
        return hash(self.lower())
TV = bool | None

# #63: the one key of a set relation's facts (no key column), as in the encoding
SET_KEY = ("set relation",)


@dataclass
class Database:
    """Relation facts (name -> set of (key, value)) and table rows."""
    relations: dict[str, set[tuple[Any, Any]]]
    tables: dict[str, list[Row]] = field(default_factory=dict)
    opaque_eval: dict[str, Any] = field(default_factory=dict)  # name -> callable(row, ctx) -> TV
    spec: Spec | None = None  # needed by in_group (hierarchy structure) and composed relations

    def facts(self, name: str) -> set[tuple[Any, Any]]:
        """A base relation's facts, or a composed one's (D56, also a prefix `name/i`): the base
        facts followed through the hop tables' rows, as the nested subquery reads them."""
        if name in self.relations:
            return self.relations[name]
        from mls.spec.chain import base_name, levels

        pairs = self.relations[base_name(self.spec, name)]
        lv = levels(self.spec, name)
        if lv[0].up is not None:  # #101: and every group above the base relation's
            hier = self.spec.hierarchies[lv[0].up]
            parent = {r[hier.id]: r[hier.parent] for r in self.tables.get(hier.table, [])}
            todo, pairs = list(pairs), set(pairs)
            while todo:
                k, g = todo.pop()
                if parent.get(g) is not None and (k, parent[g]) not in pairs:
                    pairs.add((k, parent[g]))
                    todo.append((k, parent[g]))
        for h in lv[1:]:
            by_key: dict[Any, list[Any]] = {}
            for r in self.tables.get(h.table, []):
                if r[h.key] is not None and r[h.value] is not None \
                        and (h.where is None or holds(h.where, r, {CONTEXT_NOW: None}, self)):  # #101: no step
                    # #101: a hop to an array's elements steps to each non-NULL one
                    by_key.setdefault(r[h.key], []).extend(
                        [e for e in r[h.value] if e is not None] if h.elements else [r[h.value]])
            pairs = {(k, v) for k, t in pairs for v in by_key.get(t, ())}
        return pairs


def eval_term(t, row: Row, ctx: dict[str, Any], old: Row | None = None, new: Row | None = None):
    if isinstance(t, ColRef):
        return row[t.col]
    if isinstance(t, CtxRef):
        return ctx[t.ctx]
    if isinstance(t, Const):
        return t.const
    if isinstance(t, OldRef):
        return old[t.old]
    if isinstance(t, NewRef):
        return new[t.new]
    if isinstance(t, Length):  # #112: Postgres's char_length, NULL on NULL
        v = eval_term(t.char_length, row, ctx, old, new)
        return None if v is None else len(str(v))
    if isinstance(t, Lower):  # #135: Postgres's lower, NULL on NULL (the harness draws ASCII texts)
        v = eval_term(t.lower, row, ctx, old, new)
        return None if v is None else str(v).lower()
    raise TypeError(t)


def eval_pred(p: Pred, row: Row, ctx: dict[str, Any], db: Database,
              old: Row | None = None, new: Row | None = None) -> TV:
    def ev(q: Pred) -> TV:
        return eval_pred(q, row, ctx, db, old, new)

    def term(t):
        return eval_term(t, row, ctx, old, new)

    if isinstance(p, Lit):
        return p.lit
    if isinstance(p, And):
        vs = [ev(a) for a in p.and_]
        return False if False in vs else (None if None in vs else True)
    if isinstance(p, Or):
        vs = [ev(a) for a in p.or_]
        return True if True in vs else (None if None in vs else False)
    if isinstance(p, Not):
        v = ev(p.not_)
        return None if v is None else (not v)
    if isinstance(p, IsNull):
        return term(p.is_null) is None
    if isinstance(p, Has):  # D88: SQL `label = any(arr)`; #121: `col = any(@ctx)`, the same
        arr, label = term(p.has[0]), term(p.has[1])
        if arr is None:
            return None
        if label is None:  # a NULL value: no element can equal it, so FALSE only for an empty array
            return False if not arr else None
        if label in arr:
            return True
        return None if None in arr else False
    if isinstance(p, Cmp):
        l, op, r = p.cmp
        lv, rv = term(l), term(r)
        if lv is None or rv is None:
            return None
        if isinstance(lv, Decimal) or isinstance(rv, Decimal):  # #117: a numeric value, a constant's decimal
            lv, rv = (Decimal(str(x)) if not isinstance(x, bool) else x for x in (lv, rv))
        return {"=": lv == rv, "<>": lv != rv, "<": lv < rv, "<=": lv <= rv,
                ">": lv > rv, ">=": lv >= rv}[op]
    if isinstance(p, Member):
        k = SET_KEY if p.member.key is None else term(p.member.key)
        if p.member.value is None:  # #101: the key has some value
            return None if k is None else any(k0 == k for k0, _ in db.facts(p.member.relation))
        v = term(p.member.value)
        if k is None or v is None:
            return None
        return (k, v) in db.facts(p.member.relation)
    if isinstance(p, InGroup):
        k, v = term(p.in_group.key), term(p.in_group.value)
        if k is None or v is None:
            return None
        return in_group(db, p.in_group.hierarchy, k, v)
    if isinstance(p, NowBetween):
        now = ctx[CONTEXT_NOW]
        ok = True
        if p.now_between.from_ is not None:
            f = term(p.now_between.from_)
            ok = ok and (f is None or f <= now)
        if p.now_between.until is not None:
            u = term(p.now_between.until)
            ok = ok and (u is None or now < u)
        return ok
    if isinstance(p, OpaqueRef):
        return db.opaque_eval[p.opaque](row, ctx)
    raise TypeError(p)


def in_group(db: Database, hierarchy: str, key: Any, value: Any) -> bool:
    """Walk up from `value` through existing nodes, at most max_depth steps: the compiled
    recursive CTE starts at the user's groups and descends, which reaches `value` iff one of its
    ancestors-or-self (all existing rows) is a group of the user."""
    h = db.spec.hierarchies[hierarchy]
    parent = {r[h.id]: r[h.parent] for r in db.tables.get(h.table, [])}
    rel = db.relations[h.members]
    node = value
    for _ in range(h.max_depth + 1):
        if node not in parent:
            return False
        if (key, node) in rel:
            return True
        node = parent[node]
        if node is None:
            return False
    return False


def holds(p: Pred, row: Row, ctx: dict[str, Any], db: Database, old: Row | None = None,
          new: Row | None = None) -> bool:
    """Admission rule: a predicate admits iff it is TRUE (SEMANTICS §1)."""
    return eval_pred(p, row, ctx, db, old, new) is True


# ----------------------------------------------------------------------------- statement outcomes
# Outcomes: "filtered" (row not targeted / not visible), "ok", "error".

class Oracle:
    def __init__(self, spec: Spec):
        self.spec = spec

    def _granted(self, role: str, table: str, cmd: str, cols: list[str] | None = None) -> bool:
        from mls.compile.column import privileges
        privs = privileges(self.spec)
        g = privs.get((role, table), {})
        allowed = g.get(cmd)
        if allowed is None:
            return False
        if allowed == "*":
            return True
        return all(c in allowed for c in (cols or []))

    # --- the templates' own guards (hierarchy depth trigger, FKs, cardinality trigger)
    def normalize(self, table: str, row: Row, db: Database) -> Row | None:
        """What the BEFORE triggers make of a new row: the hierarchy depth is recomputed from the
        parent (None if the parent does not exist: the trigger raises)."""
        row = dict(row)
        for h in self.spec.hierarchies.values():
            if h.table != table:
                continue
            if row[h.parent] is None:
                row[h.depth] = 0
            else:
                parent = next((r for r in db.tables.get(h.table, []) if r[h.id] == row[h.parent]), None)
                if parent is None:
                    return None
                row[h.depth] = parent[h.depth] + 1
        return row

    def fk_exists(self, table: str, row: Row, db: Database) -> bool:
        for fk in simple_fks(self.spec):
            if fk.table != table or row[fk.column] is None:
                continue
            if not any(r[fk.parent_column] == row[fk.column] for r in db.tables.get(fk.parent, [])):
                return False
        return True

    def _counted(self, c, row: Row, db: Database) -> bool:
        """#61: the cardinality rule counts the row (its group is set and its condition TRUE)."""
        return row[c.group] is not None and (c.where is None or holds(c.where, row, {CONTEXT_NOW: None}, db))

    def cardinality_ok(self, table: str, new: Row, db: Database, old: Row | None = None) -> bool:
        for c in self.spec.cardinalities():
            if c.table != table or c.max is None or not self._counted(c, new, db):
                continue
            if old is not None and old[c.group] == new[c.group] and self._counted(c, old, db):
                continue
            n = sum(1 for r in db.tables.get(table, [])
                    if r is not old and r[c.group] == new[c.group] and self._counted(c, r, db))
            if n + 1 > c.max:
                return False
        return True

    def minimum_ok(self, table: str, old: Row, new: Row | None, db: Database) -> bool:
        """#61: the min trigger, at commit (the harness sets constraints immediate after each
        statement): a row that counted and no longer does in its group leaves at least `min`
        counted rows there, unless the parent row is gone."""
        for c in self.spec.cardinalities():
            if c.table != table or c.min is None or not self._counted(c, old, db):
                continue
            if new is not None and new[c.group] == old[c.group] and self._counted(c, new, db):
                continue
            pk = self.spec.tables[c.parent].primary_key[0]
            if not any(p[pk] == old[c.group] for p in db.tables.get(c.parent, [])):
                continue
            n = sum(1 for r in db.tables.get(table, [])
                    if r is not old and r[c.group] == old[c.group] and self._counted(c, r, db))
            if new is not None and new[c.group] == old[c.group] and self._counted(c, new, db):
                n += 1
            if n < c.min:
                return False
        return True

    def stored_ok(self, table: str, row: Row, db: Database) -> Row | None:
        """The row as stored if the owner inserted it (constraints and template guards), else None."""
        row = self.normalize(table, row, db)
        if row is None or not self.fk_exists(table, row, db):
            return None
        if not holds(row_constraints(self.spec, table, at_commit=True), row, {CONTEXT_NOW: None}, db):
            return None
        if not self.cardinality_ok(table, row, db) or self._unique_violation(table, row, db):
            return None
        return row

    def visible(self, role: str, row: Row, ctx: dict, db: Database, table: str) -> bool:
        """SELECT: the row is visible iff SELECT-USING is TRUE (privileges are checked per
        statement by select_outcome)."""
        return holds(effective(self.spec, table, role, "select", "using"), row, ctx, db)

    def select_outcome(self, role: str, table: str, cols: list[str]) -> str:
        return "ok" if self._granted(role, table, "select", cols) else "error"

    def _unique_violation(self, table: str, new: Row, db: Database, old: Row | None = None) -> bool:
        """PK / UNIQUE: no other stored row has the same key (NULLs never collide)."""
        t = self.spec.tables[table]
        keysets = ([t.primary_key] if t.primary_key else []) + list(t.unique)
        for ks in keysets:
            key = tuple(new[c] for c in ks)
            if any(v is None for v in key):
                continue
            for r in db.tables.get(table, []):
                if r is old:
                    continue
                if tuple(r[c] for c in ks) == key:
                    return True
        return False

    def insert(self, role: str, table: str, new: Row, ctx: dict, db: Database,
               insert_cols: list[str] | None = None) -> str:
        if not self._granted(role, table, "insert", insert_cols if insert_cols is not None else list(new)):
            return "error"
        if any(new[c] is None and not col.nullable for c, col in self.spec.tables[table].columns.items()):
            return "error"
        new = self.normalize(table, new, db)
        if new is None:
            return "error"
        if not holds(effective(self.spec, table, role, "insert", "check"), new, ctx, db):
            return "error"
        if not holds(row_constraints(self.spec, table, at_commit=True), new, ctx, db):
            return "error"
        if not self.fk_exists(table, new, db) or not self.cardinality_ok(table, new, db):
            return "error"
        if self._unique_violation(table, new, db):
            return "error"
        return "ok"

    def update(self, role: str, table: str, old: Row, new: Row, ctx: dict, db: Database,
               set_cols: list[str], where_cols: list[str]) -> str:
        """UPDATE ... SET set_cols WHERE <where_cols = ...>.  SEMANTICS §5."""
        reads_columns = bool(where_cols)
        if not self._granted(role, table, "update", set_cols):
            return "error"
        if reads_columns and not self._granted(role, table, "select", where_cols):
            return "error"
        sel = effective(self.spec, table, role, "select", "using")
        if not holds(effective(self.spec, table, role, "update", "using"), old, ctx, db):
            return "filtered"
        if reads_columns and not holds(sel, old, ctx, db):
            return "filtered"
        new = self.normalize(table, new, db)
        if new is None:
            return "error"
        if not holds(effective(self.spec, table, role, "update", "check"), new, ctx, db):
            return "error"
        if reads_columns and not holds(sel, new, ctx, db):
            return "error"
        if any(new[c] is None and not col.nullable for c, col in self.spec.tables[table].columns.items()):
            return "error"
        if not holds(row_constraints(self.spec, table, at_commit=True), new, ctx, db):
            return "error"
        if not holds(transition_constraints(self.spec, table), new, ctx, db, old=old, new=new):
            return "error"
        if not self.guards_ok(role, table, old, new, ctx, db):
            return "error"
        if not self.fk_exists(table, new, db) or not self.cardinality_ok(table, new, db, old):
            return "error"
        if self._unique_violation(table, new, db, old):
            return "error"
        if self._fk_restrict_violation(table, old, new, db):
            return "error"
        if not self.minimum_ok(table, old, new, db):
            return "error"
        return "ok"

    def guards_ok(self, role: str, table: str, old: Row, new: Row, ctx: dict, db: Database) -> bool:
        """The column guards' triggers (#50): an update by the guard's role of a row its condition
        is TRUE of changes no column outside the guard's list (a hierarchy's depth aside)."""
        depth = {h.depth for h in self.spec.hierarchies.values() if h.table == table}
        for g in self.spec.column_guards():
            if g.table != table or g.role != role or not holds(g.when, old, ctx, db):
                continue
            if any(new[c] != old[c] for c in self.spec.tables[table].columns
                   if c not in g.columns and c not in depth):
                return False
        return True

    def delete(self, role: str, table: str, old: Row, ctx: dict, db: Database,
               where_cols: list[str]) -> str:
        reads_columns = bool(where_cols)
        if not self._granted(role, table, "delete"):
            return "error"
        if reads_columns and not self._granted(role, table, "select", where_cols):
            return "error"
        if not holds(effective(self.spec, table, role, "delete", "using"), old, ctx, db):
            return "filtered"
        if reads_columns and not holds(effective(self.spec, table, role, "select", "using"), old, ctx, db):
            return "filtered"
        if self._fk_restrict_violation(table, old, None, db) or not self._set_null_ok(table, old, ctx, db):
            return "error"
        if not self.minimum_ok(table, old, None, db):
            return "error"
        return "ok"

    def _set_null_ok(self, table: str, old: Row, ctx: dict, db: Database) -> bool:
        """#62: a set_null inclusion's key updates each row that refers to the deleted row to NULL
        in its first column, as the table owner: no policy or column guard, but the checks and the
        transition triggers run, and one that refuses fails the delete."""
        for inc in self.spec.inclusions():
            rel = self.spec.relations[inc.relation]
            if inc.on_delete != "set_null" or rel.table != table:
                continue
            pair = (old[rel.key], old[rel.value])
            if None in pair:
                continue
            for r in db.tables.get(inc.table, []):
                if (r[inc.columns[0]], r[inc.columns[1]]) != pair:
                    continue
                new = {**r, inc.columns[0]: None}
                if not holds(row_constraints(self.spec, inc.table, at_commit=True), new, ctx, db) \
                        or not holds(transition_constraints(self.spec, inc.table), new, ctx, db, old=r, new=new):
                    return False
        return True

    def _fk_restrict_violation(self, table: str, old: Row, new: Row | None, db: Database) -> bool:
        """ON DELETE/UPDATE RESTRICT: removing a referenced (key, value) pair of a relation
        backed by `table`, or a referenced single-column key, errors if any row references it
        (#54: for a relation with a condition, also an update that makes the condition not TRUE).  A
        cascade inclusion's referencing rows are deleted with the row instead (#60), so only its
        update side refuses."""
        for fk in simple_fks(self.spec):
            if fk.parent != table:
                continue
            key = old[fk.parent_column]
            if new is not None and new[fk.parent_column] == key:
                continue
            if any(r is not old and r[fk.column] == key for r in db.tables.get(fk.table, [])):
                return True
        for rname, rel in self.spec.base_relations().items():
            if rel.table != table or rel.key is None:
                continue
            pair = (old[rel.key], old[rel.value])
            if rel.where is not None:  # #54: the pair leaves only if the old row held it, TRUE condition
                if None in pair or not holds(rel.where, old, {CONTEXT_NOW: None}, db):
                    continue
                if new is not None and (new[rel.key], new[rel.value]) == pair \
                        and holds(rel.where, new, {CONTEXT_NOW: None}, db):
                    continue
            elif new is not None and (new[rel.key], new[rel.value]) == pair:
                continue
            for inc in self.spec.inclusions():
                if inc.relation != rname or (new is None and inc.on_delete != "restrict"):
                    continue
                for r in db.tables.get(inc.table, []):
                    if r is old:
                        continue
                    if (r[inc.columns[0]], r[inc.columns[1]]) == pair:
                        return True
        return False
