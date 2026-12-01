"""Differential test harness: deploy compiled DDL to a real Postgres, load generated data, run
SELECT / INSERT / UPDATE / DELETE statements as app roles under generated contexts, and compare
the three-way outcomes (filtered / ok / error) with the concrete model (pg/model.py).

The database state is restored after every statement (savepoints), so the oracle evaluates every
statement against the same loaded dataset.
"""
from __future__ import annotations

import datetime as dt
import re
from decimal import Decimal
import random
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

import psycopg
from psycopg import sql as psql

from mls.compile.column import privileges
from mls.compile.plan import Script
from mls.identity import Adapter, get_adapter
from mls.pg.model import SET_KEY, Database, Oracle, Row, eval_pred, holds
from mls.props.effective import members_in, simple_fks
from mls.spec.chain import levels
from mls.spec.model import ARRAY_TYPES, CONTEXT_NOW, INT_RANGE, ColRef, Spec

Outcome = str  # "filtered" | "ok" | "error"
EXPECTED_SQLSTATES = ("23", "42501", "22")  # integrity, RLS/privilege, data exceptions


@dataclass
class Dataset:
    tables: dict[str, list[Row]]
    users: list[Any]
    now: dt.datetime

    def database(self, spec: Spec) -> Database:
        rels = {}  # composed relations (D56) are read through Database.facts
        bare = Database({})
        for name, rel in spec.base_relations().items():
            rows = self.tables.get(rel.table, [])
            if rel.where is not None:  # D61: the rows where the condition is TRUE (#132: at this time)
                rows = [r for r in rows if eval_pred(rel.where, r, {CONTEXT_NOW: self.now}, bare) is True]
            # #49: a row with NULL in the key or the value is no pair
            if rel.key is None:  # #63: a set's facts have the one key SET_KEY
                rels[name] = {(SET_KEY, r[rel.value]) for r in rows if r[rel.value] is not None}
                continue
            rels[name] = {(r[rel.key], r[rel.value]) for r in rows
                          if r[rel.key] is not None and r[rel.value] is not None}
        return Database(rels, {t: list(rows) for t, rows in self.tables.items()}, spec=spec)


@dataclass
class Mismatch:
    op: str
    table: str
    role: str
    ctx: dict
    detail: dict
    pg: Any
    model: Any

    def __str__(self) -> str:
        return (f"{self.op} {self.table} as {self.role} ctx={self.ctx} {self.detail}: "
                f"pg={self.pg} model={self.model}")


@dataclass
class DiffResult:
    statements: int = 0
    outcomes: dict[str, int] = field(default_factory=lambda: {"filtered": 0, "ok": 0, "error": 0})
    mismatches: list[Mismatch] = field(default_factory=list)
    visible_rows: int = 0  # rows returned by SELECTs (a run where nothing is visible proves little)
    foreign: int = 0  # statements only a foreign key the spec does not declare rejected (not compared)

    @property
    def ok(self) -> bool:
        return not self.mismatches

    def summary(self) -> str:
        return (f"{self.statements} statements, outcomes {self.outcomes}, {self.visible_rows} rows "
                f"visible, {len(self.mismatches)} mismatches"
                + (f", {self.foreign} rejected by a foreign key" if self.foreign else ""))


# ----------------------------------------------------------------------------- value generation
class Chooser:
    """What the generators need from a source of randomness (random.Random satisfies it).
    Tests let hypothesis choose the seed and the shape (row count, NULL rate) and shrink those."""

    def random(self) -> float: ...
    def choice(self, seq): ...


class ValueGen:
    """Random values per column type from small pools so that collisions (and NULLs) are frequent."""

    def __init__(self, spec: Spec, adapter: Adapter, rnd: Chooser, n_users: int = 6,
                 n_ints: int = 5, now: dt.datetime | None = None, null_p: float = 0.3,
                 foreign: Sequence[dict[str, str]] = ()):
        self.spec = spec
        self.foreign = list(foreign)  # the schema's own FKs (pg/catalog.py:foreign_keys)
        self.rnd = rnd
        self.users = adapter.harness_user_values(n_users)
        # #101: a caller in no row, when a policy asks whether the caller has some value (every
        # user of the pool soon has one, so "has some" would hold for every caller drawn)
        self.outsider = adapter.harness_user_values(n_users + 1)[n_users] if _asks_for_some(spec) else None
        self.ints = list(range(-1, n_ints))
        # bigint (D53): the int values, so that int and bigint columns meet, and values beyond 2³¹
        self.bigints = self.ints + [2**31, 2**40 + 1]
        self.ids = list(range(0, 40))  # single-column int primary keys (trees and parents need many rows)
        self.bigids = self.ids[:-2] + [2**31 + 1, 2**40 + 2]
        # #101: and the constants a policy's memberships test, so that `R(@uid, 'c')` can hold
        self.texts = ["a", "b", "c", *sorted({str(m.value.const) for m in _caller_members(spec)
                                               if m.value is not None and isinstance(m.value.const, str)} - {"a", "b", "c"})]
        # #117: per scale of a numeric column, a few values and one step either side of every number a
        # rule compares with, so that a constant read at another scale shows
        consts = numeric_constants(spec)
        self.numerics = {}
        for s in {c.scale for t in spec.tables.values() for c in t.columns.values() if c.type == "numeric"}:
            step = Decimal(1).scaleb(-s)
            pool = {Decimal(x) for x in (-1, 0, 1, 2)} | {c + d for c in consts for d in (-step, 0, step)}
            self.numerics[s] = sorted(v.quantize(step) for v in pool)
        # #120: the constants a text context value is compared with (`@app_role = 'admin'`): a caller
        # holds one of them or another string, and columns may hold them too
        self.ctx_texts = sorted(ctx_text_constants(spec))
        self.texts += sorted(set(self.ctx_texts) - set(self.texts))
        # #112: texts one short of, at and one past every length a rule compares with
        self.texts += sorted({"x" * k for n in length_constants(spec) for k in (n - 1, n, n + 1) if k >= 0}
                             - set(self.texts), key=len)
        # #135: every constant a lower(c) is compared with, as written and in two other cases
        self.texts += sorted({v for c in lower_constants(spec) for v in (c, c.upper(), c.capitalize())}
                             - set(self.texts))
        self.now = now or dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        self.null_p = null_p
        self.facts: dict[str, list[tuple[Any, Any]]] = {}  # relation -> known pairs (FK-aware rows)
        self.rows: dict[str, list[Row]] = {}                  # table -> rows generated so far
        self.user_cols = user_columns(spec, adapter)
        # #101: the key columns of the relations a policy asks about the caller alone (`R(@uid, _)`,
        # `not R(@uid, 'c')`) draw from half the pool, so that some callers have no pair
        self.sparse = {(lv.table, lv.key) for m in _caller_members(spec)
                       for lv in levels(spec, m.relation)[:1]} & self.user_cols
        self.user_ctx = adapter.user_context_name()
        self.chained = chained_columns(spec)
        # #134: a check's membership keyed by a column (`collab_assignment(collab_id, assignment_id)`):
        # most written rows take a pair of the relation's table, so that the test can hold
        self.col_keyed: dict[str, list[tuple[str, str, str, str, str]]] = {}
        for pol in spec.policies():
            for m in members_in(pol.check, []) if pol.check is not None else []:
                lv = levels(spec, m.relation)
                if isinstance(m.key, ColRef) and isinstance(m.value, ColRef) and len(lv) == 1:
                    self.col_keyed.setdefault(pol.table, []).append(
                        (m.key.col, m.value.col, lv[0].table, lv[0].key, lv[0].value))
        self.array_labels = sorted(array_labels(spec))
        self.citexts = sorted({v for c in string_constants(spec) if c.isascii() for v in (c, c.lower(), c.upper())})

    def value(self, type_: str, nullable: bool, null_p: float | None = None, enum: str | None = None,
              scale: int | None = None) -> Any:
        if nullable and self.rnd.random() < (self.null_p if null_p is None else null_p):
            return None
        if type_ == "int":
            return self.rnd.choice(self.ints)
        if type_ == "bigint":
            return self.rnd.choice(self.bigints)
        if type_ == "uuid":
            return self.rnd.choice(self.users)
        if type_ == "text":
            return self.rnd.choice(self.texts)
        if type_ == "citext":  # #73: the spec's constants in several cases, so that case folding shows
            from mls.pg.model import CIText

            return CIText(self.rnd.choice([*self.citexts, *self.texts[:1]]))
        if type_ == "bool":
            return self.rnd.random() < 0.5
        if type_ == "timestamp":
            return self.now + dt.timedelta(days=self.rnd.choice([-3, -2, -1, 1, 2, 3]))
        if type_ == "numeric":  # #117: drawn at the column's scale (`value_of` passes it)
            return self.rnd.choice(self.numerics.get(scale, [Decimal(0)]))
        if type_ == "date":  # #116: a few days, so that two columns are equal, before or after
            return dt.date(2026, 1, 1) + dt.timedelta(days=self.rnd.choice([0, 1, 2]))
        if type_ == "time":
            return dt.time(self.rnd.choice([8, 9, 10]), self.rnd.choice([0, 30]))
        if type_ == "enum":  # D59: the type's labels, every one of them
            return self.rnd.choice(self.spec.enums[enum])
        if type_ in ("text[]", "enum[]"):  # D88: up to three elements, the tested labels, NULL among them
            pool = self.spec.enums[enum] if type_ == "enum[]" else [*self.array_labels, *self.texts[:1]]
            return [self.rnd.choice([*pool, None]) for _ in range(self.rnd.choice([0, 1, 1, 2, 2, 3]))]
        raise ValueError(type_)

    def half_user(self, nullable: bool) -> Any:
        if nullable and self.rnd.random() < self.null_p:
            return None
        return self.rnd.choice(self.users[:max(1, len(self.users) // 2)])

    def row(self, table: str) -> Row:
        t = self.spec.tables[table]
        r = {c: (self.half_user(col.nullable) if (table, c) in self.sparse
                 else self.value("uuid", col.nullable) if (table, c) in self.user_cols
                 else self.value(col.type, col.nullable, enum=col.enum, scale=col.scale)) for c, col in t.columns.items()}
        if t.primary_key and len(t.primary_key) == 1 and t.columns[t.primary_key[0]].type in INT_RANGE:
            pk = t.primary_key[0]
            r[pk] = self.rnd.choice(self.ids if t.columns[pk].type == "int" else self.bigids)
        # most rows reference an existing relation pair, so FK-constrained tables fill up
        for inc in self.spec.inclusions():
            pairs = self.facts.get(inc.relation)
            if inc.table == table and pairs and self.rnd.random() < 0.7:
                k, v = self.rnd.choice(pairs)
                r[inc.columns[0]], r[inc.columns[1]] = k, v
        for kc, vc, rt, rk, rv in self.col_keyed.get(table, []):
            pairs = [(x[rk], x[rv]) for x in self.rows.get(rt, []) if x[rk] is not None and x[rv] is not None]
            if pairs and self.rnd.random() < 0.7:
                r[kc], r[vc] = self.rnd.choice(pairs)
        # D56: a hop row's key and a composed membership's value column mostly name a value of the
        # level before, so that chains actually connect
        for col, (src_table, src_col) in self.chained.get(table, {}).items():
            # #101: after a hop to an array's elements, the elements (none of a NULL array)
            elements = self.spec.tables[src_table].columns[src_col].type in ARRAY_TYPES
            pool = [e for x in self.rows.get(src_table, [])
                    for e in ([y for y in x[src_col] or [] if y is not None] if elements else [x[src_col]])]
            if pool and self.rnd.random() < 0.8:
                r[col] = self.rnd.choice(pool)
        crowded = {c.group for c in self.spec.cardinalities() if c.table == table}
        for fk in simple_fks(self.spec):  # ... and an existing parent row (or NULL / none when allowed)
            if fk.table != table:
                continue
            parents = self.rows.get(fk.parent, [])
            if parents and self.rnd.random() < 0.85:
                # counted groups crowd into a few parents so cardinality limits are actually reached
                pool = self.crowd(table, fk.column, fk.parent, parents) \
                    if fk.column in crowded and self.rnd.random() < 0.6 else parents
                r[fk.column] = self.rnd.choice(pool)[fk.parent_column]
        for fk in self.foreign:  # the schema's own keys: an existing parent value, kept when it is one
            col = t.columns.get(fk["column"]) if fk["table"] == table else None
            if col is None or fk["parent"] not in self.spec.tables:
                continue
            pool = [x[fk["parent_column"]] for x in self.rows.get(fk["parent"], [])]
            if r[fk["column"]] is not None and r[fk["column"]] not in pool:
                r[fk["column"]] = self.rnd.choice(pool) if pool else (None if col.nullable else r[fk["column"]])
        for col in self.chained.get(table, {}):  # #101: a nullable hop key is sometimes NULL (no step)
            if t.columns[col].nullable and self.rnd.random() < 0.15:
                r[col] = None
        for h in self.spec.hierarchies.values():  # roots are rarer than children: deeper trees
            if h.table == table and r[h.parent] is not None and self.rnd.random() < 0.15:
                r[h.parent] = None
        for c, col in t.columns.items():  # a bigint value copied into an int column (D53 lets them meet)
            if col.type == "int" and isinstance(r[c], int) and not INT_RANGE["int"][0] <= r[c] <= INT_RANGE["int"][1]:
                r[c] = self.value("int", False)
        return r

    def crowd(self, table: str, column: str, parent: str, parents: list[Row]) -> list[Row]:
        """The few parents counted rows crowd into: the first two; or (#127) when a limit on
        `column` counts by a set of the parent's rows, the first parent in the set and the first
        outside it, so that both an exemption and its absence meet a crowded parent."""
        from mls.spec.model import Relation
        from mls.spec.recursion import members

        for c in self.spec.cardinalities():
            if c.table != table or c.group != column:
                continue
            for m in members(c.where, []):
                rel = self.spec.relations.get(m.relation)
                if isinstance(rel, Relation) and rel.table == parent and rel.where is not None:
                    inside = [p for p in parents if holds(rel.where, p, {CONTEXT_NOW: self.now}, Database({}))]
                    outside = [p for p in parents if p not in inside]
                    return inside[:1] + outside[:1] or parents[:2]
        return parents[:2]

    def context(self, role: str) -> dict[str, Any]:
        ctx: dict[str, Any] = {CONTEXT_NOW: self.now}
        for name, cv in self.spec.identity.context.items():
            a = cv.availability(role)
            if a == "unset":
                ctx[name] = None  # #98: the role's sessions never have it (Supabase's anon key has no claims)
            elif a == "optional" and self.rnd.random() < 0.25:
                ctx[name] = None  # #75: a caller who lacks it (a signed-out visitor)
            elif cv.array:  # #121: up to three elements of the pool the columns draw from, NULL among them
                if cv.type == "text" and self.ctx_texts:  # #123: and the constants the rules test it with
                    pool = [*self.ctx_texts, self.texts[0]]
                    ctx[name] = [None if self.rnd.random() < 0.15 else self.rnd.choice(pool)
                                 for _ in range(self.rnd.choice([0, 1, 1, 2, 2, 3]))]
                else:
                    ctx[name] = [self.value(cv.type, True, null_p=0.15)
                                 for _ in range(self.rnd.choice([0, 1, 1, 2, 2, 3]))]
            elif name == self.user_ctx:
                ctx[name] = self.outsider if self.outsider is not None and self.rnd.random() < 0.3 \
                    else self.rnd.choice(self.users)
            elif cv.type == "text" and self.ctx_texts:
                ctx[name] = self.rnd.choice([*self.ctx_texts, self.texts[0]])  # #120
            else:
                ctx[name] = self.value(cv.type, False, enum=cv.enum)  # #89: an enum value draws a label
        return ctx


def _caller_members(spec: Spec) -> list:
    """#101: the memberships of the policies that read no column of the row (value `_` or a constant)
    and are keyed by the caller."""
    from mls.props.effective import members_in
    from mls.spec.model import Const, CtxRef

    return [m for p in spec.policies() for e in (p.using, p.check) for m in members_in(e, [])
            if isinstance(m.key, CtxRef) and (m.value is None or isinstance(m.value, Const))]


def _asks_for_some(spec: Spec) -> bool:
    from mls.props.effective import members_in

    return any(m.value is None for p in spec.policies() for e in (p.using, p.check) for m in members_in(e, []))


def default_sql(spec: Spec, col) -> str:
    """#76: a declared default as the harness's stand-in table has it."""
    from mls.compile.sql import const_sql
    from mls.identity import get_adapter
    from mls.spec.model import CONTEXT_NOW

    d = col.default
    if d == "fresh":
        return {"uuid": "gen_random_uuid()", "text": "md5(random()::text)"}.get(
            col.type, f"(floor(random() * 1000000000))::{'bigint' if col.type == 'bigint' else 'integer'}")
    if hasattr(d, "ctx"):
        if d.ctx == CONTEXT_NOW:
            return "now()"
        sql = get_adapter(spec).ctx_sql(d.ctx)  # `(select <expr>)`; a default takes no subquery
        assert sql.startswith("(select ") and sql.endswith(")"), sql
        return f"({sql[len('(select '):-1]})"
    return const_sql(d.const, col.type)


def default_value(spec: Spec, col, ctx: dict) -> Any:
    """#76: the value the oracle takes for a column an insert leaves out: its default, or NULL."""
    import uuid as _uuid

    d = col.default
    if d is None:
        return None
    if d == "fresh":
        return str(_uuid.uuid4()) if col.type == "uuid" else (_uuid.uuid4().hex if col.type == "text"
                                                             else _uuid.uuid4().int % 1_000_000_000)
    if hasattr(d, "ctx"):
        return ctx.get(d.ctx)
    return Decimal(str(d.const)) if col.type == "numeric" else d.const


def string_constants(spec: Spec) -> set[str]:
    """Every text constant a rule or property compares with (#73: what citext values are drawn from)."""
    from pydantic import BaseModel

    from mls.spec.model import Const

    found: set[str] = set()

    def walk(x: Any) -> None:
        if isinstance(x, Const) and isinstance(x.const, str) and not isinstance(x.const, bool):
            found.add(x.const)
        elif isinstance(x, BaseModel):
            for f in type(x).model_fields:
                walk(getattr(x, f))
        elif isinstance(x, (list, tuple)):
            for v in x:
                walk(v)

    walk(spec.rules)
    walk(spec.properties)
    return found


def ctx_text_constants(spec: Spec) -> set[str]:
    """The strings a rule or property compares a text context value with (#120)."""
    from pydantic import BaseModel

    from mls.spec.model import Cmp, Const, CtxRef, Has

    text_ctx = {n for n, cv in spec.identity.context.items() if cv.type == "text"}
    found: set[str] = set()

    def walk(x: Any) -> None:
        if isinstance(x, Cmp):
            l, _, r = x.cmp
            for a, b in ((l, r), (r, l)):
                if isinstance(a, CtxRef) and a.ctx in text_ctx and isinstance(b, Const) and isinstance(b.const, str):
                    found.add(b.const)
        elif isinstance(x, Has) and isinstance(x.has[0], CtxRef) and x.has[0].ctx in text_ctx \
                and isinstance(x.has[1], Const) and isinstance(x.has[1].const, str):
            found.add(x.has[1].const)  # #123: `'admin' = any(@roles)`
        elif isinstance(x, BaseModel):
            for f in type(x).model_fields:
                walk(getattr(x, f))
        elif isinstance(x, (list, tuple)):
            for v in x:
                walk(v)

    walk(spec.rules)
    walk(spec.properties)
    return found


def numeric_constants(spec: Spec) -> set[Decimal]:
    """The numbers a rule or property compares a column with (#117: what numeric values are drawn around)."""
    from pydantic import BaseModel

    from mls.spec.model import Cmp, ColRef, Const

    found: set[Decimal] = set()

    def walk(x: Any) -> None:
        if isinstance(x, Cmp):
            l, _, r = x.cmp
            for a, b in ((l, r), (r, l)):
                if isinstance(a, ColRef) and isinstance(b, Const) and not isinstance(b.const, bool) \
                        and re.fullmatch(r"-?\d+(\.\d+)?", str(b.const)):
                    found.add(Decimal(str(b.const)))
        elif isinstance(x, BaseModel):
            for f in type(x).model_fields:
                walk(getattr(x, f))
        elif isinstance(x, (list, tuple)):
            for v in x:
                walk(v)

    walk(spec.rules)
    walk(spec.properties)
    return found


def lower_constants(spec: Spec) -> set[str]:
    """The text constants a rule, relation or property compares a `lower(c)` with (#135)."""
    from pydantic import BaseModel

    from mls.spec.model import Cmp, Const, Lower

    found: set[str] = set()

    def walk(x: Any) -> None:
        if isinstance(x, Cmp):
            l, _, r = x.cmp
            for a, b in ((l, r), (r, l)):
                if isinstance(a, Lower) and isinstance(b, Const) and isinstance(b.const, str):
                    found.add(b.const)
        elif isinstance(x, BaseModel):
            for f in type(x).model_fields:
                walk(getattr(x, f))
        elif isinstance(x, (list, tuple)):
            for v in x:
                walk(v)
        elif isinstance(x, dict):
            for v in x.values():
                walk(v)

    walk(spec.rules)
    walk(spec.relations)
    walk(spec.properties)
    return found


def length_constants(spec: Spec) -> set[int]:
    """The integers a rule or property compares a `char_length` with (#112)."""
    from pydantic import BaseModel

    from mls.spec.model import Cmp, Const, Length

    found: set[int] = set()

    def walk(x: Any) -> None:
        if isinstance(x, Cmp):
            l, _, r = x.cmp
            for a, b in ((l, r), (r, l)):
                if isinstance(a, Length) and isinstance(b, Const) and isinstance(b.const, int) \
                        and not isinstance(b.const, bool):
                    found.add(b.const)
        elif isinstance(x, BaseModel):
            for f in type(x).model_fields:
                walk(getattr(x, f))
        elif isinstance(x, (list, tuple)):
            for v in x:
                walk(v)

    walk(spec.rules)
    walk(spec.properties)
    return found


def array_labels(spec: Spec) -> set[str]:
    """The labels the spec tests array columns for (D88): what generated arrays hold."""
    from pydantic import BaseModel

    from mls.spec.model import Const, Has

    found: set[str] = set()

    def walk(x: Any) -> None:
        if isinstance(x, Has) and isinstance(x.has[1], Const) and isinstance(x.has[1].const, str):
            found.add(x.has[1].const)
        elif isinstance(x, BaseModel):
            for f in type(x).model_fields:
                walk(getattr(x, f))
        elif isinstance(x, (list, tuple)):
            for v in x:
                walk(v)
        elif isinstance(x, dict):
            for v in x.values():
                walk(v)
    walk(spec)
    return found


def user_columns(spec: Spec, adapter: Adapter) -> set[tuple[str, str]]:
    """Columns that hold user identities: relation keys (and the columns inclusions map onto
    them) and columns compared with the user context value.  They draw from the adapter's user
    pool so that memberships actually match the session user."""
    from mls.props.effective import members_in
    from mls.spec.model import And, ColRef, Cmp, CtxRef, Not, Or, Pred

    user_ctx = adapter.user_context_name()
    out: set[tuple[str, str]] = set()
    rel_keys: set[str] = set()

    def cmps(p: Pred | None, acc: list[Cmp]) -> list[Cmp]:
        if isinstance(p, Cmp):
            acc.append(p)
        elif isinstance(p, And):
            for a in p.and_:
                cmps(a, acc)
        elif isinstance(p, Or):
            for a in p.or_:
                cmps(a, acc)
        elif isinstance(p, Not):
            cmps(p.not_, acc)
        return acc

    from mls.props.effective import in_groups_in

    for pol, _, ptable, exprs in spec.caller_reads():
        for e in exprs:
            for m in members_in(e, []):
                if isinstance(m.key, CtxRef) and m.key.ctx == user_ctx:
                    rel_keys.add(m.relation)
            for g in in_groups_in(e, []):
                if isinstance(g.key, CtxRef) and g.key.ctx == user_ctx:
                    rel_keys.add(spec.hierarchies[g.hierarchy].members)
            for c in cmps(e, []):
                l, _, r = c.cmp
                if isinstance(r, CtxRef) and r.ctx == user_ctx and isinstance(l, ColRef):
                    out.add((pol.table, l.col))
    for rname in rel_keys:
        rel = levels(spec, rname)[0]
        if rel.key is not None:
            out.add((rel.table, rel.key))
        for inc in spec.inclusions():
            if inc.relation == rname:
                out.add((inc.table, inc.columns[0]))
    return out


def chained_columns(spec: Spec) -> dict[str, dict[str, tuple[str, str]]]:
    """D56: table -> column -> (table, column) whose values it should mostly take: each hop's key
    takes the previous level's values (a hop up a foreign key the other way round, #43), and the
    value column of a membership on a composed relation (or on a base relation with a nullable key,
    #49) in a policy takes the last level's values."""
    from mls.props.effective import members_in
    from mls.spec.model import ColRef

    from mls.spec.chain import is_up

    out: dict[str, dict[str, tuple[str, str]]] = {}
    for name in spec.relations:
        lv = levels(spec, name)
        for prev, h in zip(lv, lv[1:]):
            if is_up(spec, h):  # #43: the previous value refers to the hop's row, as a foreign key does
                out.setdefault(prev.table, {})[prev.value] = (h.table, h.key)
            else:
                out.setdefault(h.table, {})[h.key] = (prev.table, prev.value)
    for pol in spec.policies():
        for e in (pol.using, pol.check):
            for m in members_in(e, []):
                lv = levels(spec, m.relation)
                # (after a hop up a foreign key the chain's values already refer to this column)
                # #49: a base relation whose key is nullable too, so that rows with a NULL key
                # are actually named (and a lookup that took them would show)
                nullable_key = len(lv) == 1 and lv[0].key is not None \
                    and spec.tables[lv[0].table].columns[lv[0].key].nullable
                # #63: a set's members are the parent rows' keys, which the row should mostly name
                if (len(lv) > 1 or nullable_key or lv[0].key is None) and isinstance(m.value, ColRef) and pol.table != lv[-1].table \
                        and not is_up(spec, lv[-1]):
                    out.setdefault(pol.table, {})[m.value.col] = (lv[-1].table, lv[-1].value)
    return out


def table_order(spec: Spec, foreign: Sequence[dict[str, str]] = ()) -> list[str]:
    """Tables ordered so that every FK target precedes its referencing table (and every level of
    a composed relation the level after it, D56; and the parent of a foreign key of the schema)."""
    deps = {t: set() for t in spec.governed()}
    for fk in foreign:
        if fk["table"] in deps and fk["parent"] in deps and fk["parent"] != fk["table"]:
            deps[fk["table"]].add(fk["parent"])
    for t, cols in chained_columns(spec).items():
        deps[t] |= {src for src, _ in cols.values() if src != t}
    for inc in spec.inclusions():
        target = spec.relations[inc.relation].table
        if target != inc.table:
            deps[inc.table].add(target)
    for fk in simple_fks(spec):
        if fk.parent != fk.table:
            deps[fk.table].add(fk.parent)
    order: list[str] = []
    while len(order) < len(deps):
        progress = False
        for t in deps:
            if t in order:
                continue
            if deps[t] <= set(order):
                order.append(t)
                progress = True
        if not progress:
            raise ValueError("cyclic inclusion dependencies")
    return order


def generate_dataset(spec: Spec, adapter: Adapter, rnd: Chooser, rows_per_table: int = 25,
                     gen: ValueGen | None = None) -> Dataset:
    """Rows that satisfy PKs, uniques, CHECKs and FKs (so the owner can load them)."""
    gen = gen or ValueGen(spec, adapter, rnd)
    oracle = Oracle(spec)
    tables: dict[str, list[Row]] = {}
    ds = Dataset(tables, gen.users, gen.now)
    for table in table_order(spec, gen.foreign):
        rows: list[Row] = []
        tables[table] = rows          # self-referencing tables see the rows generated so far
        gen.rows[table] = rows
        for _ in range(rows_per_table * 6):
            if len(rows) >= rows_per_table:
                break
            r = oracle.stored_ok(table, gen.row(table), ds.database(spec))
            if r is None:
                continue
            rows.append(r)
        for rname, rel in spec.base_relations().items():
            if rel.table == table and rel.key is not None:  # a set is no inclusion target
                gen.facts[rname] = [(r[rel.key], r[rel.value]) for r in rows  # #54: its condition TRUE
                                    if rel.where is None or eval_pred(rel.where, r, {}, Database({})) is True]
    return ds


# ----------------------------------------------------------------------------- Postgres side
def _ident(name: str) -> psql.Identifier:
    return psql.Identifier(name)


def _col(name: str) -> psql.Composable:
    """#94: a column read in a select list (a field column `c.f` reads as `("c")."f"`)."""
    from mls.sqltext import col
    return psql.SQL(col(name))


def _target(name: str) -> psql.Composable:
    """#94: a column of an insert's column list or an update's SET (a field column is `"c"."f"`)."""
    from mls.sqltext import target
    return psql.SQL(target(name))


def classify_error(e: psycopg.Error) -> Outcome:
    code = e.sqlstate or ""
    if any(code.startswith(p) for p in EXPECTED_SQLSTATES):
        return "error"
    raise e


class LoadError(Exception):
    pass


class Harness:
    def __init__(self, spec: Spec, script: Script, dsn: str, dbname: str,
                 opaque_impl: dict[str, Any] | None = None, prepare: Callable[[str], None] | None = None,
                 foreign: Sequence[dict[str, str]] = ()):
        """`prepare(dbname)`, when given, sets up the new database as a platform would (Supabase,
        D55: the auth schema and default privileges, as its admin) in place of the adapter's
        stand-in definitions.  `foreign` are the schema's own foreign keys on a deployed brownfield
        database (`pg/catalog.py:foreign_keys`): the data satisfies them (a parent outside the spec,
        `auth.users`, gets the values the data uses), and a statement only one of them rejects is
        counted, not compared — Postgres checks a foreign key after the privileges, the policies
        and the CHECKs, so the model would have said ok, and the model does not know the key."""
        self.foreign = list(foreign)
        self.prepare = prepare
        self.spec = spec
        self.script = script
        self.dsn = dsn
        self.dbname = dbname
        self.adapter = get_adapter(spec)
        self.oracle = Oracle(spec)
        self.opaque_impl = opaque_impl or {}
        self.conn: psycopg.Connection | None = None

    def db(self, ds: Dataset) -> Database:
        d = ds.database(self.spec)
        d.opaque_eval = self.opaque_impl
        return d

    # --- lifecycle
    def deploy(self) -> None:
        with psycopg.connect(self.dsn, autocommit=True) as admin:
            admin.execute(psql.SQL("drop database if exists {}").format(_ident(self.dbname)))
            admin.execute(psql.SQL("create database {}").format(_ident(self.dbname)))
        self.conn = psycopg.connect(psycopg.conninfo.make_conninfo(self.dsn, dbname=self.dbname),
                                    autocommit=True)
        with self.conn.cursor() as cur:
            # roles first, then the adapter shim (it grants to the roles), then the rest
            for s in self.script.statements:
                if s.section in ("preamble", "roles"):
                    cur.execute(s.sql)
            if self.prepare:
                self.prepare(self.dbname)
            else:
                for s in self.adapter.harness_setup_sql(self.spec):
                    cur.execute(s)
            for s in self.pre_existing_sql():
                cur.execute(s)
            for s in self.script.statements:
                if s.section not in ("preamble", "roles"):
                    cur.execute(s.sql)

    def pre_existing_sql(self) -> list[str]:
        """What the brownfield database holds before the script runs: the adopted tables (D45),
        created from their declared columns as a stand-in for the real ones, and on each the kind
        of policies a hand-written attempt leaves behind (D51): a permissive one that admits
        everything, under a name that is not an identifier; a restrictive one that refuses every
        insert; and one under the name of a policy the spec declares.  Each check rule on the
        table finds a weaker constraint under its name (`check (true)`, D52).  The compiled script
        never creates the tables and must replace the policies and the constraints."""
        from mls.compile.sql import composite_ddl, enum_ddl, q
        from mls.compile.table import table_ddl
        from mls.props.effective import all_policies

        out = [enum_ddl(name, labels) for name, labels in self.spec.enums.items()]  # D59: the database has them
        out += composite_ddl(self.spec)  # #94: and the types of the composite columns
        if any(c.type == "citext" for t in self.spec.tables.values() for c in t.columns.values()):
            out.insert(0, "create extension if not exists citext")  # #73
        for name, t in self.spec.tables.items():
            if t.mode != "adopted":
                continue
            out += table_ddl(name, t)
            out += [f"alter table {q(name)} alter column {q(c)} set default {default_sql(self.spec, col)}"
                    for c, col in t.columns.items() if col.default is not None]  # #76
            out.append(f'create policy "Enable access for all users" on {q(name)} as permissive for all '
                       f"to public using (true) with check (true)")
            out.append(f"create policy legacy_no_inserts on {q(name)} as restrictive for insert to public "
                       f"with check (false)")
            declared = sorted(p.name for p in all_policies(self.spec) if p.table == name)
            if declared:
                out.append(f"create policy {q(declared[0])} on {q(name)} as permissive for select "
                           f"to public using (true)")
            for r in self.spec.checks():
                if r.table == name:
                    out.append(f"alter table {q(name)} add constraint {q(r.name)} check (true)")
        return out

    def attach(self) -> None:
        """Connect to an already deployed database (e.g. after a migration) without redeploying."""
        self.conn = psycopg.connect(psycopg.conninfo.make_conninfo(self.dsn, dbname=self.dbname),
                                    autocommit=True)

    def close(self, drop: bool = True) -> None:
        if self.conn is not None:
            self.conn.close()
            self.conn = None
        if drop:
            with psycopg.connect(self.dsn, autocommit=True) as admin:
                admin.execute(psql.SQL("drop database if exists {}").format(_ident(self.dbname)))

    def load(self, ds: Dataset) -> None:
        assert self.conn is not None
        with self.conn.cursor() as cur:
            with self.conn.transaction():  # #61: one transaction, so a minimum count sees its parents go too
                for t in reversed(table_order(self.spec, self.foreign)):
                    cur.execute(psql.SQL("delete from {}").format(_ident(t)))
            for fk in self.foreign:  # a parent outside the spec has every value the data may use
                if fk["parent"] in self.spec.tables:
                    continue
                col = self.spec.tables[fk["table"]].columns.get(fk["column"])
                if col is None:
                    continue
                values = {r[fk["column"]] for r in ds.tables.get(fk["table"], []) if r[fk["column"]] is not None}
                values |= set(ds.users) if col.type == "uuid" else set()
                parent = psql.SQL(".").join(map(_ident, fk["parent"].split(".")))
                for v in sorted(values, key=str):
                    cur.execute(psql.SQL("insert into {} ({}) values ({}) on conflict do nothing").format(
                        parent, _ident(fk["parent_column"]), psql.Placeholder()), [v])
            for t in table_order(self.spec, self.foreign):
                for r in ds.tables.get(t, []):
                    try:
                        self._insert(cur, t, r)
                    except psycopg.Error as e:
                        raise LoadError(f"owner could not load a row the model accepts: {t} {r}: {e}") from e

    def _ph(self, table: str, col: str):
        """A value's placeholder: an array's is cast to its column's type (D88), a list being sent as
        text[], which an enum array does not take."""
        from mls.compile.sql import sql_type

        c = self.spec.tables[table].columns[col]
        if c.type in ARRAY_TYPES:
            return psql.SQL("{}::" + sql_type(c)).format(psql.Placeholder())
        return psql.Placeholder()

    def _insert(self, cur, table: str, row: Row) -> None:
        cols = list(row)
        cur.execute(psql.SQL("insert into {} ({}) values ({})").format(
            _ident(table), psql.SQL(", ").join(map(_target, cols)),
            psql.SQL(", ").join(self._ph(table, c) for c in cols)), [row[c] for c in cols])

    # --- one statement under a context, state restored afterwards
    def _begin_ctx(self, cur, role: str, ctx: dict) -> None:
        cur.execute("begin")
        for s in self.adapter.harness_context_sql(role, ctx):
            cur.execute(s)

    def _granted_cols(self, role: str, table: str, cmd: str) -> list[str]:
        """Columns the statement touches: the granted ones, or every column when nothing is granted
        (the statement then errors, which the oracle predicts)."""
        g = privileges(self.spec).get((role, table), {}).get(cmd)
        if g is None or g == "*":
            return list(self.spec.tables[table].columns)
        return sorted(g)

    def pk_cols(self, table: str) -> list[str]:
        t = self.spec.tables[table]
        if t.primary_key:
            return list(t.primary_key)
        if t.unique:
            return list(t.unique[0])
        return list(t.columns)

    def run_select(self, cur, role: str, ctx: dict, table: str, ds: Dataset, res: DiffResult,
                   cols: list[str] | None = None) -> None:
        cols = cols or self._granted_cols(role, table, "select")
        self._begin_ctx(cur, role, ctx)
        try:
            cur.execute(psql.SQL("select {} from {}").format(psql.SQL(", ").join(
                psql.SQL("{}::text[]").format(_col(c)) if self.spec.tables[table].columns[c].type in ARRAY_TYPES
                else _col(c) for c in cols), _ident(table)))  # an enum array is read as text[] (D88)
            pg = sorted((tuple(_norm(v) for v in r) for r in cur.fetchall()), key=_row_key)
            got = "ok"
        except psycopg.Error as e:
            got = classify_error(e)
            pg = None
        finally:
            cur.execute("rollback")
        db = self.db(ds)
        want = self.oracle.select_outcome(role, table, cols)
        res.statements += 1
        res.outcomes[got] += 1
        if got != want:
            res.mismatches.append(Mismatch("select", table, role, ctx, {"cols": cols}, got, want))
            return
        if got == "ok":
            model = sorted((tuple(_norm(r[c]) for c in cols) for r in ds.tables[table]
                            if self.oracle.visible(role, r, ctx, db, table)), key=_row_key)
            res.visible_rows += len(pg)
            if pg != model:
                res.mismatches.append(Mismatch("select", table, role, ctx, {"cols": cols},
                                               {"pg_only": _diff(pg, model), "model_only": _diff(model, pg)},
                                               "visible rows differ"))

    def run_insert(self, cur, role: str, ctx: dict, table: str, new: Row, ds: Dataset, res: DiffResult,
                   probe: bool = False) -> None:
        cols = list(self.spec.tables[table].columns) if probe else self._granted_cols(role, table, "insert")
        row = {c: new[c] for c in cols}
        self._begin_ctx(cur, role, ctx)
        try:
            self._insert(cur, table, row)
            cur.execute("set constraints all immediate")  # #35: a deferred FK is checked as at commit
            got = "ok"
        except psycopg.Error as e:
            got = self._classify(e)
        finally:
            cur.execute("rollback")
        full = {c: row[c] if c in row else default_value(self.spec, col, ctx)
                for c, col in self.spec.tables[table].columns.items()}  # #76: what Postgres writes
        want = self.oracle.insert(role, table, full, ctx, self.db(ds), cols)
        self._record(res, "insert", table, role, ctx, {"row": row}, got, want)

    def run_update(self, cur, role: str, ctx: dict, table: str, old: Row, new: Row, ds: Dataset, res: DiffResult,
                   probe: bool = False) -> None:
        cols = list(self.spec.tables[table].columns) if probe else self._granted_cols(role, table, "update")
        pk = self.pk_cols(table)
        set_cols = [c for c in cols if new[c] != old[c]] or cols[:1]
        self._begin_ctx(cur, role, ctx)
        try:
            cur.execute(psql.SQL("update {} set {} where {}").format(
                _ident(table),
                psql.SQL(", ").join(psql.SQL("{} = {}").format(_target(c), self._ph(table, c)) for c in set_cols),
                psql.SQL(" and ").join(psql.SQL("{} = {}").format(_ident(c), self._ph(table, c)) for c in pk)),
                [new[c] for c in set_cols] + [old[c] for c in pk])
            got = "ok" if cur.rowcount == 1 else "filtered"
            cur.execute("set constraints all immediate")
        except psycopg.Error as e:
            got = self._classify(e)
        finally:
            cur.execute("rollback")
        new_full = dict(old)
        new_full.update({c: new[c] for c in set_cols})
        want = self.oracle.update(role, table, old, new_full, ctx, self.db(ds), set_cols, pk)
        self._record(res, "update", table, role, ctx, {"old": old, "set": {c: new[c] for c in set_cols}}, got, want)

    def run_delete(self, cur, role: str, ctx: dict, table: str, old: Row, ds: Dataset, res: DiffResult) -> None:
        pk = self.pk_cols(table)
        self._begin_ctx(cur, role, ctx)
        try:
            cur.execute(psql.SQL("delete from {} where {}").format(
                _ident(table),
                psql.SQL(" and ").join(psql.SQL("{} = {}").format(_ident(c), self._ph(table, c)) for c in pk)),
                [old[c] for c in pk])
            got = "ok" if cur.rowcount == 1 else "filtered"
            cur.execute("set constraints all immediate")  # #61: a minimum count is checked at commit
        except psycopg.Error as e:
            got = self._classify(e)
        finally:
            cur.execute("rollback")
        want = self.oracle.delete(role, table, old, ctx, self.db(ds), pk)
        self._record(res, "delete", table, role, ctx, {"old": old}, got, want)

    def _classify(self, e: psycopg.Error) -> str:
        if e.sqlstate == "23503" and e.diag.constraint_name in {fk["name"] for fk in self.foreign}:
            return "foreign"
        return classify_error(e)

    def _record(self, res, op, table, role, ctx, detail, got, want) -> None:
        res.statements += 1
        if got == "foreign":
            res.foreign += 1
            return
        res.outcomes[got] += 1
        if got != want:
            res.mismatches.append(Mismatch(op, table, role, ctx, detail, got, want))

    # --- the full differential run
    def differential(self, ds: Dataset, rnd: random.Random, n_contexts: int = 12, ops_per_context: int = 20,
                     gen: ValueGen | None = None) -> DiffResult:
        assert self.conn is not None
        gen = gen or ValueGen(self.spec, self.adapter, rnd, foreign=self.foreign)
        res = DiffResult()
        with self.conn.cursor() as cur:
            for _ in range(n_contexts):
                role = rnd.choice(self.spec.roles)
                ctx = gen.context(role)
                for table in self.spec.governed():
                    self.run_select(cur, role, ctx, table, ds, res)
                    all_cols = list(self.spec.tables[table].columns)
                    if self._granted_cols(role, table, "select") != all_cols:
                        self.run_select(cur, role, ctx, table, ds, res, all_cols)  # probe column grants
                # statements go mostly to tables the role can write, and mostly to rows it can see
                writable = [t for t in self.spec.governed()
                            if any(c in privileges(self.spec).get((role, t), {}) for c in ("insert", "update", "delete"))]
                db = self.db(ds)
                for _ in range(ops_per_context):
                    table = rnd.choice(writable) if writable and rnd.random() < 0.8 else rnd.choice(list(self.spec.governed()))
                    rows = ds.tables.get(table, [])
                    visible = [r for r in rows if self.oracle.visible(role, r, ctx, db, table)]
                    pick = (rnd.choice(visible) if visible and rnd.random() < 0.7 else rnd.choice(rows)) if rows else None
                    op = rnd.choice(["insert", "update", "update", "delete"])
                    probe = rnd.random() < 0.2  # sometimes touch every column to probe column grants
                    if op == "insert":
                        new = gen.row(table) if pick is None or rnd.random() < 0.5 else _mutate(rnd, gen, table, pick)
                        self.run_insert(cur, role, ctx, table, new, ds, res, probe)
                    elif pick is None:
                        continue
                    elif op == "update":
                        self.run_update(cur, role, ctx, table, pick, _mutate(rnd, gen, table, pick), ds, res, probe)
                    else:
                        self.run_delete(cur, role, ctx, table, pick, ds, res)
        return res


def _mutate(rnd: Chooser, gen: ValueGen, table: str, row: Row) -> Row:
    new = dict(row)
    t = gen.spec.tables[table]
    for c, col in t.columns.items():
        if rnd.random() < 0.4:
            new[c] = gen.value(col.type, col.nullable, enum=col.enum, scale=col.scale)
    return new


def _norm(v: Any) -> Any:
    if isinstance(v, dt.datetime):
        return v.astimezone(dt.timezone.utc).replace(microsecond=0)
    if hasattr(v, "hex") and not isinstance(v, (bytes, str)):  # uuid.UUID
        return str(v)
    if isinstance(v, list):  # an array (D88): hashable, as the model's
        return tuple(v)
    return v


def _row_key(row: tuple) -> tuple:
    """Sorts rows whatever their NULLs (a NULL first in its column), which a granted column list
    that does not start with a key can meet (D61: a relation condition's nullable column)."""
    return tuple((v is not None, _row_key(v) if isinstance(v, tuple) else v) for v in row)


def _diff(a, b) -> list:
    bs = set(b)
    return [x for x in a if x not in bs][:5]


def run_differential(spec: Spec, script: Script, dsn: str, dbname: str, seed: int = 0,
                     rows_per_table: int = 25, n_contexts: int = 12, ops_per_context: int = 20,
                     keep: bool = False, opaque_impl: dict[str, Any] | None = None,
                     harness: "Harness | None" = None, rnd: Chooser | None = None,
                     null_p: float = 0.3) -> DiffResult:
    """Deploy (unless a deployed harness is given), load a generated dataset, run the differential.
    A load failure (the owner cannot store a row the model accepts) counts as a mismatch."""
    rnd = rnd or random.Random(seed)
    h = harness or Harness(spec, script, dsn, dbname, opaque_impl)
    try:
        if harness is None:
            h.deploy()
        gen = ValueGen(spec, h.adapter, rnd, null_p=null_p, foreign=h.foreign)
        ds = generate_dataset(spec, h.adapter, rnd, rows_per_table, gen)
        try:
            h.load(ds)
        except LoadError as e:
            res = DiffResult()
            res.mismatches.append(Mismatch("load", "*", "owner", {}, {"error": str(e)}, "error", "ok"))
            return res
        return h.differential(ds, rnd, n_contexts, ops_per_context, gen)
    finally:
        if harness is None:
            h.close(drop=not keep)
