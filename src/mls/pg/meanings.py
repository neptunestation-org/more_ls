"""#168: `mls test --meanings`: compare each opaque block's declared meaning with its SQL.

The proofs use a block's `means` in place of its SQL, so the meaning is an assumption; this checks
it where the SQL's functions exist: a database the user points at (a schema-only copy of theirs).
Inside one transaction that is always rolled back, it writes random rows (the harness's value
generator) into the block's tables and the tables of the relations it reads, then for several
sessions (one with no context value, the others drawn per role) evaluates, as the connecting user,
`(sql) is true`, `(sql) is false` and the same of the meaning compiled to SQL (every lookup a plain
subquery) on every row of each table the block is on.  A row and session where the two differ is a
counterexample.  The context is set through the adapter's settings, so adapters whose context is
the session's role or a function of the deployment's (`pg_roles`, `trusted_function`) are refused.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any

import psycopg
from psycopg import sql as psql

from mls.compile.opaque import opaque_sql
from mls.compile.sql import SqlCompiler
from mls.identity import get_adapter
from mls.pg.harness import ValueGen, _ident, _target
from mls.spec.chain import levels
from mls.spec.model import CONTEXT_NOW, Spec
from mls.sqltext import q


class MeaningError(Exception):
    """The check cannot run: an adapter it cannot set the context for, or SQL that fails."""


@dataclass
class Mismatch:
    block: str
    table: str
    row: dict[str, Any]
    context: dict[str, Any]
    sql: str        # true | false | null
    meaning: str

    def __str__(self) -> str:
        ctx = ", ".join(f"@{k}={v!r}" for k, v in self.context.items() if k != CONTEXT_NOW) or "no context"
        row = ", ".join(f"{k}={v!r}" for k, v in self.row.items())
        return (f"opaque block {self.block} on {self.table}: row ({row}), session ({ctx}): the SQL is {self.sql}, "
                f"the meaning is {self.meaning}")


@dataclass
class Checked:
    block: str
    table: str
    rows: int
    sessions: int
    mismatches: list[Mismatch] = field(default_factory=list)  # the first few
    different: int = 0  # (row, session) pairs where the two differ
    true: int = 0       # pairs where the SQL is true (a check where it never is shows little)


def _value(t: bool, f: bool) -> str:
    return "true" if t else "false" if f else "null"


def _tables(spec: Spec, name: str) -> list[str]:
    o = spec.opaques[name]
    out = list(spec.opaque_tables(name))
    for r in o.relations:
        for lv in levels(spec, r):
            if lv.table not in out:
                out.append(lv.table)
    return out


def check_meanings(conn: psycopg.Connection, spec: Spec, rows: int = 30, sessions: int = 8, seed: int = 0,
                   shown: int = 3) -> list[Checked]:
    adapter = get_adapter(spec)
    if adapter.name in ("pg_roles", "trusted_function"):
        raise MeaningError(f"the identity adapter '{adapter.name}' takes its context from the session's role or "
                           f"the deployment's functions, which this check cannot set; it sets context values "
                           f"through settings (adapters session_setting and supabase)")
    blocks = [n for n, o in spec.opaques.items() if o.means is not None]
    out: list[Checked] = []
    if not blocks:
        return out
    rnd = random.Random(seed)
    gen = ValueGen(spec, adapter, rnd)
    sql = SqlCompiler(spec, adapter, plain=True)
    with conn.transaction(force_rollback=True), conn.cursor() as cur:
        filled: set[str] = set()
        for name in blocks:
            for t in _tables(spec, name):
                if t in filled:
                    continue
                filled.add(t)
                for _ in range(rows):
                    r = gen.row(t)
                    try:
                        with conn.transaction():  # a row the schema's own constraints refuse is skipped
                            cur.execute(psql.SQL("insert into {} ({}) values ({})").format(
                                _ident(t), psql.SQL(", ").join(map(_target, r)),
                                psql.SQL(", ").join(psql.Placeholder() for _ in r)), list(r.values()))
                    except psycopg.Error:
                        pass
        ctxs = [{n: None for n in spec.identity.context}]
        ctxs += [gen.context(rnd.choice(spec.roles)) for _ in range(max(sessions - 1, 0))]
        for name in blocks:
            o = spec.opaques[name]
            for t in spec.opaque_tables(name):
                pk = spec.tables[t].primary_key or list(spec.tables[t].columns)
                blk, mean = opaque_sql(o, adapter), sql.pred(o.means, t)
                check = Checked(name, t, cur.execute(f"select count(*) from {q(t)}").fetchone()[0], len(ctxs))
                for ctx in ctxs:
                    try:
                        with conn.transaction():
                            for s in adapter.harness_context_sql(spec.roles[0], ctx):
                                if not s.lower().startswith("set local role"):
                                    cur.execute(s)
                            got = cur.execute(
                                f"select {', '.join(q(c) for c in pk)}, ({blk}) is true, ({blk}) is false, "
                                f"({mean}) is true, ({mean}) is false from {q(t)}").fetchall()
                    except psycopg.Error as e:
                        raise MeaningError(f"opaque block {name} on {t}: evaluating its SQL or its meaning failed: "
                                           f"{str(e).strip().splitlines()[0]}") from e
                    for *key, st, sf, mt, mf in got:
                        check.true += bool(st)
                        if (st, sf) == (mt, mf):
                            continue
                        check.different += 1
                        if len(check.mismatches) < shown:
                            check.mismatches.append(Mismatch(name, t, dict(zip(pk, key)), ctx,
                                                             _value(st, sf), _value(mt, mf)))
                out.append(check)
    return out
