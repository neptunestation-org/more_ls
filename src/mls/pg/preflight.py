"""Pre-flight (D7): before a migration, count and sample the existing rows that the new spec's
constraints would reject.  The queries are the compiled `IS TRUE` predicates, negated, so the
report means exactly what VALIDATE CONSTRAINT will enforce (a NULL in a nullable column fails a
CHECK the same way it does in the compiled constraint).

Columns the new spec adds do not exist yet; they are substituted by NULL, which is what every
existing row will hold after ADD COLUMN.  Relation tables that do not exist yet are empty.
Runs in a READ ONLY transaction.

Notes (#110): a foreign trigger whose body needs a privilege the spec does not give a role that fires
it, and a privilege the deploy revokes where no policy admits the role today (a statement that matches
no row turns into a permission error).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import psycopg
from psycopg import sql as psql

from mls.compile.check import check_def
from mls.compile.fk import fk_def
from mls.compile.objects import objects
from mls.compile.sql import SqlCompiler, q, sql_type
from mls.errors import MlsError
from mls.identity import get_adapter
from mls.spec.model import Spec


@dataclass
class Violation:
    rule_id: str
    table: str
    what: str
    count: int
    samples: list[dict[str, Any]] = field(default_factory=list)
    sql: str = ""
    cond: str = ""   # the WHERE condition over the table aliased `t` (empty for schema violations)

    def __str__(self) -> str:
        s = f"{self.rule_id} on {self.table}: {self.count} row(s) {self.what}"
        if self.samples:
            s += "\n  e.g. " + "; ".join(str(r) for r in self.samples)
        return s


@dataclass
class PreflightResult:
    violations: list[Violation]
    notes: list[str]
    errors: list = field(default_factory=list)  # MlsError: the spec cannot deploy as it stands (#35)

    @property
    def ok(self) -> bool:
        return not self.violations and not self.errors


def _live_columns(cur, schema: str, table: str) -> dict[str, str] | None:
    cur.execute("""select column_name, data_type from information_schema.columns
                   where table_schema = %s and table_name = %s order by ordinal_position""", (schema, table))
    rows = cur.fetchall()
    return {r[0]: r[1] for r in rows} if rows else None


def _source(spec: Spec, schema: str, table: str, live: dict[str, str]) -> str:
    """`table` as it will look after ADD COLUMN: live columns plus NULL for the new ones."""
    extra = [f"null::{sql_type(col)} as {q(c)}" for c, col in spec.tables[table].columns.items()
             if c not in live]
    sel = "t.*" + ("".join(", " + e for e in extra))
    return f"(select {sel} from {q(schema)}.{q(table)} t)"


def _count_and_sample(cur, src: str, cond: str, limit: int) -> tuple[int, list[dict], str]:
    count_sql = f"select count(*) from {src} t where {cond}"
    cur.execute(count_sql)
    n = cur.fetchone()[0]
    samples: list[dict] = []
    if n and limit:
        cur.execute(f"select t.* from {src} t where {cond} limit {int(limit)}")
        cols = [d.name for d in cur.description]
        samples = [dict(zip(cols, r)) for r in cur.fetchall()]
    return n, samples, count_sql


def _template_fk_cond(spec: Spec, cur, schema: str, c, live_cols) -> tuple[str | None, str]:
    """Conditions for the constraints the hierarchy and cardinality templates emit."""
    from mls.props.effective import simple_fks

    if c.kind == "check":  # hierarchy depth bound
        hname = c.rule_id[len("hierarchy:"):]
        h = spec.hierarchies[hname]
        if h.depth not in (live_cols.get(h.table) or {}):
            return None, ""
        return f"not (({q(h.depth)} >= 0 and {q(h.depth)} <= {h.max_depth}) is true)", f"have a depth beyond {h.max_depth}"
    fk = next(f for f in simple_fks(spec) if f.name == c.name)
    parent_exists = _live_columns(cur, schema, fk.parent) is not None
    if fk.column not in (live_cols.get(fk.table) or {}):
        return None, ""
    exists = (f"exists (select 1 from {q(schema)}.{q(fk.parent)} x where x.{q(fk.parent_column)} = t.{q(fk.column)})"
              if parent_exists else "false")
    return f"t.{q(fk.column)} is not null and not {exists}", f"reference a missing {fk.parent} row via {fk.column}"


def _name_clash_errors(cur, schema: str, new: Spec, n_obj, o_obj) -> list[MlsError]:
    """#107: the functions and triggers the deploy creates (those the old spec has are already there)
    are created by name, so one the database already holds fails the deploy: a function of the same
    signature, or on the table a trigger, or for a constraint trigger a constraint, of the same name
    (Postgres keeps constraint triggers among the constraints)."""
    paths = {r.id: f"$.rules[{i}]" for i, r in enumerate(new.rules)}
    out = []

    def path(rid: str) -> str:
        return paths.get(rid, paths.get(rid.split(".")[0], "$"))
    for name, f in n_obj.functions.items():
        if o_obj is not None and name in o_obj.functions:
            continue
        cur.execute("select to_regprocedure(%s) is not null", (f"{q(schema)}.{f.signature}",))
        if cur.fetchone()[0]:
            out.append(MlsError(path(f.rule_id), f"the deploy creates function {name}, and the schema already has a "
                                f"function {f.signature}: the deploy would fail",
                                fix="drop that function if the rule replaces it, or rename the rule"))
    for (table, name), tg in n_obj.triggers.items():
        if o_obj is not None and (table, name) in o_obj.triggers:
            continue
        constraint = tg.trigger_ddl.lstrip().lower().startswith("create constraint trigger")
        cur.execute("""select exists (select 1 from pg_trigger where tgrelid = to_regclass(%(t)s) and tgname = %(n)s
                                      and not tgisinternal),
                              exists (select 1 from pg_constraint where conrelid = to_regclass(%(t)s) and conname = %(n)s)""",
                    {"t": f"{q(schema)}.{q(table)}", "n": name})
        has_trigger, has_constraint = cur.fetchone()
        if has_trigger or (constraint and has_constraint):
            what = "trigger" if has_trigger else "constraint (a constraint trigger shares their names)"
            out.append(MlsError(path(tg.rule_id), f"the deploy creates trigger {name} on {table}, and the table "
                                f"already has a {what} named {name}: the deploy would fail",
                                fix=f"drop that {what.split(' ')[0]} if the rule replaces it, or rename the rule"))
    return out


def preflight(conn: psycopg.Connection, new: Spec, old: Spec | None = None, schema: str = "public",
              samples: int = 5) -> PreflightResult:
    sc = SqlCompiler(new, get_adapter(new))
    n_obj = objects(new)
    o_obj = objects(old) if old is not None else None
    out: list[Violation] = []
    notes: list[str] = []
    with conn.transaction(force_rollback=True):  # nests as a savepoint inside a caller's transaction
        with conn.cursor() as cur:
            cur.execute("set transaction read only")
            from mls.pg.catalog import all_foreign_keys, before_update_triggers
            from mls.spec.check import (
                fk_action_errors,
                fk_cycle_errors,
                guard_order_errors,
            )
            from mls.spec.fkcycle import database_fks

            fks = all_foreign_keys(conn, schema)
            errors = (fk_cycle_errors(new, database_fks(fks, new)) + fk_action_errors(new, fks)
                      + guard_order_errors(new, before_update_triggers(conn, schema))
                      + _name_clash_errors(cur, schema, new, n_obj, o_obj))
            # #110: foreign triggers that would lose a privilege, and errors that replace empty results
            from mls.pg.reach import invoker_triggers, lost_writes, silent_revokes

            notes += [str(lw) for lw in lost_writes(new, invoker_triggers(conn, schema), schema,
                                                    frozenset(n_obj.triggers))]
            notes += silent_revokes(conn, new, schema)
            cur.execute(psql.SQL("set local search_path to {}, pg_catalog").format(psql.Identifier(schema)))
            live_cols: dict[str, dict[str, str] | None] = {t: _live_columns(cur, schema, t) for t in new.tables}
            for t, cols in live_cols.items():
                if cols is None:
                    notes.append(f"table '{t}' does not exist yet: nothing to check")
            # NOT NULL and UNIQUE changes
            for t, tobj in n_obj.tables.items():
                live = live_cols[t]
                if live is None:
                    continue
                prev = o_obj.tables.get(t) if o_obj else None
                for c, col in tobj.columns.items():
                    was_notnull = prev.columns[c].notnull if prev and c in prev.columns else None
                    if not col.notnull or was_notnull:
                        continue
                    if c not in live:
                        n, s, sql = _count_and_sample(cur, f"{q(schema)}.{q(t)}", "true", samples)
                        if n:
                            out.append(Violation("schema", t, f"exist, but new column '{c}' is NOT NULL and "
                                                 f"has no default (ADD COLUMN fails)", n, s, sql))
                    else:
                        n, s, sql = _count_and_sample(cur, f"{q(schema)}.{q(t)}", f"{q(c)} is null", samples)
                        if n:
                            out.append(Violation("schema", t, f"have NULL in '{c}', which becomes NOT NULL", n, s, sql))
                for uname, ucols in tobj.uniques.items():
                    if prev is not None and uname in prev.uniques:
                        continue
                    if any(c not in live for c in ucols):
                        continue
                    cols_sql = ", ".join(q(c) for c in ucols)
                    cur.execute(f"select count(*) from (select 1 from {q(schema)}.{q(t)} group by {cols_sql} "
                                f"having count(*) > 1) d")
                    n = cur.fetchone()[0]
                    if n:
                        cur.execute(f"select {cols_sql}, count(*) as n from {q(schema)}.{q(t)} group by {cols_sql} "
                                    f"having count(*) > 1 limit {int(samples)}")
                        names = [d.name for d in cur.description]
                        out.append(Violation("schema", t, f"groups of duplicates for new unique ({', '.join(ucols)})",
                                             n, [dict(zip(names, r)) for r in cur.fetchall()]))
            # cardinality limits that are new or tightened
            for c in new.cardinalities():
                if c.max is None:  # #61: a minimum binds only the transactions that lower a count
                    continue
                prev = next((x for x in old.cardinalities() if x.table == c.table and x.name == c.name), None) if old else None
                if prev is not None and prev.group == c.group and prev.max is not None and prev.max <= c.max \
                        and prev.where == c.where:
                    continue
                live = live_cols[c.table]
                if live is None or c.group not in live:
                    continue
                cond = (f"t.{q(c.group)} in (select {q(c.group)} from {q(schema)}.{q(c.table)} "
                        f"where {q(c.group)} is not null"
                        + (f" and ({sc.pred(c.where, c.table)}) is true" if c.where is not None else "")
                        + f" group by {q(c.group)} having count(*) > {int(c.max)})")
                n, s, sql = _count_and_sample(cur, _source(new, schema, c.table, live), cond, samples)
                if n:
                    out.append(Violation(c.id, c.table, f"share a {c.group} with more than {c.max} rows",
                                         n, s, sql, cond))
            # CHECKs and FKs that are new or changed
            for key, c in n_obj.constraints.items():
                prev = o_obj.constraints.get(key) if o_obj else None
                if prev is not None and prev.definition == c.definition:
                    continue
                live = live_cols[c.table]
                if live is None:
                    continue
                src = _source(new, schema, c.table, live)
                if c.rule_id.startswith("hierarchy:") or c.name.startswith("mls_card_"):
                    cond, what = _template_fk_cond(new, cur, schema, c, live_cols)
                    if cond is None:
                        continue
                    n, s, sql = _count_and_sample(cur, src, cond, samples)
                    if n:
                        out.append(Violation(c.rule_id, c.table, what, n, s, sql, cond))
                    continue
                rule = new.rule(c.rule_id)
                if c.kind == "check":
                    cond = f"not ({sc.pred(rule.predicate, c.table)} is true)"
                    what = f"violate {c.name}"
                else:
                    rel = new.relations[rule.relation]
                    c1, c2 = rule.columns
                    if live_cols.get(rel.table) is None and _live_columns(cur, schema, rel.table) is None:
                        exists = "false"
                    else:
                        exists = (f"exists (select 1 from {q(schema)}.{q(rel.table)} x where x.{q(rel.key)} = t.{q(c1)} "
                                  f"and x.{q(rel.value)} = t.{q(c2)})")
                    cond = f"t.{q(c1)} is not null and t.{q(c2)} is not null and not {exists}"
                    what = f"have ({c1}, {c2}) not in {rule.relation}"
                n, s, sql = _count_and_sample(cur, src, cond, samples)
                if n:
                    out.append(Violation(c.rule_id, c.table, what, n, s, sql, cond))
            # #54: an inclusion into a relation with a condition is a trigger, which (unlike a
            # foreign key's VALIDATE) never reads the rows already there: they are checked here
            from mls.compile.fk import incl_fn_name, is_filtered

            for r in new.inclusions():
                if not is_filtered(new, r):
                    continue
                fn = incl_fn_name(r)
                if o_obj is not None and fn in o_obj.functions and o_obj.functions[fn].ddl == n_obj.functions[fn].ddl:
                    continue
                live = live_cols[r.table]
                rel = new.relations[r.relation]
                if live is None or any(c not in live for c in r.columns):
                    continue
                c1, c2 = r.columns
                if live_cols.get(rel.table) is None:
                    exists = "false"
                else:
                    exists = (f"exists (select 1 from {q(schema)}.{q(rel.table)} x where x.{q(rel.key)} = t.{q(c1)} "
                              f"and x.{q(rel.value)} = t.{q(c2)} and ({sc.pred(rel.where, rel.table)}) is true)")
                cond = f"t.{q(c1)} is not null and t.{q(c2)} is not null and not {exists}"
                n, s, sql = _count_and_sample(cur, _source(new, schema, r.table, live), cond, samples)
                if n:
                    out.append(Violation(r.id, r.table, f"have ({c1}, {c2}) not in {r.relation}", n, s, sql, cond))
    return PreflightResult(out, notes, errors)
