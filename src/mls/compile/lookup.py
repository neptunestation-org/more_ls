"""Lookup helpers (D67, #34): a membership whose plain subquery would recurse
(`spec/recursion.py`) calls `mls_lookup_<relation>(key)`, a SECURITY DEFINER function owned by
`mls_internal` that returns the relation's values for the key.  Its body is the subquery the
policy would have had (the base relation's rows for the key, its condition, then one level per
hop), read without the caller's policies; `mls_internal` reads every table it names through its
`mls_internal_<table>` policy (`using (true)`).  The policy calls it once per statement:
`col = any ((select mls_lookup_r(<key>))::t[])`, an uncorrelated InitPlan as for hierarchies.
The relation is every stored row's pair, which is what the proofs already assume, so a routed
lookup needs no visibility policy and no column grant on its tables."""
from __future__ import annotations

from mls.compile.internal import function_grant_ddl, function_owner_ddl
from mls.compile.mutations import Mutation
from mls.compile.sql import SqlCompiler, elements_sql, q, sql_type
from mls.identity.base import SQL_TYPE
from mls.spec.chain import condition, levels
from mls.spec.model import Spec
from mls.sqltext import pg_name


def lookup_fn_name(relation: str) -> str:
    return pg_name(f"mls_lookup_{relation}")


def _types(spec: Spec, relation: str) -> tuple[str | None, str]:
    """The SQL types of the helper's key (None for a set relation, #63: no argument) and values."""
    lv = levels(spec, relation)
    kt = None if lv[0].key is None else sql_type(spec.tables[lv[0].table].columns[lv[0].key])
    # an enum value is of its own type (`role = any(..::"Role"[])`); #101: after a hop to an array's
    # elements, an element's
    vt = SQL_TYPE["text"] if lv[-1].elements else sql_type(spec.tables[lv[-1].table].columns[lv[-1].value])
    return kt, vt


def lookup_fn_sig(spec: Spec, relation: str) -> str:
    return f"{q(lookup_fn_name(relation))}({_types(spec, relation)[0] or ''})"


def lookup_fn_ddl(spec: Spec, relation: str, sc: SqlCompiler, replace: bool = False) -> str:
    kt, vt = _types(spec, relation)
    lv = levels(spec, relation)
    where = []
    if lv[0].key is not None:  # #63: a set has no key; it keeps every row its condition keeps
        where.append("true" if Mutation.LOOKUP_KEY_DROPPED in sc.mutations
                     else f"{sc.column(lv[0].key, lv[0].table)} = k")
    cond = condition(spec, relation)
    if cond is not None and Mutation.RELATION_CONDITION_DROPPED not in sc.mutations:
        where.append(sc.pred(cond, lv[0].table))
    # #97: a key or value may be a field of a composite column, read as `("c")."f"`
    inner = (f"select {sc.column(lv[0].value, lv[0].table)} from {q(lv[0].table)}"
             + (f" where {' and '.join(where)}" if where else ""))
    if lv[0].up is not None and Mutation.UP_STEP_DROPPED not in sc.mutations:
        inner = up_sql(spec, lv[0].up, inner)
    for h in lv[1:]:
        inner = (f"select {elements_sql(h, sc.column(h.value, h.table), sc.mutations)} from {q(h.table)} "
                 f"where {sc.column(h.key, h.table)} = any (array({inner}))")
        if h.where is not None and Mutation.HOP_CONDITION_DROPPED not in sc.mutations:
            inner += f" and {sc.pred(h.where, h.table)}"  # #101: the rows the hop keeps
    verb = "create or replace function" if replace else "create function"
    arg = "" if kt is None else f"k {kt}"
    # #63: a set's helper is what keeps its rows from needing the caller's visibility
    security = ("security invoker" if kt is None and Mutation.SET_HELPER_INVOKER in sc.mutations
                else "security definer")
    return (f"{verb} {q(lookup_fn_name(relation))}({arg}) returns {vt}[] language sql stable "
            f"{security} set search_path from current as $mls$\n"
            f"  select coalesce(array({inner}), '{{}}')\n"
            f"$mls$")


def up_sql(spec: Spec, hierarchy: str, inner: str) -> str:
    """#101: the groups `inner` selects and every group above them in the hierarchy.  The depth
    bound keeps the walk finite; `union` would end it on a cycle too."""
    h = spec.hierarchies[hierarchy]
    t, i, p = q(h.table), q(h.id), q(h.parent)
    # unqualified: `mls_up` has only `g`, and an import's inlining aliases every FROM table
    return (f"with recursive mls_up(g) as ({inner} union select {p} from {t} join mls_up on {i} = mls_up.g "
            f"where {p} is not null) select g from mls_up")


def lookup_ddl(spec: Spec, relation: str, sc: SqlCompiler) -> list[str]:
    sig = lookup_fn_sig(spec, relation)
    return [lookup_fn_ddl(spec, relation, sc), function_owner_ddl(sig),
            *function_grant_ddl(sig, list(spec.roles))]


def lookup_call_sql(spec: Spec, relation: str, key_sql: str | None, value_sql: str | None) -> str:
    _, vt = _types(spec, relation)
    call = f"(select {q(lookup_fn_name(relation))}({key_sql or ''}))::{vt}[]"
    if value_sql is None:  # #101: the key has some value
        return f"(cardinality({call}) > 0)"
    return f"({value_sql} = any ({call}))"
