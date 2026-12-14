"""Plain-English rendering of rules, properties and scenarios (D10, D15).

Humans approve properties and scenarios; they never read MLS or DDL.  The renderer is a fixed
function of the spec so the same construct always reads the same way (and an LLM-generated spec
can be checked against the requirement it came from).
"""
from __future__ import annotations

import json

from typing import Any

from mls.spec.model import (
    CONTEXT_NOW, And, BypassAssumed, CardinalityRule, CheckRule, ColRef, ComposedRelation, ColumnImmutable, ColumnRule, Cmp, Const,
    AlwaysOnUpdate, ChangesOnly, CtxRef, Custom, InclusionRule, InGroup, InvariantPreserved, IsNull, Has, LeastPrivilege, Lit, Member, MonotoneIn,
    Length, Lower, MustAllow, NewRef, Not, NowBetween, OldRef, OpaqueRef, Or, OwnerAssumed, PathAssumed, InlinedAssumed, DelegateAssumed, TriggerAssumed, TRIGGER, DELEGATION, PolicyRule, Pred, Property,
    RlsAssumed,
    NoAccess,
    RoleSeparation,
    Rule, Spec, TenantIsolation, TransitionRule, WriteSubsetRead,
)

OPS = {"=": "is", "<>": "is not", "<": "is less than", "<=": "is at most", ">": "is greater than",
       ">=": "is at least"}
VERB = {"select": "read", "insert": "insert", "update": "update", "delete": "delete", "all": "read and change"}
VERB_PAST = {"select": "read", "insert": "inserted", "update": "updated", "delete": "deleted"}


def ctx_phrase(spec: Spec, name: str) -> str:
    """The adapter says which context value is the user (on `session_setting`, the policies'
    membership key); the others are the user's attributes."""
    from mls.identity.base import get_adapter

    if name == CONTEXT_NOW:
        return "the current time"
    if name in spec.identity.context and name == get_adapter(spec).user_context_name():
        return "the current user"
    return f"the user's {name}"


def term(spec: Spec, t, row: str = "the row") -> str:
    if isinstance(t, ColRef):
        return f"{row}'s {t.col}"
    if isinstance(t, OldRef):
        return f"the previous {t.old}"
    if isinstance(t, NewRef):
        return f"the new {t.new}"
    if isinstance(t, CtxRef):
        return ctx_phrase(spec, t.ctx)
    if isinstance(t, Const):
        v = t.const
        if isinstance(v, bool):
            return "true" if v else "false"
        return repr(v) if isinstance(v, str) else str(v)
    if isinstance(t, Length):
        return f"the number of characters of {term(spec, t.char_length, row)}"
    if isinstance(t, Lower):
        return f"{term(spec, t.lower, row)} in lower case"
    raise TypeError(t)


def pred(spec: Spec, p: Pred, row: str = "the row", top: bool = True) -> str:
    def wrap(s: str) -> str:
        return s if top else f"({s})"

    if isinstance(p, Lit):
        return "always" if p.lit else "never"
    if isinstance(p, And):
        return wrap(" and ".join(pred(spec, a, row, False) for a in p.and_))
    if isinstance(p, Or):
        return wrap(" or ".join(pred(spec, a, row, False) for a in p.or_))
    if isinstance(p, Not):
        if isinstance(p.not_, IsNull) and isinstance(p.not_.is_null, CtxRef):  # #75: the caller has it
            return f"{term(spec, p.not_.is_null, row)} is set"
        return f"not {pred(spec, p.not_, row, False)}"
    if isinstance(p, IsNull):
        if isinstance(p.is_null, CtxRef):  # #75: an optional value the caller lacks
            return f"{term(spec, p.is_null, row)} is not set"
        return f"{term(spec, p.is_null, row)} is empty"
    if isinstance(p, Has) and isinstance(p.has[0], CtxRef):  # #121: "the row's program_id is one of the user's program_ids"
        arr, elem = p.has
        return f"{term(spec, elem, row)} is one of {term(spec, arr, row)}"
    if isinstance(p, Has):  # D88
        col, label = p.has
        return f"{term(spec, col, row)} include {term(spec, label, row)}"
    if isinstance(p, Cmp):
        l, op, r = p.cmp
        return f"{term(spec, l, row)} {OPS[op]} {term(spec, r, row)}"
    if isinstance(p, Member):
        m = p.member
        if m.key is None:  # #63: a set relation
            return f"{term(spec, m.value, row)} is among the {m.relation}"
        if m.value is None:  # #101: the key has some value
            if isinstance(m.key, Const):
                return f"there is some {m.relation} for {term(spec, m.key, row)}"
            return f"{term(spec, m.key, row)} has some {m.relation}"
        if isinstance(m.key, Const):  # D60: a constant key, e.g. the sessions in one state
            return f"{term(spec, m.value, row)} is among the {m.relation} for {term(spec, m.key, row)}"
        return f"{term(spec, m.value, row)} is among {term(spec, m.key, row)}'s {m.relation}"
    if isinstance(p, InGroup):
        g = p.in_group
        return (f"{term(spec, g.value, row)} is one of {term(spec, g.key, row)}'s {g.hierarchy} "
                f"groups or lies below one")
    if isinstance(p, NowBetween):
        nb = p.now_between
        parts = []
        if nb.from_ is not None:
            parts.append(f"{term(spec, nb.from_, row)} (if set) is not after the current time")
        if nb.until is not None:
            parts.append(f"the current time is before {term(spec, nb.until, row)} (if set)")
        return wrap(" and ".join(parts)) if parts else "always"
    if isinstance(p, OpaqueRef):
        return f"the unverified SQL block '{p.opaque}' holds"
    raise TypeError(p)


def rule(spec: Spec, r: Rule) -> str:
    if isinstance(r, PolicyRule):
        return policy(spec, r)
    if isinstance(r, CheckRule):
        return f"Every row of {r.table} satisfies: {pred(spec, r.predicate)}."
    if isinstance(r, InclusionRule):
        rel = spec.relations[r.relation]
        c1, c2 = r.columns
        where = getattr(rel, "where", None)  # #54: a relation with a condition
        return (f"Every row of {r.table} with both {c1} and {c2} set has ({c1}, {c2}) listed in "
                f"{r.relation} (table {rel.table}" + (f", the rows where {pred(spec, where)}" if where else "")
                + "); "
                + (f"such a {r.relation} entry cannot be changed while a row of {r.table} refers to it, "
                   f"and removing it deletes the rows of {r.table} that refer to it."
                   if r.on_delete == "cascade" else
                   f"such a {r.relation} entry cannot be changed while a row of {r.table} refers to it, "
                   f"and removing it sets {r.columns[0]} to empty on the rows of {r.table} that refer to it."
                   if r.on_delete == "set_null" else
                   f"such a {r.relation} entry cannot be removed, changed or stop meeting that condition while "
                   f"a row of {r.table} refers to it." if where else
                   f"such a {r.relation} entry cannot be removed or changed while a row of {r.table} "
                   f"refers to it.")
                + (" It is checked when the transaction commits, so the two rows may be written in either "
                   "order within one transaction." if r.deferred else ""))
    if isinstance(r, TransitionRule):
        return f"A change to a row of {r.table} is allowed only if {pred(spec, r.predicate)}."
    if isinstance(r, CardinalityRule):
        which = f"rows of {r.table}" + (f" where {pred(spec, r.where)}" if r.where is not None else "")
        out = []
        if r.max is not None:
            out.append(f"{_a(r.parent).capitalize()} row has at most {r.max} {which} (counted by {r.group}); "
                       f"rows with no {r.group} are not counted.")
        if r.min is not None:  # #61
            out.append(f"No transaction leaves {_a(r.parent)} row with fewer than {r.min} {which} (counted by "
                       f"{r.group}) once it removes or changes one of them, unless it deletes that "
                       f"{r.parent} row too; a new {r.parent} row may start with fewer.")
        return " ".join(out)
    if isinstance(r, ColumnRule):
        if r.when is not None:
            return (f"When {pred(spec, r.when)}, an edit of a row of {r.table} by {r.role} changes only the "
                    f"columns {', '.join(r.columns)}.")
        what = "read" if r.access == "read" else "write"
        return f"{r.role} may {what} only the columns {', '.join(r.columns)} of {r.table}."
    raise TypeError(r)


def _always(p) -> bool:
    return isinstance(p, Lit) and p.lit


def _a(word: str) -> str:
    return f"an {word}" if word[:1].lower() in "aeiou" else f"a {word}"


def _or(words: list[str]) -> str:
    return words[0] if len(words) == 1 else f"{', '.join(words[:-1])} or {words[-1]}"


def policy(spec: Spec, p: PolicyRule) -> str:
    verb = VERB[p.command]
    if p.mode == "restrictive":
        s = f"{p.role} may {verb} rows of {p.table} only where {pred(spec, p.using)}"
        if p.command in ("update", "all") and p.check is not None:
            s += f", and only to rows where {pred(spec, p.check, 'the new row')}"
        return s + "."
    if p.command == "insert":
        return f"{p.role} may insert a row into {p.table} where {pred(spec, p.check, 'the new row')}."
    s = (f"{p.role} may {verb} every row of {p.table}" if _always(p.using)
         else f"{p.role} may {verb} rows of {p.table} where {pred(spec, p.using)}")
    if p.command in ("update", "all"):
        chk = p.check if p.check is not None else p.using
        s += f", provided the new row satisfies: {pred(spec, chk, 'the new row')}"
    return s + "."


def prop(spec: Spec, p: Property, short: bool = False) -> str:
    """The property in English; a baseline says it was recorded from the rules as they stood.  With
    `short`, a list of tables in it is a count and the first five (#166)."""
    text = _prop(spec, p, short)
    return f"(Baseline, recorded from today's rules.) {text}" if p.baseline else text


def _on(ts: list[str], short: bool) -> str:
    """Tables after "on" (#167): one by name, many as a count and their names, the first five when short."""
    if len(ts) == 1:
        return ts[0]
    if short and len(ts) > 5:
        return f"{len(ts)} tables ({', '.join(ts[:5])} and {len(ts) - 5} more)"
    return f"{len(ts)} tables ({', '.join(ts)})"


def least_privilege_lines(p: LeastPrivilege, short: bool = False) -> list[str]:
    """One line per role of a `least_privilege` (#167): its command sets, each with its tables."""
    out = []
    for role, tables in p.allowed.items():
        parts = [(f"{', '.join(VERB[c] for c in cmds)} on {_on(ts, short)}" if cmds
                  else f"no access to {_on(ts, short)}") for cmds, ts in _by_commands(tables)]
        out.append(f"{role}: {'; '.join(parts) if parts else 'nothing'}")
    return out


def _by_commands(tables: dict[str, list[str]]) -> list[tuple[tuple[str, ...], list[str]]]:
    """(commands, the tables with exactly those) in the order first met (#166)."""
    groups: dict[tuple[str, ...], list[str]] = {}
    for t, cmds in tables.items():
        groups.setdefault(tuple(cmds), []).append(t)
    return list(groups.items())


def _prop(spec: Spec, p: Property, short: bool = False) -> str:
    if isinstance(p, TenantIsolation):
        cmds = _or([VERB[c] for c in p.commands])
        return (f"Any row of {p.table} a user can {cmds} has {_a(p.column)} among "
                f"{term(spec, p.key)}'s {p.relation}.")
    if isinstance(p, ColumnImmutable):
        return f"No permitted change to a row of {p.table} alters its {p.column}."
    if isinstance(p, MonotoneIn):
        return f"Removing entries from {p.relation} never grants anyone new access."
    if isinstance(p, WriteSubsetRead):
        return f"Whatever a user can insert into or update in {p.table}, that user can also read."
    if isinstance(p, LeastPrivilege):
        parts = [(f"{role} may only {', '.join(VERB[c] for c in cmds)} {_tables(ts, short)}" if cmds
                  else f"{role} has no access to {_tables(ts, short)}")
                 for role, tables in p.allowed.items() for cmds, ts in _by_commands(tables)]
        return "No role gets more than declared: " + "; ".join(parts) + "."
    if isinstance(p, InvariantPreserved):
        labels = []
        for inv in p.invariants:
            if inv.rule is not None:
                r = spec.rule(inv.rule)
                labels.append(f"{inv.rule} ({r.name})")
            else:
                labels.append(f"rows of {inv.table} satisfy {pred(spec, inv.predicate)}")
        return "Every permitted change keeps these true: " + "; ".join(labels) + "."
    if isinstance(p, AlwaysOnUpdate):
        return (f"Every change to a row of {p.table}, by anyone (the roles that bypass the policies included), "
                f"keeps this true: {pred(spec, p.predicate, 'the new row')}.")
    if isinstance(p, ChangesOnly):
        head = f"When {pred(spec, p.when)}, an" if p.when is not None else "An"
        return f"{head} edit of a row of {p.table} by {p.role} changes only the columns {', '.join(p.columns)}."
    if isinstance(p, Custom):
        img = "the new row" if p.command in ("insert", "update") and p.which == "new" else "the row"
        return (f"Whenever {p.role} can {VERB[p.command]} a row of {p.table}, "
                f"{pred(spec, p.goal, img)}.")
    if isinstance(p, RoleSeparation):
        a, b = p.roles
        return f"No row of {p.table} can be {VERB_PAST[p.command]} by both {a} and {b}." if p.command != "insert" \
            else f"No new row of {p.table} can be inserted by both {a} and {b}."
    if isinstance(p, NoAccess):
        who = p.roles[0] if len(p.roles) == 1 else ", ".join(p.roles[:-1]) + " and " + p.roles[-1]
        if not p.except_:
            return f"{who} can reach no row of any table."
        parts = [f"anything on {_tables(ts, short)}" if len(cmds) == 4
                 else f"{' and '.join(VERB[c] for c in cmds)} {_tables(ts, short)}"
                 for cmds, ts in _by_commands(p.except_)]
        return f"{who} can reach no row of any table, except: {'; '.join(parts)}."
    if isinstance(p, MustAllow):
        if p.command == "update":
            return f"{p.role} can change a row of {p.table} whenever {pred(spec, p.when, 'the new row')}."
        img = "the new row" if p.command == "insert" else "the row"
        if _always(p.when):
            return f"{p.role} can {VERB[p.command]} every row of {p.table}."
        return f"{p.role} can {VERB[p.command]} every row of {p.table} where {pred(spec, p.when, img)}."
    raise TypeError(p)


def scenario(spec: Spec, sc) -> str:
    """One paragraph: who, which rows, which memberships."""
    parts = []
    if sc.context:
        ctx = ", ".join(f"{ctx_phrase(spec, k)} is not set" if v is None else f"{ctx_phrase(spec, k)} is {_v(v)}"
                        for k, v in sc.context.items())
        parts.append(ctx)
    for name, r in sc.rows.items():
        vals = ", ".join(f"{k} = {_v(v)}" for k, v in r["values"].items())
        parts.append(f"{_row_label(name)} of {r['table']}" + (f" with {vals}" if vals else ""))
    for name, pairs in sc.relations.items():
        shown = ", ".join(f"({', '.join(_v(x) for x in pair)})" if len(pair) > 1 else _v(pair[0])
                          for pair in pairs) if pairs else "no entries"
        parts.append(f"{name} has {shown}")
    for name, pairs in getattr(sc, "hops", {}).items():
        shown = ", ".join(f"({_v(a)}, {_v(b)})" for a, b in pairs) if pairs else "no rows"
        parts.append(f"{name} has {shown}")
    return "; ".join(parts) + "." if parts else "(no particular data)"


def _row_label(name: str) -> str:
    return {"r": "a row", "new": "the new row", "old": "the existing row", "x": "a row"}.get(
        name, f"row {name}")


def _v(v: Any) -> str:
    if v is None:
        return "empty"
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def identity_lines(spec: Spec) -> list[str]:
    """The identity adapter's trust assumption, stated wherever the spec is explained."""
    from mls.identity import get_adapter

    adapter = get_adapter(spec)
    lines = [f"- identity adapter '{adapter.name}': {adapter.assumption}"]
    if adapter.name == "session_setting":
        lines.append("- a context value whose setting is absent is unknown, so every comparison with it is "
                     "unknown and the row is denied (no context set: denied).")
    if adapter.name == "trusted_function":
        lines.append("- a function that returns NULL makes every comparison with its value unknown, so the row "
                     "is denied (no context set: denied).")
    if (line := optional_line(spec)) is not None:
        lines.append(f"- {line}")
    if (line := open_line(spec)) is not None:
        lines.append(f"- {line}")
    return lines


def open_line(spec: Spec) -> str | None:
    """#169: the roles anyone can obtain a session of, as the spec states it."""
    rs = spec.identity.open
    if not rs:
        return None
    one = len(rs) == 1
    return (f"anyone can obtain a session as {', '.join(rs)} (stated, e.g. an open sign-up): what "
            f"{'that role reaches' if one else 'these roles reach'}, any visitor can reach")


def optional_line(spec: Spec) -> str | None:
    """#75, #98: which context values the proofs take as possibly or never set, for which roles,
    and which as always set.  A value never set in some role's sessions is an assumption about how
    the deployment starts them, which the database does not record."""
    ctx = spec.identity.context
    names = lambda ns: ", ".join(f"@{n}" for n in ns)
    roles = lambda rs: ", ".join(rs)
    clauses = []
    optional = [n for n, cv in ctx.items() if cv.optional]
    if optional:
        clauses.append(f"{names(optional)} may be unset (NULL for a caller who lacks it): the proofs cover "
                       f"that caller too")
    for n, cv in ctx.items():
        if cv.optional_for:
            clauses.append(f"@{n} may be unset (NULL) in sessions of {roles(cv.optional_for)}")
    unset: dict[tuple[str, ...], list[str]] = {}
    for n, cv in ctx.items():
        if cv.unset_for:
            unset.setdefault(tuple(cv.unset_for), []).append(n)
    for rs, ns in unset.items():
        clauses.append(f"{names(ns)} {'is' if len(ns) == 1 else 'are'} never set (NULL) in sessions of "
                       f"{roles(rs)} (an assumption about how the deployment starts those sessions, which the "
                       f"database does not record)")
    if not clauses:
        return None
    rest = [n for n, cv in ctx.items() if cv.availability(None) == "set"]
    return "; ".join(clauses) + (f"; {names(rest)} {'is' if len(rest) == 1 else 'are'} taken as always set"
                                 if rest else "")


def assumption(table: str, a) -> str:
    """One table assumption (D45), as the proof report, drift and explain state it."""
    if isinstance(a, OwnerAssumed):
        return (f"assumed: owner `{a.owner}` of adopted table `{table}` is trusted (an app role that owns the "
                f"table can alter its policies)")
    if isinstance(a, BypassAssumed):
        return f"assumed: role `{a.bypassrls}` has BYPASSRLS, reads and writes `{table}` unfiltered, and is trusted"
    if isinstance(a, RlsAssumed):
        return (f"assumed: row level security is not forced on adopted table `{table}`; its owner bypasses "
                f"every policy and is trusted")
    if isinstance(a, PathAssumed):
        return (f"assumed: {a.bypass} runs as its owner and reads `{table}` without its policies; it is a "
                f"trusted path, and what an app role reaches through it is not covered by the proofs")
    if isinstance(a, InlinedAssumed):
        fn, _, digest = a.inlined.rpartition(" md5 ")
        return (f"assumed: {fn} keeps the body it had when it was imported (md5 {digest}): its calls in the "
                f"policies on `{table}` are read as that body")
    if isinstance(a, DelegateAssumed):
        view, owner, callers = delegation_parts(a.delegate)
        who = "every role" if callers == ["public"] else ", ".join(f"`{r}`" for r in callers)
        return (f"assumed: {who} reach `{table}` through {view}, which runs as its owner `{owner}`; the policies "
                f"bind `{owner}`, so what is proved for `{owner}` holds for them")
    if isinstance(a, TriggerAssumed):
        return f"assumed: on `{table}`, {trigger_phrase(a)}"
    raise TypeError(a)


def trigger_phrase(a) -> str:
    """#170: a trigger assumption in words, without its table."""
    m = TRIGGER.fullmatch(" ".join(a.trigger.split()))
    if m is None:
        return f"trigger {a.trigger}"
    who = "as its owner" if m["definer"] else "with the privileges of the role that fires it"
    writes = f" and writes {', '.join(m['writes'].split(', '))}" if m["writes"] else ""
    return (f"trigger {m['name']} runs {m['function']} {m['timing']} {m['events']} ({m['level']}) {who}{writes}; "
            f"what it does is not modelled by the proofs")


def delegation_parts(text: str) -> tuple[str, str, list[str]]:
    """#92: `view v as owner to r1, r2` as (view path, owner, callers)."""
    m = DELEGATION.fullmatch(" ".join(text.split()))
    return m["view"], m["owner"], [r.strip() for r in m["callers"].split(",")]


def assumption_lines(spec: Spec) -> list[str]:
    """Every table assumption of the spec, in table order (empty for a greenfield spec)."""
    return [assumption(t, a) for t, tb in spec.tables.items() for a in tb.assume]


def _plural(a, tables: str) -> str:
    """#163: one table assumption shared by several tables, `tables` the list already written."""
    if isinstance(a, OwnerAssumed):
        return (f"assumed: owner `{a.owner}` of adopted tables {tables} is trusted (an app role that owns a "
                f"table can alter its policies)")
    if isinstance(a, BypassAssumed):
        return f"assumed: role `{a.bypassrls}` has BYPASSRLS, reads and writes tables {tables} unfiltered, and is trusted"
    if isinstance(a, RlsAssumed):
        return (f"assumed: row level security is not forced on adopted tables {tables}; their owners bypass "
                f"every policy and are trusted")
    if isinstance(a, PathAssumed):
        return (f"assumed: {a.bypass} runs as its owner and reads tables {tables} without their policies; it is "
                f"a trusted path, and what an app role reaches through it is not covered by the proofs")
    if isinstance(a, InlinedAssumed):
        fn, _, digest = a.inlined.rpartition(" md5 ")
        return (f"assumed: {fn} keeps the body it had when it was imported (md5 {digest}): its calls in the "
                f"policies on tables {tables} are read as that body")
    if isinstance(a, DelegateAssumed):
        view, owner, callers = delegation_parts(a.delegate)
        who = "every role" if callers == ["public"] else ", ".join(f"`{r}`" for r in callers)
        return (f"assumed: {who} reach tables {tables} through {view}, which runs as its owner `{owner}`; the "
                f"policies bind `{owner}`, so what is proved for `{owner}` holds for them")
    if isinstance(a, TriggerAssumed):
        return f"assumed: on tables {tables}, {trigger_phrase(a)}"
    raise TypeError(a)


_KINDS = {OwnerAssumed: "owners of adopted tables trusted", BypassAssumed: "roles with BYPASSRLS",
          RlsAssumed: "tables without forced row level security",
          PathAssumed: "trusted paths that read tables without their policies",
          InlinedAssumed: "functions read as the bodies they had when imported",
          DelegateAssumed: "views that lend their owner's access",
          TriggerAssumed: "triggers the proofs do not model"}
SHOWN_PER_KIND = 5


def grouped_assumption_lines(spec: Spec, short: bool = False) -> list[str]:
    """The table assumptions, one line per assumption shared by several tables (#163), in the order
    first met; with `short`, a long table list is its count and the first five, and a kind with more
    than SHOWN_PER_KIND lines shows that many and counts the rest (#165)."""
    groups: dict[str, tuple[object, list[str]]] = {}
    for t, tb in spec.tables.items():
        for a in tb.assume:
            groups.setdefault(json.dumps(a.model_dump(mode="json", by_alias=True), sort_keys=True), (a, []))[1].append(t)
    out = []
    for a, ts in groups.values():
        if len(ts) == 1:
            out.append(assumption(ts[0], a))
        else:
            names = [f"`{t}`" for t in ts]
            listed = (", ".join(names) if not short or len(ts) <= 5
                      else f"{', '.join(names[:5])} and {len(ts) - 5} more ({len(ts)} tables)")
            out.append(_plural(a, listed))
    if not short:
        return out
    kinds = [type(a) for a, _ in groups.values()]
    capped, seen = [], {}
    for k, line in zip(kinds, out):
        seen[k] = seen.get(k, 0) + 1
        if seen[k] <= SHOWN_PER_KIND:
            capped.append(line)
        elif seen[k] == SHOWN_PER_KIND + 1:
            n = kinds.count(k) - SHOWN_PER_KIND
            tables = len({t for a, ts in groups.values() if type(a) is k for t in ts})
            capped.append(f"assumed: {n} more {_KINDS[k]} (on {tables} tables in all; --all lists them)")
    return capped


def _tables(ts: list[str], short: bool) -> str:
    if not short or len(ts) <= 5:
        return ", ".join(ts)
    return f"{len(ts)} tables, {', '.join(ts[:5])} and {len(ts) - 5} more"


def selector_line(spec: Spec, rule_id: str, short: bool = False) -> str:
    """A selector rule (D48) rendered once: what it selects and the tables it expanded into (with
    `short`, a count and the first five)."""
    from mls.spec.selectors import phrase

    return _selected_line(spec.expansions(rule_id), short)


def _selected_line(exp: list, short: bool) -> str:
    """What a selector rule or property selected, from its expansions (#169: properties too)."""
    from mls.spec.selectors import phrase

    if exp[0].applies_to.named is not None:  # #165: the phrase would be the list again
        return f"applies to the tables it names: {_tables([r.table for r in exp], short)}"
    return (f"applies to every governed table that {phrase(exp[0].applies_to)}: "
            f"{_tables([r.table for r in exp], short)}")


def user_keyed(spec: Spec, name: str) -> bool:
    """#55: whether the spec looks the relation up by the current user anywhere (directly, or as
    the base of a composed relation that is).  A relation looked up only by a constant or a column
    (the products in one status, the shop of a rider) is not about users, and its sentence must
    not say it is."""
    from mls.identity.base import get_adapter

    user = {"ctx": get_adapter(spec).user_context_name()}
    found = False

    def walk(x):
        nonlocal found
        if isinstance(x, dict):
            if x.get("relation") == name and x.get("key") == user:
                found = True
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)

    walk(spec.model_dump(by_alias=True, exclude_none=True, include={"rules", "properties"}))
    return found or any(isinstance(r, ComposedRelation) and r.of == name and user_keyed(spec, n)
                        for n, r in spec.relations.items() if n != name)


def _base_key(spec: Spec, name: str) -> str:
    r = spec.relations[name]
    return _base_key(spec, r.of) if isinstance(r, ComposedRelation) else r.key


def composed_line(spec: Spec, name: str) -> str:
    """A composed relation (D56), from the value back to the base relation."""
    r = spec.relations[name]
    up = [f"up {r.up}"] if r.up is not None else []  # #101: the way up a hierarchy
    steps = ", then ".join([r.of] + up + [f"{h.table} ({h.key} → {h.value}{' elements' if h.elements else ''})"
                                          for h in r.through])
    if not r.through:
        who = "a user's" if user_keyed(spec, name) else f"each {_base_key(spec, name)}'s"
        return (f"{steps}: {who} {name} are their {r.of} and every group above one of them in {r.up}.")
    hops = list(reversed(r.through))
    among = f"among that user's {r.of}" + (f" or above one of them in {r.up}" if r.up else "")

    def kept(h) -> str:  # #101: the hop's condition, on its row
        return "" if h.where is None else f" where {pred(spec, h.where, f'the {h.table} row')}"

    phrase = f"the {hops[0].value} of every {hops[0].table} row{kept(hops[0])}"
    for prev, h in zip(hops, hops[1:]):
        # #101: a hop to an array's elements names one element of it
        phrase += f" whose {prev.key} is {'an element of the' if h.elements else 'the'} {h.value} of a {h.table} row{kept(h)}"
    if user_keyed(spec, name):
        return f"{steps}: a user's {name} are {phrase} whose {hops[-1].key} is {among}."
    k = _base_key(spec, name)
    if k is None:  # #63: composed from a set
        return f"{steps}: {name} are {phrase} whose {hops[-1].key} is among the {r.of}."
    return f"{steps}: for each {k}, {name} are {phrase} whose {hops[-1].key} is among the {r.of} for that {k}."


def relation_line(spec: Spec, name: str) -> str:
    """Any relation in one sentence: who belongs to what, read from which table(s)."""
    r = spec.relations[name]
    if isinstance(r, ComposedRelation):
        return composed_line(spec, name)
    cond = "" if r.where is None else f", where {pred(spec, r.where, f'the {r.table} row')}"
    if r.key is None:  # #63: a set of values, no key
        return f"{r.table} ({r.value}): {name} are the {r.value} of every {r.table} row{cond}."
    if user_keyed(spec, name):
        return (f"{r.table} ({r.key} → {r.value}): a user's {name} are the {r.value} of every {r.table} row "
                f"whose {r.key} is that user{cond}.")
    return (f"{r.table} ({r.key} → {r.value}): for each {r.key}, {name} are the {r.value} of every "
            f"{r.table} row with that {r.key}{cond}.")


def spec_summary(spec: Spec, grouped: bool = False, every: bool = False) -> str:
    """The spec in English.  A selector rule is its selector line, then one line per table it
    expands into, or with `grouped` the rule once (said of its first table).  Unless `every`, a list
    of tables is a count and the first five, and table assumptions are capped per kind (#165)."""
    short = not every
    lines = ["# What the rules say", ""]
    seen: set[str] = set()
    for r in spec.rules:
        if r.from_ is not None and r.applies_to is not None:
            if r.from_ not in seen:  # the selector once, then its expansion as a list
                seen.add(r.from_)
                lines.append(f"- **{r.from_}**: {selector_line(spec, r.from_, short=short)}")
                exp = spec.expansions(r.from_)
                if grouped:
                    lines.append(f"  - on each, as on {exp[0].table}: {rule(spec, exp[0])}")
                else:
                    lines += [f"  - **{x.id}**: {rule(spec, x)}" for x in exp]
            continue
        lines.append(f"- **{r.id}**: {rule(spec, r)}")
    lines += ["", "# What is guaranteed (properties)", ""]
    pseen: set[str] = set()
    for p in spec.properties:
        if getattr(p, "from_", None) is not None:  # #169: the selector once, the property as on its first table
            if p.from_ not in pseen:
                pseen.add(p.from_)
                exp = spec.prop_expansions(p.from_)
                lines.append(f"- **{p.from_}**: {_selected_line(exp, short)}")
                lines.append(f"  - on each, as on {exp[0].table}: {prop(spec, exp[0], short)}")
            continue
        if isinstance(p, LeastPrivilege) and p.allowed:  # a heading, then a line per role (#167)
            head = "(Baseline, recorded from today's rules.) " if p.baseline else ""
            lines.append(f"- **{p.id}**: {head}No role gets more than declared:")
            lines += [f"  - {x}" for x in least_privilege_lines(p, short)]
        else:
            lines.append(f"- **{p.id}**: {prop(spec, p, short)}")
    composed = {n: r for n, r in spec.relations.items() if isinstance(r, ComposedRelation)}
    if composed:
        lines += ["", "# Relations read through other tables", ""]
        lines += [f"- **{n}**: {composed_line(spec, n)}" for n in composed]
    limited = [n for n, r in spec.base_relations().items() if r.where is not None]
    if limited:
        lines += ["", "# Relations limited to some rows", ""]
        lines += [f"- **{n}**: {relation_line(spec, n)}" for n in limited]
    if spec.hierarchies:
        lines += ["", "# Group hierarchies", ""]
        for name, h in spec.hierarchies.items():
            lines.append(f"- **{name}**: rows of {h.table} form a tree ({h.parent} points to the parent "
                         f"{h.id}) at most {h.max_depth} levels deep; a parent never changes; a user "
                         f"belongs to the groups listed in {h.members} and to everything below them.")
    if spec.enums:
        lines += ["", "# Fixed sets of values", ""]
        for name, labels in spec.enums.items():
            cols = [f"{t}.{c}" for t, tb in spec.tables.items() for c, col in tb.columns.items() if col.enum == name]
            lines.append(f"- **{name}**: {', '.join(repr(x) for x in labels)}"
                         + (f" (the values of {', '.join(cols)})" if cols else ""))
    if spec.opaques:
        lines += ["", "# Unverified SQL blocks", ""]
        for name, o in spec.opaques.items():
            on = o.table if o.table is not None else "each of " + _tables(spec.opaque_tables(name), short)
            if o.means is not None:  # #168
                lines.append(f"- **{name}** on {on}: `{o.sql}`, declared to mean: {pred(spec, o.means)} (the "
                             f"prover uses the meaning; proofs that use it are conditional on it, and "
                             f"mls test --meanings compares it with the SQL)")
            else:
                lines.append(f"- **{name}** on {on}: `{o.sql}` (not checked by the prover; "
                             f"proofs that use it are conditional on it)")
    lines += ["", "# Identity", "", *identity_lines(spec)]
    adopted = [t for t, tb in spec.tables.items() if tb.mode == "adopted"]
    observed = [t for t, tb in spec.tables.items() if tb.mode == "observed"]
    if adopted or observed:
        lines += ["", "# Tables MLS did not create", ""]
        if adopted:
            lines.append(f"- adopted (exist already; MLS adds rules to them): {_tables(adopted, short)}")
        if observed:
            lines.append(f"- observed (in the schema, not governed by any rule): {_tables(observed, short)}")
        lines += [f"- {a}" for a in grouped_assumption_lines(spec, short)]
    return "\n".join(lines) + "\n"
