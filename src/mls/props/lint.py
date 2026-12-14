"""Policy-set hygiene (D49): findings of `mls lint`, never verdicts of `mls prove`.

- exposure (#150): a role whose sessions never have any of the context values (a visitor with no
  current user: every value is `unset for` it) is admitted rows of a governed table.  Three cases: every row (each side of the command's
  effective predicate is valid), rows by their own data (admitted with every opaque block
  UNKNOWN, the least any block can admit), or only through an opaque block (the finding says it
  cannot be checked).  A policy whose name mentions another of the spec's roles is pointed out.
- coverage: a column rule whose role has no permissive policy for the access it grants (the
  grant is dead); a governed table on which no role has any permissive policy; an `observed`
  table a selector would match (D48) or that has the column a `tenant_isolation` property names.
- contradiction: a policy whose `using` (or `check`) no stored row can satisfy: it never admits
  a row (the witness obligation of D40 applied to every policy).
- subsumption: permissive `p1`, `p2` on the same table and role, `p2`'s commands within
  `p1`'s, with `T(p2) → T(p1)` valid under the stored-row constraints on the (T, F) encoding.
  The two-valued check (`p2 ∧ ¬p1` UNSAT) is wrong where `p1` is UNKNOWN on a row `p2` admits.
- redundancy: a policy whose removal leaves the effective predicate (`props/effective.py`)
  equivalent for every command and side it takes part in, on its table and on the tables of
  the relations it reads.  Policies already reported as subsumed are not checked again.

A finding whose proof relies on an opaque block is conditional on it, as proofs are.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from mls.logic.solve import solve
from mls.logic.term import FALSE, TRUE, Term, and_, implies
from mls.logic.tvl import Encoder, free_opaques, unknown_opaques
from mls.props.effective import (
    _and, _or, all_policies, effective, policies_for, policy_expr, relations_of, row_constraints,
)
from mls.props.obligations import (
    Obligation, _rows_for, bool_row_axioms, enum_row_axioms, net_terms, relation_axioms,
)
from mls.spec.model import PolicyRule, Pred, Spec, TenantIsolation
from mls.spec.selectors import phrase, selected

COMMANDS = ("select", "insert", "update", "delete")
# every finding kind; the order findings print in is a content pack's (#171: `mls.packs`)
KINDS = ("exposure", "bypass", "membership", "claim", "definer", "opaque", "contradiction", "subsumption", "redundancy", "coverage")
SHARED = 20  # #153: an opaque block's SQL on at least this many tables is reported once
SHOWN = 5  # per kind, without --all


@dataclass
class Finding:
    kind: str
    table: str
    message: str
    rules: list[str] = field(default_factory=list)
    conditional_on: list[str] = field(default_factory=list)
    # #158: how the finding was established, for the kinds that have one (LEVELS): unconditional,
    # conditional (on the data), or only through an opaque block
    level: str | None = None
    # #171: the facts a content pack's annotations read (`{name}` in their text), and what it attached
    facts: dict = field(default_factory=dict)
    notes: list[tuple[str, str]] = field(default_factory=list)
    source: str | None = None  # #173: the pack that derived this finding (None: the engine's)

    def __str__(self) -> str:
        cond = f" (conditional on opaque block{'s' if len(self.conditional_on) > 1 else ''} " \
               f"{', '.join(self.conditional_on)})" if self.conditional_on else ""
        return f"{self.kind}: {self.message}{''.join(s + t for s, t in self.notes)}{cond}"

    def to_dict(self) -> dict:
        """The engine's message and facts; the pack's annotations apart (`annotations`)."""
        return {"kind": self.kind, "table": self.table, "message": self.message, "rules": self.rules,
                "conditional_on": self.conditional_on, **({"level": self.level} if self.level else {}),
                "facts": self.facts, "annotations": [t for _, t in self.notes],
                "source": f"pack {self.source}" if self.source else "engine"}


def _label(p: PolicyRule) -> str:
    return f"policy {p.id} ({p.name})"


def _commands(p: PolicyRule) -> tuple[str, ...]:
    return COMMANDS if p.command == "all" else (p.command,)


def _sides(cmd: str) -> list[tuple[str, str]]:
    """(which, row image) pairs a command evaluates."""
    return {"select": [("using", "r")], "delete": [("using", "old")], "insert": [("check", "new")],
            "update": [("using", "old"), ("check", "new")]}[cmd]


def _rows(cmd: str) -> list[str]:
    return [img for _, img in _sides(cmd)]


class _Prover:
    """Validity under the stored-row constraints, on the three-valued encoding."""

    def __init__(self, spec: Spec, timeout_ms: int):
        self.spec = spec
        self.timeout_ms = timeout_ms

    def base(self, enc: Encoder, table: str, rows: list[str]) -> list[Term]:
        return [*relation_axioms(self.spec, enc),
                *[enc.T(row_constraints(self.spec, table), r, table) for r in rows],
                *enum_row_axioms([enc], {r: table for r in rows}), *bool_row_axioms([enc], {r: table for r in rows})]

    def unsat(self, enc: Encoder, assumptions: list[Term]) -> bool | None:
        res = solve(assumptions + enc.side_conditions, FALSE, self.timeout_ms)
        return None if res.status == "unknown" else res.proved

    def valid(self, enc: Encoder, assumptions: list[Term], goal: Term) -> bool | None:
        res = solve(assumptions + enc.side_conditions, goal, self.timeout_ms)
        return None if res.status == "unknown" else res.proved


def _needed(deps: set[str], holds) -> list[str]:
    """The blocks a finding depends on (#27): one it still holds without, every occurrence an
    independent unconstrained value, is dropped.  `holds()` re-asks the question."""
    out = []
    for d in sorted(deps):
        with free_opaques({d}):
            if holds() is not True:
                out.append(d)
    return out


# ----------------------------------------------------------------------------- coverage
def coverage(spec: Spec) -> list[Finding]:
    out: list[Finding] = []
    perm = {(p.table, p.role, c) for p in all_policies(spec) if p.mode == "permissive" for c in _commands(p)}
    for cr in spec.column_rules():
        cmds = ("select",) if cr.access == "read" else ("update",) if cr.when is not None else ("insert", "update")
        if not any((cr.table, cr.role, c) in perm for c in cmds):
            out.append(Finding("coverage", cr.table,
                               f"column rule {cr.id}{f' ({cr.name})' if cr.name else ''} limits what {cr.role} may "
                               f"{cr.access} on "
                               f"{cr.table}, but no permissive policy lets {cr.role} "
                               f"{' or '.join(cmds)} there: the grant is dead", [cr.id]))
    for name in spec.governed():
        if not any(t == name for t, _, _ in perm):
            out.append(Finding("coverage", name,
                               f"no role has a permissive policy on {name}: row level security is enabled and "
                               f"nobody can select, insert, update or delete"))
    observed = [n for n, t in spec.tables.items() if t.mode == "observed"]
    if observed:
        seen: set[str] = set()
        for r in spec.rules:
            if r.from_ is None or r.applies_to is None or r.from_ in seen:
                continue
            seen.add(r.from_)
            for t in selected(r.applies_to, spec, observed=True):
                if t in observed:
                    out.append(Finding("coverage", t,
                                       f"observed table {t} matches the selector of rule {r.from_} "
                                       f"({phrase(r.applies_to)}) but is not governed", [r.from_],
                                       facts={"observed_selector": True}))
        for p in spec.properties:
            if isinstance(p, TenantIsolation):
                for t in observed:
                    if p.column in spec.tables[t].columns:
                        out.append(Finding("coverage", t,
                                           f"observed table {t} has column {p.column}, which property {p.id} "
                                           f"names as the tenant column of {p.table}",
                                           facts={"observed_tenant": True}))
    return out


# ----------------------------------------------------------------------------- contradiction
def contradiction(spec: Spec, prover: _Prover) -> list[Finding]:
    out: list[Finding] = []
    for p in spec.policies():
        sides: list[tuple[str, str, Pred]] = []
        if p.command != "insert" and p.using is not None:
            sides.append(("using", "r" if p.command == "select" else "old", p.using))
        if p.command in ("insert", "update", "all") and p.check is not None:
            sides.append(("check", "new", p.check))
        if p.command == "insert" and p.check is None and p.using is not None:
            sides.append(("check", "new", p.using))
        for which, img, expr in sides:
            def ask(img=img, expr=expr) -> tuple[bool | None, set[str]]:
                enc = Encoder(spec)
                return prover.unsat(enc, [*prover.base(enc, p.table, [img]), enc.T(expr, img, p.table)]), \
                    set(enc.opaque_deps)

            res, deps = ask()
            if res:
                out.append(Finding("contradiction", p.table,
                                   f"{_label(p)} never admits a row: its {which} cannot be TRUE on any row "
                                   f"that satisfies the constraints of {p.table}", [p.id],
                                   _needed(deps, lambda: ask()[0])))
    return out


# ----------------------------------------------------------------------------- subsumption
def _implied(spec: Spec, prover: _Prover, table: str, weaker: PolicyRule, stronger: PolicyRule,
             cmds: tuple[str, ...]) -> tuple[bool | None, set[str]]:
    """T(stronger) → T(weaker) on every side the commands evaluate, under the constraints."""
    deps: set[str] = set()
    sides = {(which, img) for c in cmds for which, img in _sides(c)}
    for which, img in sorted(sides):
        s, w = policy_expr(stronger, which), policy_expr(weaker, which)
        if s is None or w is None:
            return False, deps
        enc = Encoder(spec)
        ok = prover.valid(enc, [*prover.base(enc, table, [img]), enc.T(s, img, table)], enc.T(w, img, table))
        deps |= enc.opaque_deps
        if not ok:
            return ok, deps
    return True, deps


def subsumption(spec: Spec, prover: _Prover, skip: set[str] = frozenset()) -> list[Finding]:
    out: list[Finding] = []
    perm = [p for p in spec.policies() if p.mode == "permissive" and p.id not in skip]
    done: set[tuple[str, str]] = set()
    subsumed: set[str] = set()  # reported once: by the first policy that subsumes it
    for i, p1 in enumerate(perm):
        for p2 in perm[i + 1:]:
            if (p1.table, p1.role) != (p2.table, p2.role) or p1.id in subsumed or p2.id in subsumed:
                continue
            c1, c2 = set(_commands(p1)), set(_commands(p2))
            # the policy whose commands lie within the other's is the candidate
            pairs = [(p1, p2)] if c2 <= c1 else []
            if c1 <= c2:
                pairs.append((p2, p1))
            for wide, narrow in pairs:
                if (wide.id, narrow.id) in done:
                    continue
                ok, deps = _implied(spec, prover, p1.table, wide, narrow, _commands(narrow))
                if ok:
                    done.add((wide.id, narrow.id))
                    subsumed.add(narrow.id)
                    back, _ = _implied(spec, prover, p1.table, narrow, wide, _commands(narrow)) \
                        if _commands(wide) == _commands(narrow) else (False, set())
                    if back:
                        done.add((narrow.id, wide.id))
                        subsumed.add(wide.id)
                        msg = (f"{_label(narrow)} and {_label(wide)} on {p1.table} admit the same rows for "
                               f"{p1.role}: one of them is enough")
                    else:
                        msg = (f"{_label(narrow)} is subsumed by {_label(wide)} on {p1.table}: every row it "
                               f"admits to {p1.role}, the other admits too")
                    needed = _needed(deps, lambda: _implied(spec, prover, p1.table, wide, narrow,
                                                            _commands(narrow))[0])
                    out.append(Finding("subsumption", p1.table, msg, [narrow.id, wide.id], needed))
                    break
    return out


# ----------------------------------------------------------------------------- redundancy
def _equivalent(spec: Spec, without: Spec, prover: _Prover, table: str, role: str, cmd: str, which: str,
                img: str) -> tuple[bool | None, set[str]]:
    e1, e2 = effective(spec, table, role, cmd, which), effective(without, table, role, cmd, which)
    if e1 == e2:
        return True, set()
    enc = Encoder(spec)
    base = prover.base(enc, table, [img])
    t1, t2 = enc.T(e1, img, table), enc.T(e2, img, table)
    ok = prover.valid(enc, base, and_(implies(t1, t2), implies(t2, t1)))
    return ok, set(enc.opaque_deps)


def redundancy(spec: Spec, prover: _Prover, skip: set[str] = frozenset()) -> list[Finding]:
    out: list[Finding] = []
    for p in spec.policies():
        if p.id in skip:
            continue
        without = spec.model_copy(update={"rules": [r for r in spec.rules if r.id is not p.id and r.id != p.id]})
        cases = [(p.table, c, which, img) for c in _commands(p) for which, img in _sides(c)]
        for rel in sorted(relations_of(spec, p.using) | relations_of(spec, p.check)):
            cases.append((spec.relations[rel].table, "select", "using", "r"))
        deps: set[str] = set()
        redundant = True
        for table, cmd, which, img in cases:
            ok, d = _equivalent(spec, without, prover, table, p.role, cmd, which, img)
            deps |= d
            if not ok:
                redundant = False
                break
        if redundant:
            deps = _needed(deps, lambda: all(_equivalent(spec, without, prover, *c[:1], p.role, *c[1:])[0]
                                             for c in cases))
            what = ", ".join(_commands(p))
            out.append(Finding("redundancy", p.table,
                               f"{_label(p)} on {p.table} is redundant: without it {p.role} can {what} exactly "
                               f"the same rows", [p.id], deps))
    return out


# ----------------------------------------------------------------------------- exposure
def contextless_roles(spec: Spec) -> list[str]:
    """The roles whose sessions never have any of the spec's context values (each `unset for` it):
    a visitor with no current user.  A role that only may lack them (an optional value) is not one:
    its sessions normally have them.  A platform's service roles are trusted (#68)."""
    from mls.identity.base import bounded_roles

    ctx = spec.identity.context
    if not ctx:
        return []
    return [r for r in bounded_roles(spec) if all(cv.availability(r) == "unset" for cv in ctx.values())]


def _contextless(spec: Spec, role: str) -> Encoder:
    return Encoder(spec, role=role, ctx_nulls={n: TRUE for n in spec.identity.context})


def _holds(spec: Spec, table: str, cmd: str, enc: Encoder, assumptions: list[Term], goal: Term,
           timeout_ms: int) -> bool | None:
    """`goal` follows from the assumptions over valid rows of the command's images."""
    rows = _rows_for(cmd, table)
    base = [*relation_axioms(spec, enc), *[enc.T(row_constraints(spec, table), r, table) for r in rows]]
    ob = Obligation("lint", "", base + assumptions, goal, dict(rows), [], [enc]).finish()
    res = solve(ob.assumptions, ob.goal, timeout_ms)
    return None if res.status == "unknown" else res.proved


def _sides_of(spec: Spec, table: str, role: str, cmd: str, perm: list[PolicyRule]) -> list[tuple[Pred, str]]:
    """The command's sides with only the permissive policies `perm` (the restrictive ones all)."""
    ps = policies_for(spec, table, role, cmd)
    out = []
    for which, img in _sides(cmd):
        rest = [e for p in ps if p.mode == "restrictive" and (e := policy_expr(p, which)) is not None]
        out.append((_and(_or(*[e for p in perm if (e := policy_expr(p, which)) is not None]), *rest), img))
    return out


def _exposure_case(spec: Spec, table: str, role: str, cmd: str, timeout_ms: int
                   ) -> tuple[str, list[PolicyRule], list[str]] | None:
    """(case, the policies that admit, opaque blocks) for a contextless session of `role`, or None
    when it is admitted no row.  case: "every" | "data" | "opaque"."""
    perm = [p for p in policies_for(spec, table, role, cmd) if p.mode == "permissive"]
    if not perm:
        return None

    def admits(only: list[PolicyRule] | None = None) -> bool:
        enc = _contextless(spec, role)
        if only is None:
            term = net_terms(spec, table, role, cmd, enc)[1]
        else:
            term = and_(*[enc.T(q, img, table) for q, img in _sides_of(spec, table, role, cmd, only)])
        return _holds(spec, table, cmd, enc, [term], FALSE, timeout_ms) is False

    def every(only: list[PolicyRule]) -> tuple[bool | None, set[str]]:
        enc = _contextless(spec, role)
        goal = and_(*[enc.T(q, img, table) for q, img in _sides_of(spec, table, role, cmd, only)])
        return _holds(spec, table, cmd, enc, [], goal, timeout_ms), set(enc.opaque_deps)

    if not admits():
        return None
    ok, deps = every(perm)
    if ok:
        alone = [p for p in perm if every([p])[0]] or perm
        return "every", alone, _needed(deps, lambda: every(perm)[0])
    with unknown_opaques():
        if admits():
            return "data", [p for p in perm if admits([p])], []
    enc = _contextless(spec, role)
    for q, img in _sides_of(spec, table, role, cmd, perm):
        enc.T(q, img, table)
    return "opaque", [p for p in perm if admits([p])], sorted(enc.opaque_deps)


def _verbs(cmds: list[str]) -> str:
    return cmds[0] if len(cmds) == 1 else f"{', '.join(cmds[:-1])} and {cmds[-1]}"


def _misnamed(spec: Spec, p: PolicyRule) -> str | None:
    """Another of the spec's roles that the policy's name mentions, when it does not name its own."""
    def says(role: str) -> bool:  # import spells a policy's name with `_` for anything else
        return any(re.search(rf"(?<![A-Za-z0-9]){re.escape(n)}(?![A-Za-z0-9])", p.name, re.I) is not None
                   for n in {role, re.sub(r"[^A-Za-z0-9_]", "_", role)})

    if says(p.role):
        return None
    return next((r for r in spec.roles if r != p.role and says(r)), None)


def exposure(spec: Spec, timeout_ms: int = 20000) -> list[Finding]:
    out: list[Finding] = []
    names = [f"@{n}" for n in spec.identity.context]
    values = names[0] if len(names) == 1 else f"any of {', '.join(names)}"
    for role in contextless_roles(spec):
        who = f"{role}, whose sessions never have {values},"
        for table in spec.governed():
            groups: dict[tuple, list[str]] = {}
            for cmd in COMMANDS:
                case = _exposure_case(spec, table, role, cmd, timeout_ms)
                if case is not None:
                    kind, ps, deps = case
                    groups.setdefault((kind, tuple(p.id for p in ps), tuple(deps)), []).append(cmd)
            for (kind, ids, deps), cmds in groups.items():
                ps = [next(p for p in all_policies(spec) if p.id == i) for i in ids]
                labels = ", ".join(_label(p) for p in ps)
                verbs = _verbs(cmds)
                if kind == "every":
                    msg = f"{who} can {verbs} every row of {table}: {labels}"
                elif kind == "data":
                    msg = f"{who} can {verbs} rows of {table} by their own data alone: {labels}"
                else:
                    block = f"opaque block{'s' if len(deps) > 1 else ''} {', '.join(deps)}"
                    msg = (f"{who} may be able to {verbs} rows of {table}" + (f" through {labels}" if labels else "")
                           + f": that depends on {block}, which MLS cannot read, so it is not checked")
                misnamed = [{"policy": p.id, "other": other, "role": role} for p in ps
                            if (other := _misnamed(spec, p)) is not None]
                level = {"every": "unconditional", "data": "conditional"}.get(kind, "opaque")
                out.append(Finding("exposure", table, msg, list(ids), list(deps) if kind == "every" else [], level,
                                   {"role": role, "commands": cmds, "misnamed": misnamed,
                                    "open": role in spec.identity.open}))
    return out


# ----------------------------------------------------------------------------- bypass
def session_calls(spec: Spec) -> dict[str, str]:
    """The functions the identity adapter compiles context values to (`auth.uid` -> uid), by name."""
    from mls.identity import get_adapter

    a, out = get_adapter(spec), {}
    for n in spec.identity.context:
        for c in re.findall(r"([A-Za-z_][\w.]*)\s*\(", a.ctx_sql(n)):
            if c.lower() not in ("select", "nullif", "coalesce", "current_setting", "cast"):
                out.setdefault(c.lower(), n)
    return out


def _filters(spec: Spec, f: dict, table: str) -> list:
    from mls.pg.funcfacts import filters

    cols = {t: set(spec.tables[t].columns) for t in spec.governed()}
    found = filters(f["body"], f["language"] or "sql", f["params"], cols, "public", session_calls(spec))
    return [x for x in found if x.table == table]


def function_filter_facts(spec: Spec, f: dict, table: str) -> list[str]:
    """#170: what a bypass function's statements on `table` filter by (`funcfacts.filters`)."""
    from mls.pg.funcfacts import fact

    return [fact(f["path"].removeprefix("function "), x) for x in _filters(spec, f, table)]


def function_filter_data(spec: Spec, f: dict, table: str) -> dict:
    """#173: the same, as facts a pack reads: the comparisons with a parameter and with a session
    value, whether it reads a session value at all (a filter or an inserted value)."""
    def text(c, op, kind, what):
        return f"{c} {op} {kind} {what}" if kind in ("parameter", "variable", "constant") else f"{c} {op} {what}"

    xs = _filters(spec, f, table)
    params = [text(*c) for x in xs for c in x.compares if c[2] == "parameter"]
    session = [text(*c) for x in xs for c in x.compares if c[2] == "session"]
    reads = bool(session) or any(k == "session" for x in xs for _, k, _ in x.inserts)
    return {"parameter_compares": params, "session_compares": session, "parameter_filter": bool(params),
            "reads_session": reads, "unread": sum(x.unread for x in xs)}


def bypass_findings(spec: Spec, paths: dict[str, list[dict]]) -> list[Finding]:
    """The live bypass paths (D54, `catalog.bypass_paths`) a governed table does not assume: a view
    or function that reaches its rows without its policies.  What drift reports as hardening."""
    from mls.pg.drift import _who, path_key
    from mls.spec.model import PathAssumed

    out = []
    contextless = set(contextless_roles(spec))
    for t, found in paths.items():
        assumed = {path_key(a.bypass) for a in spec.tables[t].assume if isinstance(a, PathAssumed)}
        rels = relation_readers(spec).get(t, ([], []))[0]
        names = f"relation{'s' if len(rels) > 1 else ''} {', '.join(rels)} read{'' if len(rels) > 1 else 's'}"
        for f in found:
            if f["kind"] == "delegation" or path_key(f["path"]) in assumed:
                continue
            msg = f"{f['path']} reaches the rows of {t} without its policies, used by {_who(f)}"
            if rels and f.get("writes"):  # #152: what the function checks decides who joins
                msg += (f"; it writes this table, which {names}, so whoever can call it gets the access the "
                        f"policies grant through {'them' if len(rels) > 1 else 'it'} if its own checks let them")
            elif rels:
                msg += f"; {names} this table, so the path can change whom the policies admit"
            data = {}
            if f["kind"] == "function" and f.get("body") is not None:  # #170: what its filter on t reads
                msg += "".join(f"; {x}" for x in function_filter_facts(spec, f, t))
                data = function_filter_data(spec, f, t)
            visitors = [r for r in f["roles"] if r in contextless]
            if visitors:
                msg += (f"; {', '.join(visitors)}, whose sessions never have a current user, "
                        f"{'is' if len(visitors) == 1 else 'are'} among its users")
            out.append(Finding("bypass", t, msg, facts={
                "path": f["path"], "kind": f["kind"], "roles": f["roles"], "writes": bool(f.get("writes")),
                "function": f["path"].removeprefix("function ") if f["kind"] == "function" else "",
                "visitor_callers": visitors, "open_callers": [r for r in f["roles"] if r in spec.identity.open],
                **data}))
    return out


# ----------------------------------------------------------------------------- membership (#153)
def relation_readers(spec: Spec) -> dict[str, tuple[list[str], list[str]]]:
    """Per table a base relation reads: (the relations, the governed tables whose policies read one)."""
    by_table: dict[str, list[str]] = {}
    for name, r in spec.base_relations().items():
        by_table.setdefault(r.table, []).append(name)
    readers: dict[str, set[str]] = {t: set() for t in by_table}
    for p in spec.policies():
        rels = relations_of(spec, p.using) | relations_of(spec, p.check)
        for t, names in by_table.items():
            if rels & set(names):
                readers[t].add(p.table)
    return {t: (names, sorted(readers[t])) for t, names in by_table.items()}


def ctx_sides(spec: Spec) -> dict[str, set[str]]:
    """Per base relation, the sides ("key", "value") its memberships in policies fill with a
    context value."""
    from mls.props.effective import members_in
    from mls.spec.model import CtxRef

    out: dict[str, set[str]] = {}
    for p in spec.policies():
        for m in members_in(p.using, []) + members_in(p.check, []):
            for side, term in (("key", m.key), ("value", m.value)):
                if isinstance(term, CtxRef):
                    out.setdefault(m.relation, set()).add(side)
    return out


def membership(spec: Spec, timeout_ms: int = 20000) -> list[Finding]:
    """A role that can write a row of a base relation's table that adds a pair holding its own
    context value (`user_id = @uid`), one the relation did not hold, grants itself what the relation
    grants on every table whose policies read it.  Asked per relation, role and write command:
    the role's write admitted (`net_terms`, its context availability), the written row's key or
    value equal to a context value of its type, the pair not a fact before, the relation's
    condition TRUE of the row.  A team admin adding someone else, or a member writing a membership
    they hold, is no finding.  Admitted only through an opaque block is said to be unchecked."""
    from mls.identity.base import bounded_roles
    from mls.spec.model import ColRef, Cmp, CtxRef, Member, MemberBody, NewRef, OldRef

    out = []
    readers = relation_readers(spec)
    for name, rel in spec.base_relations().items():
        t = rel.table
        guarded = readers.get(t, ([], []))[1]
        if t not in spec.governed() or not guarded:
            continue
        table = spec.tables[t]
        cols = table.columns

        def alone_unique(c: str) -> bool:
            return table.primary_key == [c] or [c] in table.unique

        # a side of the pair the policies fill with a context value (`machines(@uid, id)`: the key):
        # (that column, the other one)
        keyed = ctx_sides(spec).get(name, set())
        sides = [(c, o) for c, o, side in ((rel.key, rel.value, "key"), (rel.value, rel.key, "value"))
                 if c is not None and side in keyed]
        if not sides:
            continue
        pair = Member(member=MemberBody(relation=name, key=None if rel.key is None else ColRef(col=rel.key),
                                        value=ColRef(col=rel.value)))
        for role in bounded_roles(spec):
            for cmd in ("insert", "update"):
                if not any(q.mode == "permissive" for q in policies_for(spec, t, role, cmd)):
                    continue
                for c, o in sides:
                    # the other column a key of its own: an insert makes a new object (its owner is no
                    # escalation); an update counts only if it keeps the object and puts the caller on it
                    if o is not None and alone_unique(o) and cmd == "insert":
                        continue
                    mine = [Cmp.model_construct(cmp=(ColRef(col=c), "=", CtxRef(ctx=n)))
                            for n, cv in spec.identity.context.items() if not cv.array and cv.type == cols[c].type]
                    same = (Cmp.model_construct(cmp=(NewRef(new=o), "=", OldRef(old=o)))
                            if o is not None and alone_unique(o) else None)

                    def grants() -> tuple[bool, set[str]]:
                        enc = Encoder(spec, role=role)
                        terms = [net_terms(spec, t, role, cmd, enc)[1], enc.T(_or(*mine), "new", t),
                                 enc.tf(pair, "new", t)[1]]
                        if rel.where is not None:
                            terms.append(enc.T(rel.where, "new", t))
                        if same is not None:
                            terms.append(enc.T(same, "new", t))
                        return _holds(spec, t, cmd, enc, terms, FALSE, timeout_ms) is False, set(enc.opaque_deps)

                    may, deps = grants()
                    if not may:
                        continue
                    with unknown_opaques():
                        sure = grants()[0]
                    ids = [q.id for q in policies_for(spec, t, role, cmd) if q.mode == "permissive"]
                    shown = ", ".join(guarded[:5]) + (f" and {len(guarded) - 5} more" if len(guarded) > 5 else "")
                    own = sorted({f"@{m.cmp[2].ctx}" for m in mine})
                    head = (f"{role} can {cmd} a row of {t}" if sure else
                            f"{role} may be able to {cmd} a row of {t} (it depends on opaque block"
                            f"{'s' if len(deps) > 1 else ''} {', '.join(sorted(deps))}, which MLS cannot read)")
                    what = (f"that puts its own {' or '.join(own)} into relation {name} as a pair it did not hold"
                            if same is None else
                            f"that puts its own {' or '.join(own)} on an existing {o} of relation {name}")
                    out.append(Finding("membership", t,
                                       f"{head} {what}: a user can grant themselves what {name} grants, on "
                                       f"{len(guarded)} table{'s' if len(guarded) > 1 else ''} ({shown})", ids,
                                       level="unconditional" if sure else "opaque",
                                       facts={"role": role, "relation": name, "command": cmd,
                                              "open": role in spec.identity.open}))
                    break
    return out + trigger_writers(spec)


def trigger_writers(spec: Spec) -> list[Finding]:
    """#170: a trigger the spec states (a table's `trigger` assumption) whose function runs as its owner
    and writes a table a relation reads: whoever may fire it makes it write there, which the proofs do
    not model.  The roles named are those with a permissive policy for one of its events."""
    from mls.spec.model import TRIGGER, TriggerAssumed

    readers = relation_readers(spec)
    out = []
    for t in spec.governed():
        for a in spec.tables[t].assume:
            m = TRIGGER.fullmatch(" ".join(a.trigger.split())) if isinstance(a, TriggerAssumed) else None
            if m is None or not m["definer"] or not m["writes"]:
                continue
            events = [c for c in ("insert", "update", "delete") if re.search(rf"\b{c}\b", m["events"])]
            firing = sorted({r for c in events for r in spec.roles
                             if any(p.mode == "permissive" for p in policies_for(spec, t, r, c))})
            for w in m["writes"].split(", "):
                rels, guarded = readers.get(w.strip('"'), ([], []))
                if not rels:
                    continue
                names = ", ".join(rels)
                who = (f"{', '.join(firing)} may {' or '.join(events)} rows of {t} and so fire it" if firing
                       else f"no role of the spec may {' or '.join(events)} rows of {t}")
                shown = ", ".join(guarded[:5]) + (f" and {len(guarded) - 5} more" if len(guarded) > 5 else "")
                out.append(Finding("membership", t,
                                   f"trigger {m['name']} on {t} runs {m['function']} as its owner and writes {w}, "
                                   f"which relation{'s' if len(rels) > 1 else ''} {names} read"
                                   f"{'' if len(rels) > 1 else 's'}: {who}; what it writes is not modelled"
                                   + (f", and the policies of {len(guarded)} table{'s' if len(guarded) > 1 else ''} "
                                      f"({shown}) read {'them' if len(rels) > 1 else 'it'}" if guarded else ""),
                                   level="opaque"))
    return out


# ----------------------------------------------------------------------------- shared opaque blocks (#153)
def shared_opaques(spec: Spec, threshold: int = SHARED) -> list[Finding]:
    """Opaque blocks whose SQL is the same on `threshold` or more tables (the table's own name read
    as a placeholder): one finding for the lot, not one per table."""
    groups: dict[str, list[str]] = {}
    on: dict[str, list[str]] = {n: spec.opaque_tables(n) for n in spec.opaques}
    for name, o in spec.opaques.items():
        if not any(t in spec.governed() for t in on[name]):
            continue
        sql = " ".join(o.sql.split()).lower()
        if o.table is not None:
            sql = re.sub(rf"(?<![\w\"]){re.escape(o.table)}(?![\w\"])", "<table>", sql)
        groups.setdefault(sql, []).append(name)
    out = []
    for sql, names in groups.items():
        tables = sorted({t for n in names for t in on[n]})
        if len(tables) < threshold:
            continue
        calls = sorted(set(re.findall(r"([a-z_][\w.]*)\s*\(", sql)) - {"exists", "coalesce", "any", "all", "array",
                                                                             "select", "in", "not", "and", "or"})
        helper = f"; it calls {', '.join(calls)}" if calls else ""
        shown = ", ".join(tables[:5]) + (f" and {len(tables) - 5} more" if len(tables) > 5 else "")
        out.append(Finding("opaque", tables[0],
                           f"{len(tables)} tables ({shown}) depend on the same opaque SQL `{sql}`, which MLS cannot "
                           f"read: every proof about them is conditional on it{helper}",
                           facts={"calls": calls, "one_call": len(calls) == 1, "calls_many": len(calls) > 1}))
    return out


# ----------------------------------------------------------------------------- identity claims (#154)
def _ctx_names(x, out: set[str]) -> set[str]:
    if isinstance(x, dict):
        for k, v in x.items():
            if k == "ctx" and isinstance(v, str):
                out.add(v)
            elif k == "opaque" and isinstance(v, str):
                out.add("opaque:" + v)
            else:
                _ctx_names(v, out)
    elif isinstance(x, list):
        for v in x:
            _ctx_names(v, out)
    return out


def claims(spec: Spec) -> list[Finding]:
    """Policies that rest on a claim the user influences, as the identity adapter classes it
    (`claim_trust`): one the user sets directly (`user_metadata`) first, then one sound only under
    the identity service's settings (an email address), with the settings to verify.  Read from the
    context values the policies name and the SQL of the opaque blocks they read."""
    from mls.identity.base import get_adapter

    adapter = get_adapter(spec)
    ctx = spec.identity.context
    uses: dict[str, list] = {}  # claim source -> [(policy, through)]
    for p in spec.policies():
        names = _ctx_names(p.model_dump(mode="json", by_alias=True, exclude_none=True), set())
        sources: dict[str, str] = {}
        for n in sorted(names):
            if n.startswith("opaque:"):
                o = spec.opaques.get(n[7:])
                if o is None:
                    continue
                for c in o.context:
                    if c in ctx:
                        sources.setdefault(ctx[c].source, f"@{c}")
                for src in adapter.sql_claims(o.sql):
                    sources.setdefault(src, f"opaque block {n[7:]}")
            elif n in ctx:
                sources.setdefault(ctx[n].source, f"@{n}")
        for src, via in sources.items():
            uses.setdefault(src, []).append((p, via))
    out = []
    for src, ps in uses.items():
        trust = adapter.claim_trust(src)
        if trust is None:
            continue
        level, what, checklist = trust
        tables: dict[str, list[str]] = {}
        for p, _ in ps:
            cmds = tables.setdefault(p.table, [])
            if p.command not in cmds:
                cmds.append(p.command)
        unlocks = ", ".join(f"{t} ({', '.join(c)})" for t, c in list(tables.items())[:5]) + (
            f" and {len(tables) - 5} more tables" if len(tables) > 5 else "")
        via = sorted({v for _, v in ps})
        ids = [p.id for p, _ in ps]
        head = f"{len(ids)} polic{'ies' if len(ids) > 1 else 'y'} on {unlocks} trust{'' if len(ids) > 1 else 's'} {what} (through {', '.join(via)})"
        if level == "client":
            msg = f"{head}: a user can give themselves whatever these policies grant"
        else:
            msg = (f"{head}: sound only if nobody can get a session with an address they do not own, which "
                   f"the identity service's settings decide, not the database")
        out.append(Finding("claim", "" if len(tables) > 1 else next(iter(tables)), msg, ids,
                           level="unconditional" if level == "client" else "conditional",
                           facts={"source": src, "client": level == "client", "settings": list(checklist)}))
    return out


# ----------------------------------------------------------------------------- definer functions (#152)
def definer_findings(spec: Spec, unpinned: list[dict]) -> list[Finding]:
    """The SECURITY DEFINER functions of the schema that do not pin `search_path`
    (`catalog.unpinned_definers`): the ones the spec's roles may call first, trigger functions after."""
    out = []
    for f in unpinned:
        if f["trigger"]:
            msg = (f"trigger function {f['function']} runs as its owner {f['owner']} and does not pin search_path: "
                   f"it is not called directly, but its trigger fires for whoever writes the table, with their "
                   f"search_path")
        else:
            who = f"{', '.join(f['callers'])} may call it" if f["callers"] else "none of the spec's roles may call it"
            msg = (f"function {f['function']} runs as its owner {f['owner']} (SECURITY DEFINER) and does not pin "
                   f"search_path: a caller who can create objects in a schema on the search_path it brings can make "
                   f"it run their code as {f['owner']} ({who})")
        out.append(Finding("definer", "", msg, facts={"function": f["function"], "owner": f["owner"],
                                                       "trigger": bool(f["trigger"]),
                                                       "callers": list(f.get("callers") or [])}))
    return out


# ----------------------------------------------------------------------------- output
LEVELS = ("unconditional", "conditional", "opaque")
UNCAPPED = 50  # the unconditional lines of a kind the default view shows, at most


def _level(f: Finding) -> int:
    return LEVELS.index(f.level) if f.level else 1


def annotate(findings: list[Finding], pack) -> list[Finding]:
    """#171: attach the pack's annotations to each finding (`Finding.notes`)."""
    from mls.packs import annotations

    for f in findings:
        f.notes = annotations(pack, f.kind, {"table": f.table, "level": f.level or "", "rules": f.rules,
                                             "conditional_on": f.conditional_on, **f.facts})
    return findings


def derive(findings: list[Finding], pack) -> list[Finding]:
    """#173: the findings the pack's `[[findings]]` make of the engine's (marked with the pack)."""
    from mls.packs import derived

    out = []
    for f in findings:
        facts = {"table": f.table, "level": f.level or "", "rules": f.rules, **f.facts}
        for source, d, text in derived(pack, f.kind, facts):
            out.append(Finding(d.kind, f.table, text, list(f.rules), list(f.conditional_on), d.level or f.level,
                               {**f.facts, "from": f.kind}, source=source))
    return out


def _kind_order(pack, findings: list[Finding] = ()) -> list[str]:
    first = list(pack.kinds) if pack is not None else []
    return first + sorted({*KINDS, *(f.kind for f in findings)} - set(first))


def ranked(findings: list[Finding], pack=None) -> list[Finding]:
    """In the pack's order (#171): its kinds first, the rest by name; within a kind by level when the
    pack says so, then by the pack's `by_fact`, then in the order found.  No pack: by kind name, then
    in the order found."""
    order = _kind_order(pack, findings)
    by = pack.by_fact if pack is not None else {}
    first = pack.first_if if pack is not None else {}
    levels = pack is not None and pack.levels
    return sorted(findings, key=lambda f: (order.index(f.kind),
                                           not f.facts.get(first[f.kind]) if f.kind in first else False,
                                           _level(f) if levels else 0,
                                           bool(f.facts.get(by[f.kind])) if f.kind in by else False))


def fails(findings: list[Finding], gates: list[str]) -> list[Finding]:
    """The findings `--fail-on` names: `kind` or `kind:level` (a level and the ones above it)."""
    out = []
    for f in findings:
        for g in gates:
            kind, _, level = g.partition(":")
            if f.kind == kind and (not level or (f.level is not None and _level(f) <= LEVELS.index(level))):
                out.append(f)
                break
    return out


def summary(findings: list[Finding], warnings: list, every: bool = False, pack=None) -> list[str]:
    """The lines `mls lint` prints: the findings in the pack's order, then the leakproof warnings.
    Unless `every`, a kind with more than SHOWN lines shows SHOWN lines, but every line of the pack's
    `show_first` level (up to UNCAPPED) first, and counts the rest per level; more than SHOWN warnings
    collapse to one line per column type."""
    out: list[str] = []
    fs = ranked(findings, pack)
    first = pack.show_first if pack is not None else None
    for kind in _kind_order(pack, findings):
        mine = [f for f in fs if f.kind == kind]
        if every or len(mine) <= SHOWN:
            out += [str(f) for f in mine]
            continue
        top = [f for f in mine if first is not None and f.level == first][:UNCAPPED]
        shown = top + [f for f in mine if f not in top][:max(0, SHOWN - len(top))]
        out += [str(f) for f in shown]
        rest = [f for f in mine if f not in shown]
        levels = [lv for lv in LEVELS if any(f.level == lv for f in rest)]
        per = "; ".join([", ".join(f"{sum(f.level == lv for f in rest)} {lv}" for lv in levels)] if levels else [])
        out.append(f"{kind}: ... and {len(rest)} more ({per + '; ' if per else ''}mls lint --all lists them)")
    if every or len(warnings) <= SHOWN:
        out += [f"warning: {w}" for w in warnings]
    else:
        by_type: dict[str, int] = {}
        for w in warnings:
            by_type[w.type] = by_type.get(w.type, 0) + 1
        counts = ", ".join(f"{n} {ty}" for ty, n in sorted(by_type.items(), key=lambda x: (-x[1], x[0])))
        out.append(f"warning: {len(warnings)} columns ({counts}) have operators that are not leakproof, so a query "
                   f"filtering on them cannot use an index before the row policy (mls lint --all lists them)")
    out.append(f"{len(warnings)} warning(s), {len(findings)} finding(s)")
    return out


# ----------------------------------------------------------------------------- all
def lint_spec(spec: Spec, timeout_ms: int = 20000, shared: int = SHARED) -> list[Finding]:
    """Every finding the spec alone gives, in the order found (`ranked` orders them by a pack)."""
    prover = _Prover(spec, timeout_ms)
    out = (exposure(spec, timeout_ms) + membership(spec, timeout_ms) + claims(spec) + shared_opaques(spec, shared)
           + coverage(spec))
    con = contradiction(spec, prover)
    sub = subsumption(spec, prover, {r for f in con for r in f.rules})  # FALSE is within anything
    out += con + sub
    # a contradictory policy is trivially redundant, a subsumed or equivalent one was reported
    out += redundancy(spec, prover, {r for f in con + sub for r in f.rules})
    return out
