"""Starter properties for a spec that has none of a kind (#157): what `mls suggest` prints and
`mls import --suggest-properties` appends.

- `no_access` for each role whose sessions never have a context value (a visitor with no current
  user), excepting exactly the table commands the lint's exposure question finds it reaches today:
  it holds now, and a later change that opens another table to that role refutes it.  A baseline
  (#159): `status` does not count it as a proof, and each exception is a note, every-row ones first,
  so the list is a to-do list.  With `strict`, no exceptions and no baseline: refuted where the role
  reaches rows, with a counterexample.
- `least_privilege` with `allowed` set to the grants the spec derives today (`compile.column.privileges`),
  so that a change that widens a grant refutes it; not when the spec has one (at most one).  A baseline.
- `tenant_isolation` for select on each table whose select policies read a membership of the current
  user by a column of the table (`R(@uid, team_id)`): the first such relation and column.  This one
  may be refuted: then the proof report shows a row some role reads outside its tenant.

Each suggestion is checked with the spec; one the checker refuses is left out with a note.

#171: which of these to propose is a content pack's choice (`[suggest] generators`; the `default`
pack proposes all three, `--pack none` none), as is the advice on each exception
(`exception_note`); a pack's property templates (`[[properties]]`, filled by `--param`) are
proposed after them."""
from __future__ import annotations

from mls.errors import SpecError
from mls.props.effective import policies_for
from mls.props.lint import COMMANDS, _exposure_case, contextless_roles
from mls.spec.model import And, ColRef, CtxRef, LeastPrivilege, Member, MemberBody, NoAccess, Or, Pred, Spec, TenantIsolation


def _positive_members(p: Pred | None) -> list[MemberBody]:
    """The memberships a predicate reads outside any NOT."""
    if isinstance(p, Member):
        return [p.member]
    if isinstance(p, And):
        return [m for a in p.and_ for m in _positive_members(a)]
    if isinstance(p, Or):
        return [m for a in p.or_ for m in _positive_members(a)]
    return []


def _ids(spec: Spec):
    taken = {p.id for p in spec.properties}
    n = 0
    while True:
        n += 1
        if f"S{n}" not in taken:
            yield f"S{n}"


_HOW = {"every": "every row", "data": "rows by their own data", "opaque": "through an opaque block"}


def _no_access(spec: Spec, ids, timeout_ms: int, strict: bool, todo: list[tuple[int, str]],
               note: str | None = None) -> list[dict]:
    """A baseline excepting what the role reaches today, each exception a to-do line in `todo`
    (most serious first); with `strict`, no exceptions and no baseline: refuted where it reaches."""
    out = []
    have = {r: p for p in spec.properties if isinstance(p, NoAccess) for r in p.roles}
    for role in contextless_roles(spec):
        p = have.get(role)
        if p is not None and not (strict and p.baseline and p.roles == [role] and p.except_):
            todo.append((len(_HOW), f"no no_access suggested for {role}: {p.id} already states it"
                         + (" (a baseline with exceptions; --strict writes the strict form in its place)"
                            if p.baseline and p.except_ and not strict else "")))
            continue
        if strict:  # a generated baseline is replaced under its own id: it holds nothing a user wrote
            out.append({"id": p.id if p is not None else next(ids), "template": "no_access", "roles": [role],
                        "description": f"{role} reaches no row of any table"})
            if p is not None:
                todo.append((len(_HOW), f"{p.id} (baseline no_access {role}, with exceptions) replaced by the "
                             f"strict form"))
            continue
        exc: dict[str, list[str]] = {}
        pid = next(ids)
        for t in spec.governed():
            found: dict[str, tuple[list[str], set[str]]] = {}
            for cmd in COMMANDS:
                case = _exposure_case(spec, t, role, cmd, timeout_ms)
                if case is not None:
                    exc.setdefault(t, []).append(cmd)
                    kind, ps, _ = case
                    found.setdefault(kind, ([], set()))[0].append(cmd)
                    found[kind][1].update(p.id for p in ps)
            for kind, (cmds, rules) in found.items():
                todo.append((list(_HOW).index(kind),
                             f"{pid} excepts {role} on {t} ({', '.join(cmds)}): it reaches {_HOW[kind]} through "
                             f"{', '.join(sorted(rules)) or 'an opaque block'}" + (f"; {note}" if note else "")))
        out.append({"id": pid, "template": "no_access", "roles": [role], "except": exc, "baseline": True,
                    "description": f"{role} reaches no table beyond what it reaches today"})
    return out


def _least_privilege(spec: Spec, ids) -> list[dict]:
    from mls.compile.column import privileges
    from mls.identity.base import bounded_roles

    if any(isinstance(p, LeastPrivilege) for p in spec.properties):
        return []  # the caller notes it
    allowed: dict[str, dict[str, list[str]]] = {r: {} for r in bounded_roles(spec)}
    for (role, table), g in privileges(spec).items():
        if role in allowed and g:
            allowed[role][table] = [c for c in COMMANDS if c in g]
    return [{"id": next(ids), "template": "least_privilege", "allowed": allowed, "baseline": True,
             "description": "no role gets a privilege beyond what it has today"}]


def _tenant_isolation(spec: Spec, ids) -> list[dict]:
    from mls.identity.base import bounded_roles

    have = {p.table for p in spec.properties if isinstance(p, TenantIsolation)}
    out = []
    for t in spec.governed():
        if t in have:
            continue
        found = None
        for role in bounded_roles(spec):
            for p in policies_for(spec, t, role, "select", implicit=False):
                if p.mode != "permissive":
                    continue
                for m in _positive_members(p.using):
                    if isinstance(m.key, CtxRef) and isinstance(m.value, ColRef):
                        found = (m.relation, m.key.ctx, m.value.col)
                        break
                if found:
                    break
            if found:
                break
        if found:
            rel, ctx, col = found
            out.append({"id": next(ids), "template": "tenant_isolation", "table": t, "column": col,
                        "relation": rel, "key": {"ctx": ctx}, "commands": ["select"],
                        "description": f"a user reads only the rows of {t} whose {col} is theirs by {rel}"})
    return out


def suggest(spec: Spec, raw: dict, timeout_ms: int = 20000, strict: bool = False, pack=None,
            params: dict[str, str] | None = None) -> tuple[list[dict], list[str]]:
    """The suggested properties (JSON) for the checked `spec` whose source is `raw`, each one
    checked with it, and the notes: one per exception a baseline `no_access` makes (every row
    first), one per suggestion a property of the spec already makes, then one per suggestion left
    out.  A suggestion with the id of a property of the spec replaces it (with `strict`, a baseline
    `no_access` with exceptions, #164)."""
    from mls.packs import load, properties
    from mls.props.lint import KINDS
    from mls.spec import check_spec

    pack = pack if pack is not None else load(None, KINDS)
    gens = pack.generators
    ids = _ids(spec)
    todo: list[tuple[int, str]] = []
    candidates = ((_no_access(spec, ids, timeout_ms, strict, todo, pack.exception_note) if "no_access" in gens else [])
                  + (_least_privilege(spec, ids) if "least_privilege" in gens else [])
                  + (_tenant_isolation(spec, ids) if "tenant_isolation" in gens else []))
    taken = {p.id for p in spec.properties}
    for p in properties(pack, params or {}):  # #171: the pack's own templates
        p.pop("_pack")
        if p["id"] in taken:
            todo.append((len(_HOW), f"pack property {p['id']} not suggested: the spec has a property {p['id']}"))
        else:
            candidates.append(p)
    if not gens and not pack.properties:
        todo.append((len(_HOW), f"pack {pack.name} proposes no properties"))
    lp = next((p.id for p in spec.properties if isinstance(p, LeastPrivilege)), None)
    if lp is not None and "least_privilege" in gens:
        todo.append((len(_HOW), f"no least_privilege suggested: {lp} already states it"))
    ti = sorted({p.table for p in spec.properties if isinstance(p, TenantIsolation)})
    if ti and "tenant_isolation" in gens:
        shown = ", ".join(ti[:10]) + (f" and {len(ti) - 10} more" if len(ti) > 10 else "")
        todo.append((len(_HOW), f"no tenant_isolation suggested for {shown}: the spec has one for "
                     f"{'it' if len(ti) == 1 else 'each'}"))
    kept: list[dict] = []
    notes: list[str] = [n for _, n in sorted(todo, key=lambda x: x[0])]
    replaced = {c["id"] for c in candidates}
    mine = [q for q in raw.get("properties", []) if q["id"] not in replaced]
    for c in candidates:
        try:
            check_spec(Spec.model_validate({**raw, "properties": [*mine, *kept, c]}))
            kept.append(c)
        except (SpecError, ValueError) as e:  # a pydantic ValidationError is a ValueError
            what = c.get("table") or ", ".join(c.get("roles", [])) or "every role"
            why = e.errors[0].message if isinstance(e, SpecError) else str(e).splitlines()[0]
            notes.append(f"suggested {c['template']} property for {what} left out: {why}")
    return kept, notes
