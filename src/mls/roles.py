"""`mls roles` (#151): what each role reaches, read off the spec's rules (no proofs, no database).

Per app role, table and command, how the permissive policies admit rows: `every row` (a policy
whose sides are all `true`, and no restrictive policy), `some rows` (a condition), or `through
opaque block x` (every admitting policy reads an opaque block, whose SQL MLS cannot read).  A
policy one of whose sides is `false` admits nothing.  The compiler's own visibility policies on
relation tables count: they are policies the database has.  A role a table assumes bypasses
row level security (`assume {"owner": r}` / `{"bypassrls": r}`) reaches every row of it, trusted.  This is a reading of the rules, not a proof: `mls lint`'s exposure finding asks the
solver, and `mls prove` decides properties.

#170: with `--dsn`, the functions each role may call that run as an owner who bypasses a table's
policies (the live bypass paths), each with the tables it reads and writes and what its filters
read.  The proofs do not model them; this is the catalog's reading."""
from __future__ import annotations

from dataclasses import dataclass, field

from mls.props.effective import policies_for, policy_expr
from mls.spec.model import BypassAssumed, Lit, OwnerAssumed, Spec
from mls.status import _opaques_in

COMMANDS = ("select", "insert", "update", "delete")
WRITES = ("insert", "update", "delete")
_SIDES = {"select": ("using",), "delete": ("using",), "insert": ("check",), "update": ("using", "check")}


@dataclass
class Access:
    how: str                                          # "every row" | "some rows" | "opaque"
    policies: list[str]
    opaques: list[str] = field(default_factory=list)

    def __str__(self) -> str:
        if self.how == "opaque":
            return f"through opaque block{'s' if len(self.opaques) > 1 else ''} {', '.join(self.opaques)}"
        return self.how


@dataclass
class RoleReach:
    role: str
    tables: dict[str, dict[str, Access]]               # table -> command -> how
    service: bool = False                              # a platform service role (trusted, #68)
    contextless: bool = False                          # its sessions never have a context value
    bypasses: list[str] = field(default_factory=list)  # tables whose assumptions say it bypasses RLS
    functions: list["Callable"] = field(default_factory=list)  # #170: with --dsn, the definer functions it calls
    open: bool = False                                 # #169: anyone can obtain its sessions (stated)

    def reads(self) -> list[str]:
        return [t for t, cmds in self.tables.items() if "select" in cmds]

    def writes(self) -> list[str]:
        return [t for t, cmds in self.tables.items() if any(c in cmds for c in WRITES)]

    def every_row(self) -> list[str]:
        return [t for t, cmds in self.tables.items() if any(a.how == "every row" for a in cmds.values())]

    def opaque_only(self) -> list[str]:
        return [t for t, cmds in self.tables.items() if all(a.how == "opaque" for a in cmds.values())]

    def line(self, spec: Spec) -> str:
        def n(ts: list[str]) -> str:
            return "no table" if not ts else f"{len(ts)} table{'s' if len(ts) > 1 else ''}"

        parts = []
        if self.tables or not self.bypasses:
            parts.append(f"reads {n(self.reads())}, writes {n(self.writes())}")
            if self.every_row():
                parts.append(f"every row of {n(self.every_row())}")
            if self.opaque_only():
                parts.append(f"{n(self.opaque_only())} only through an opaque block")
        if self.bypasses:
            parts.append(f"bypasses row level security on {n(self.bypasses)} (assumed, trusted)")
        if self.functions:
            k = len(self.functions)
            parts.append(f"can call {k} function{'s' if k > 1 else ''} that reach{'es' if k == 1 else ''} "
                         f"{n(sorted({t for f in self.functions for t in f.tables}))} without the policies")
        if self.contextless:
            names = [f"@{c}" for c in spec.identity.context]
            parts.append(f"its sessions never have {names[0] if len(names) == 1 else 'any of ' + ', '.join(names)}")
        if self.open:
            parts.append("anyone can obtain its sessions (stated)")
        if self.service:
            parts.append("a service role of the platform (trusted)")
        return f"{self.role}: {'; '.join(parts)}"

    def to_dict(self) -> dict:
        return {"role": self.role, "reads": self.reads(), "writes": self.writes(), "every_row": self.every_row(),
                "opaque_only": self.opaque_only(), "bypasses": self.bypasses, "contextless": self.contextless, "open": self.open,
                "service": self.service, "functions": [f.to_dict() for f in self.functions],
                "tables": {t: {c: {"how": a.how, "policies": a.policies, "opaques": a.opaques}
                               for c, a in cmds.items()} for t, cmds in self.tables.items()}}


def access(spec: Spec, table: str, role: str, cmd: str) -> Access | None:
    """How `role`'s permissive policies admit rows of `table` for `cmd`, or None when none does."""
    ps = policies_for(spec, table, role, cmd)

    def sides(p) -> list:
        return [policy_expr(p, w) for w in _SIDES[cmd]]

    def false(e) -> bool:
        return isinstance(e, Lit) and e.lit is False

    perm = [p for p in ps if p.mode == "permissive" and not any(e is None or false(e) for e in sides(p))]
    if not perm:
        return None
    rest = [e for p in ps if p.mode == "restrictive" for e in sides(p)
            if e is not None and not (isinstance(e, Lit) and e.lit)]
    blocks = [set().union(*(_opaques_in(e.model_dump(by_alias=True, exclude_none=True)) for e in sides(p)))
              for p in perm]
    ids = [p.id for p in perm]
    if all(blocks):
        return Access("opaque", ids, sorted(set().union(*blocks)))
    if not rest and any(all(isinstance(e, Lit) and e.lit for e in sides(p)) for p in perm):
        return Access("every row", [p.id for p in perm if all(isinstance(e, Lit) and e.lit for e in sides(p))])
    return Access("some rows", ids)


@dataclass
class Callable:
    """#170: a function a role may call that runs as an owner who bypasses the policies of `tables`
    (`catalog.bypass_paths`), with what its body writes and what its filters read (`funcfacts`)."""
    path: str                                          # "function f(uuid)"
    tables: dict[str, bool]                            # table -> whether its body writes it
    assumed: list[str] = field(default_factory=list)   # the tables that assume it as a trusted path
    facts: list[str] = field(default_factory=list)

    def line(self) -> str:
        reads = [t for t, w in self.tables.items() if not w]
        writes = [t for t, w in self.tables.items() if w]
        what = "; ".join(x for x in (f"reads {', '.join(reads)}" if reads else "",
                                     f"writes {', '.join(writes)}" if writes else "") if x)
        trusted = f" (assumed trusted on {', '.join(self.assumed)})" if self.assumed else ""
        return (f"{self.path}: runs as its owner, {what} without the policies{trusted}"
                + "".join(f"; {x}" for x in self.facts))

    def to_dict(self) -> dict:
        return {"path": self.path, "tables": self.tables, "assumed": self.assumed, "facts": self.facts}


def function_reach(spec: Spec, paths: dict[str, list[dict]]) -> dict[str, list[Callable]]:
    """Per role of the spec, the functions among the live bypass paths it may call, in name order."""
    from mls.pg.drift import path_key
    from mls.props.lint import function_filter_facts
    from mls.spec.model import PathAssumed

    by: dict[str, Callable] = {}
    callers: dict[str, set[str]] = {}
    for t, found in paths.items():
        assumed = {path_key(a.bypass) for a in spec.tables[t].assume if isinstance(a, PathAssumed)}
        for f in found:
            if f["kind"] != "function":
                continue
            c = by.setdefault(f["path"], Callable(f["path"], {}))
            c.tables[t] = bool(f.get("writes"))
            if path_key(f["path"]) in assumed:
                c.assumed.append(t)
            if f.get("body") is not None:
                c.facts += function_filter_facts(spec, f, t)
            callers.setdefault(f["path"], set()).update(f["roles"])
    return {r: [by[p] for p in sorted(by) if r in callers[p]] for r in spec.roles}


def role_reach(spec: Spec, paths: dict[str, list[dict]] | None = None) -> list[RoleReach]:
    """The spec's roles in declaration order (a role a table assumes bypasses RLS is one of them)."""
    from mls.identity.base import get_adapter
    from mls.props.lint import contextless_roles

    service = set(get_adapter(spec).service_roles)
    contextless = set(contextless_roles(spec))
    bypass: dict[str, list[str]] = {}
    for t in spec.governed():
        for a in spec.tables[t].assume:
            r = a.owner if isinstance(a, OwnerAssumed) else a.bypassrls if isinstance(a, BypassAssumed) else None
            if r is not None and t not in bypass.setdefault(r, []):
                bypass[r].append(t)
    out = []
    for role in spec.roles:
        tables: dict[str, dict[str, Access]] = {}
        for t in spec.governed():
            cmds = {c: a for c in COMMANDS if (a := access(spec, t, role, c)) is not None}
            if cmds:
                tables[t] = cmds
        out.append(RoleReach(role, tables, role in service, role in contextless, bypass.get(role, []),
                             open=role in spec.identity.open))
    if paths is not None:
        calls = function_reach(spec, paths)
        for r in out:
            r.functions = calls.get(r.role, [])
    return out


def table_lines(r: RoleReach) -> list[str]:
    """One line per table the role reaches: each command with how."""
    out = [f"{t}: {', '.join(f'{c} {a}' for c, a in cmds.items())}" for t, cmds in r.tables.items()]
    return (out + [f"{t}: bypasses row level security (assumed, trusted)" for t in r.bypasses]
            + [f.line() for f in r.functions])
