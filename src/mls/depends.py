"""`mls depends --column C` (#169): for each governed table with column C, each role and command,
whether what the role is admitted depends on C.  Facts only: no ranking, no advice.

The question is asked of two rows that agree on every column but C (on both images of an update):
can one be admitted and the other not, in the same session and database?  All layers count, as
in the diff (`obligations.net_terms`: policies, constraints on the written row, transition rules,
column privileges and guards).  The answers:

- `no access`: the role is admitted no row for the command at all;
- `independent`: changing C alone never changes whether a row is admitted;
- `dependent`: it can, without any opaque block's help;
- `opaque`: it can only through an opaque block that reads C (once no block may return true, it
  cannot), so whether it does depends on SQL MLS cannot read; the blocks are named;
- `unknown`: the solver timed out.

"Some row is admitted whatever C is" would need a quantifier over C's values; this question stays
quantifier-free, and `tenant_isolation` (with a selector) answers the other one.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from mls import english
from mls.identity.base import bounded_roles
from mls.logic.solve import solve
from mls.logic.term import FALSE, Term, and_, eq, iff
from mls.logic.tvl import Encoder, col_null_var, col_value_var, unknown_opaques
from mls.props.effective import policies_for, row_constraints
from mls.props.obligations import Obligation, net_terms, relation_axioms
from mls.spec.model import Spec

COMMANDS = ("select", "insert", "update", "delete")
LABELS = ("dependent", "opaque", "independent", "unknown", "no access")  # display order
_IMAGES = {"select": ["r"], "insert": ["new"], "update": ["old", "new"], "delete": ["old"]}
_TWIN = {"r": "r2", "old": "old2", "new": "new2"}


@dataclass
class Answer:
    table: str
    role: str
    command: str
    label: str
    blocks: list[str] = field(default_factory=list)  # the opaque blocks an `opaque` answer rests on


def _solve(assumptions: list[Term], goal: Term, timeout_ms: int) -> bool | None:
    res = solve(assumptions, goal, timeout_ms)
    return None if res.status == "unknown" else res.proved


def _ask(spec: Spec, table: str, role: str, cmd: str, column: str, timeout_ms: int) -> tuple[str, list[str]]:
    def build() -> tuple[Obligation, Term, Term, Encoder]:
        enc = Encoder(spec, role=role)
        _, one = net_terms(spec, table, role, cmd, enc)
        _, two = net_terms(spec, table, role, cmd, enc, images=_TWIN)
        rows = {img: table for i in _IMAGES[cmd] for img in (i, _TWIN[i])}
        same: list[Term] = []
        for img in _IMAGES[cmd]:
            for c, col in spec.tables[table].columns.items():
                if c == column:
                    continue
                same.append(eq(col_value_var(img, c), col_value_var(_TWIN[img], c)))
                if col.nullable:
                    same.append(iff(col_null_var(img, c), col_null_var(_TWIN[img], c)))
        base = [*relation_axioms(spec, enc), *[enc.T(row_constraints(spec, table), r, table) for r in rows]]
        ob = Obligation("depends", "", base + same, FALSE, rows, [], [enc]).finish()
        return ob, one, two, enc

    ob, one, _, _ = build()
    some = _solve(ob.assumptions + [one], FALSE, timeout_ms)
    if some is None:
        return "unknown", []
    if some:
        return "no access", []
    ob, one, two, enc = build()
    same = _solve(ob.assumptions + [one], two, timeout_ms)
    if same is None:
        return "unknown", []
    if same:
        return "independent", []
    blocks = sorted(enc.opaque_deps)
    if not blocks:
        return "dependent", []
    with unknown_opaques():
        ob, one, two, _ = build()
        without = _solve(ob.assumptions + [one], two, timeout_ms)
    if without is None:
        return "unknown", []
    return ("opaque", blocks) if without else ("dependent", [])


def depends(spec: Spec, column: str, roles: list[str] | None = None, commands: list[str] | None = None,
            timeout_ms: int = 20000) -> list[Answer]:
    """The answers for every governed table with `column`, in declaration order."""
    roles = roles or bounded_roles(spec)
    out = []
    for table in spec.governed():
        if column not in spec.tables[table].columns:
            continue
        for role in roles:
            for cmd in commands or COMMANDS:
                if not any(p.mode == "permissive" for p in policies_for(spec, table, role, cmd)):
                    out.append(Answer(table, role, cmd, "no access"))
                    continue
                label, blocks = _ask(spec, table, role, cmd, column, timeout_ms)
                out.append(Answer(table, role, cmd, label, blocks))
    return out


def _role_line(role: str, answers: list[Answer]) -> str:
    if all(a.label == "no access" for a in answers):
        return f"{role}: no access"
    parts = []
    for label in LABELS:
        cmds = [a.command for a in answers if a.label == label]
        if not cmds:
            continue
        blocks = sorted({b for a in answers if a.label == label for b in a.blocks})
        parts.append(f"{label} for {', '.join(cmds)}" + (f" (opaque block{'s' if len(blocks) > 1 else ''} "
                                                         f"{', '.join(blocks)})" if blocks else ""))
    return f"{role}: {'; '.join(parts)}"


def lines(spec: Spec, column: str, answers: list[Answer], every: bool = False) -> list[str]:
    """Tables with the same answers are one group: its tables (a count and the first five unless
    `every`), then one line per role."""
    by_table: dict[str, list[Answer]] = {}
    for a in answers:
        by_table.setdefault(a.table, []).append(a)
    groups: dict[tuple, list[str]] = {}
    for table, ans in by_table.items():
        roles = list(dict.fromkeys(a.role for a in ans))
        key = tuple(_role_line(r, [a for a in ans if a.role == r]) for r in roles)
        groups.setdefault(key, []).append(table)
    out = [f"Whether access depends on column {column}: {english._tables(list(by_table), not every)}"]
    for key, tables in sorted(groups.items(), key=lambda g: -len(g[1])):
        out.append(f"- {english._tables(tables, not every)}:")
        out += [f"  - {x}" for x in key]
    blocks = sorted({b for a in answers for b in a.blocks})
    if blocks:
        out.append(f"opaque blocks these answers rest on: {', '.join(blocks)}")
    return out


@dataclass
class FunctionUse:
    """#170: a function that reaches `table` without its policies (a live bypass path), and how its
    filters on the table use the column: the comparisons, none, or not read."""
    table: str
    path: str
    roles: list[str]
    compares: list[str]          # "owner_id = parameter p_owner", "owner_id = @uid"
    unread: bool                 # a statement on the table the parser could not read
    reached: bool                # its body reaches the table at all (a filter or an insert was read)

    def line(self, column: str) -> str:
        who = ", ".join(self.roles) or "no role of the spec"
        if self.compares:
            how = f"its filter compares {'; '.join(self.compares)}"
        elif self.reached and not self.unread:
            how = f"its filters do not compare {column}"
        else:
            how = "its filters were not read"
        return f"{self.path} reaches {self.table} without its policies (callable by {who}): {how}"


def function_uses(spec: Spec, column: str, paths: dict[str, list[dict]]) -> list[FunctionUse]:
    """Per governed table with `column`, the functions among the live bypass paths that reach it."""
    from mls.pg.funcfacts import filters
    from mls.props.lint import session_calls

    cols = {t: set(spec.tables[t].columns) for t in spec.governed()}
    out = []
    for t, found in paths.items():
        if column not in spec.tables[t].columns:
            continue
        for f in found:
            if f["kind"] != "function":
                continue
            got = [x for x in filters(f.get("body") or "", f.get("language") or "sql", f.get("params") or [], cols,
                                      "public", session_calls(spec)) if x.table == t] if f.get("body") else []
            x = got[0] if got else None
            compares = [f"{c} {op} {k} {w}" if k in ("parameter", "variable", "constant") else f"{c} {op} {w}"
                        for c, op, k, w in (x.compares if x else []) if c == column]
            out.append(FunctionUse(t, f["path"], list(f["roles"]), compares, bool(x and x.unread) or not f.get("body"),
                                   x is not None))
    return out


def to_json(answers: list[Answer]) -> list[dict]:
    return [{"table": a.table, "role": a.role, "command": a.command, "answer": a.label,
             **({"opaque_blocks": a.blocks} if a.blocks else {})} for a in answers]
