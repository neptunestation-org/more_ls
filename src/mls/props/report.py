"""Proof reports (Markdown + JSON).  Every report states its assumptions (SEMANTICS §8)."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

from mls import english
from mls.identity import get_adapter
from mls.props.runner import LEVELS, PropertyResult
from mls.spec.model import Spec

PG_VERSIONS = "PostgreSQL 15, 16, 17, 18"


def opaque_lines(spec: Spec, names: list[str], short: bool = False) -> list[str]:
    """One line per opaque block a report depends on: its signature and its SQL, so a reviewer sees
    exactly which unverified SQL the verdicts rest on (D3); with `short`, a block on each of many
    tables names the first five (#165)."""
    out = []
    for name in names:
        o = spec.opaques[name]
        sig = [f"columns {', '.join(o.columns)}" if o.columns else "no columns",
               f"context {', '.join(o.context)}" if o.context else "no context",
               f"relations {', '.join(o.relations)}" if o.relations else "no relations"]
        on = o.table if o.table is not None else "each of " + english._tables(spec.opaque_tables(name), short)
        line = f"opaque block '{name}' on {on} ({'; '.join(sig)}) is unverified SQL: `{' '.join(o.sql.split())}`"
        if o.means is not None:  # #168: the proofs use the meaning, so it is the assumption
            line += (f"; assumed to mean: {english.pred(spec, o.means)} (the proofs use this meaning; "
                     f"mls test --meanings compares it with the SQL)")
        out.append(line)
    return out


_NOT_HELPERS = {"exists", "coalesce", "any", "all", "array", "select", "in", "not", "and", "or", "nullif", "count",
                "lower", "upper", "current_setting", "now", "cast", "values"}


def helper_calls(spec: Spec, sql: str) -> list[str]:
    """The functions an opaque block's SQL calls, as written, less SQL's own forms and the calls the
    identity adapter compiles a context value to (`auth.uid()` is @uid, no helper)."""
    adapter = get_adapter(spec)
    ident = {c.lower() for n in spec.identity.context for c in re.findall(r"([A-Za-z_][\w.]*)\s*\(", adapter.ctx_sql(n))}
    return sorted({c for c in re.findall(r"([A-Za-z_][\w.]*)\s*\(", sql) if c.lower() not in _NOT_HELPERS | ident})


@dataclass
class OpaqueCost:
    """#168: what a group of opaque blocks (those calling the same helpers, or one block calling none)
    carries in a set of results: the refutations whose counterexample needs one of them to return
    true (level opaque), and the properties whose proof is conditional on one."""
    helpers: list[str]
    blocks: list[str]
    tables: list[str]
    refuted: int
    properties: list[str]

    def line(self, spec: Spec, short: bool) -> str:
        what = (f"helper {', '.join(h + '()' for h in self.helpers)}, called by opaque blocks on "
                if self.helpers else f"opaque block '{self.blocks[0]}' on ")
        it = "it" if len(self.blocks) == 1 else "them"
        facts = [f"{self.refuted} refutation{'s' if self.refuted != 1 else ''} need{'s' if self.refuted == 1 else ''} "
                 f"{it} to return true"] if self.refuted else []
        if self.properties:
            facts.append(f"the proof{'s' if len(self.properties) > 1 else ''} of {', '.join(self.properties)} "
                         f"{'are' if len(self.properties) > 1 else 'is'} conditional on {it}")
        return f"{what}{english._tables(self.tables, short)}: {'; '.join(facts)}"


def opaque_costs(spec: Spec, results: list[PropertyResult]) -> list[OpaqueCost]:
    """#168: per helper, what depends on the opaque blocks calling it, most refutations first."""
    groups: dict[tuple, list[str]] = {}
    for name, o in spec.opaques.items():
        calls = helper_calls(spec, o.sql)
        groups.setdefault(tuple(calls) if calls else ("", name), []).append(name)
    out = []
    for key, blocks in groups.items():
        bs = set(blocks)
        refuted = sum(1 for r in results for o in r.obligations
                      if o.verdict == "REFUTED" and o.level == "opaque" and bs & set(o.opaque_deps))
        props = [r.id for r in results if r.verdict == "PROVED" and bs & set(r.conditional_on)]
        if not refuted and not props:
            continue
        tables = sorted({t for b in blocks for t in ([spec.opaques[b].table] if spec.opaques[b].table is not None
                                                     else spec.opaque_tables(b))})
        out.append(OpaqueCost(list(key) if key[0] else [], sorted(blocks), tables, refuted, props))
    return sorted(out, key=lambda c: (-c.refuted, -len(c.properties), -len(c.tables), c.helpers, c.blocks))


SHOWN = 5        # refuted obligations a property shows by default, unconditional ones aside
UNCAPPED = 50    # unconditional refutations a property shows by default, at most


def ranked(r: PropertyResult) -> list:
    """The obligations in report order (#163): refuted ones first, by level, then the rest as built."""
    return sorted(r.obligations, key=lambda o: (0, LEVELS.index(o.level)) if o.verdict == "REFUTED" and o.level
                  else (1 if o.verdict == "REFUTED" else 2, 0))


def shown(r: PropertyResult, every: bool = False) -> tuple[list, dict[str, int]]:
    """The obligations the report lists, and per level the refuted ones it leaves out: by default
    every unconditional refutation (up to UNCAPPED), then the next ones up to SHOWN refutations."""
    obs = ranked(r)
    if every:
        return obs, {}
    out, hidden, n = [], {}, 0
    for o in obs:
        if o.verdict != "REFUTED":
            out.append(o)
        elif (o.level == "unconditional" and n < UNCAPPED) or n < SHOWN:
            out.append(o)
            n += 1
        else:
            hidden[o.level or "conditional"] = hidden.get(o.level or "conditional", 0) + 1
    return out, hidden


def fails(results: list[PropertyResult], gates: list[str]) -> list:
    """The refuted obligations `prove --fail-on` names: `refuted` or `refuted:level` (that level
    and the ones above it)."""
    out = []
    for r in results:
        for o in r.obligations:
            if o.verdict != "REFUTED":
                continue
            for g in gates:
                _, _, level = g.partition(":")
                if not level or LEVELS.index(o.level or "conditional") <= LEVELS.index(level):
                    out.append(o)
                    break
    return out


def summary(results: list[PropertyResult]) -> dict[str, int]:
    s = {v: sum(1 for r in results if r.verdict == v) for v in ("PROVED", "REFUTED", "UNKNOWN")}
    s["CONDITIONAL"] = sum(1 for r in results if r.verdict == "PROVED" and r.conditional_on)
    return s


def assumptions(spec: Spec, results: list[PropertyResult], every: bool = True, split: bool = False) -> list[str]:
    """The report's assumptions.  With `split`, the opaque blocks' SQL lines are left for a section
    after the properties (the Markdown report, #165); their names are always here."""
    adapter = get_adapter(spec)
    opaque = sorted({d for r in results for d in r.conditional_on})
    internal = bool(spec.hierarchies or spec.cardinalities())
    trusted = ("trusted roles: the owner of the MLS schema and superusers bypass policies; the compiler "
               "forces RLS for owners, so only superusers (and roles granted BYPASSRLS outside MLS) "
               "remain trusted")
    if any(tb.mode == "adopted" for tb in spec.tables.values()):  # #93: it never alters an adopted table
        trusted = ("trusted roles: superusers (and roles granted BYPASSRLS outside MLS) bypass policies; the "
                   "compiler forces RLS on the tables it creates, so their owners are bound, but never on an "
                   "adopted table, whose owner is bound only if the table forces RLS itself (its assumptions "
                   "below say which)")
    if adapter.trusted_note:
        trusted += f"; {adapter.trusted_note}"
    if adapter.service_note and any(r in spec.roles for r in adapter.service_roles):
        trusted += f"; {adapter.service_note}"
    if internal:
        trusted += ("; the internal role mls_internal owns the generated SECURITY DEFINER helpers "
                    "(group reachability, depth and counting triggers) and may read the tables they "
                    "need through its own policies; nobody can log in as it")
    isolation = ("isolation level: READ COMMITTED or stronger with the parent-row lock the cardinality "
                 "trigger takes; under REPEATABLE READ the count after the lock would use a stale "
                 "snapshot and the bound could be exceeded"
                 if spec.cardinalities() else
                 "isolation level: no assumption (every construct is enforced by the engine on single rows)")
    adopted = [t for t, tb in spec.tables.items() if tb.mode == "adopted"]
    observed = [t for t, tb in spec.tables.items() if tb.mode == "observed"]
    brownfield = []
    if adopted:
        brownfield.append(f"adopted tables (not created by MLS; their columns, keys and foreign objects are "
                          f"what the catalog says, and drift compares them): {english._tables(adopted, not every)}")
        brownfield.append("triggers and functions the spec does not declare are not modelled: they run with the "
                          "privileges of the role that fires them, which the deploy narrows to what the rules use, "
                          "so a statement that fires one can fail with permission denied where a proof says it "
                          "is allowed (preflight and drift name each such trigger)")
    if observed:
        brownfield.append(f"observed tables (not governed; no verdict says anything about them): "
                          f"{english._tables(observed, not every)}")
    return [
        f"identity adapter '{adapter.name}': {adapter.assumption}",
        *filter(None, [english.optional_line(spec), english.open_line(spec)]),
        trusted,
        *english.grouped_assumption_lines(spec, short=not every),
        *brownfield,
        isolation,
        "opaque blocks relied on: " + (", ".join(opaque) + (" (their SQL follows the properties)" if split
                                                             else "") if opaque else "none"),
        *([] if split else opaque_lines(spec, opaque)),
        f"Postgres versions validated by the differential tests: {PG_VERSIONS}",
        "stored rows satisfy every CHECK and foreign key (constraints are created validated)",
        "invariant preservation uses only CHECKs, FKs and triggers as guards (policies are not "
        "trusted: trusted roles bypass them)",
    ]


def to_json(spec: Spec, results: list[PropertyResult], pack=None, added: list[str] = ()) -> dict:
    return {
        **({"pack": pack.name, "pack_properties": list(added)} if pack is not None else {}),
        "assumptions": assumptions(spec, results),
        "summary": summary(results),
        "opaque_costs": [{"helpers": c.helpers, "blocks": c.blocks, "tables": c.tables, "refuted": c.refuted,
                          "properties": c.properties} for c in opaque_costs(spec, results)],
        "properties": [
            {
                "id": r.id, "template": r.template, "description": r.description,
                "verdict": r.verdict, "conditional_on": r.conditional_on,
                "annotations": pack_notes(spec, r, pack),
                "obligations": [
                    {"name": o.name, "verdict": o.verdict, "message": o.message,
                     **({"level": o.level} if o.level else {}), **({"role": o.role} if o.role else {}),
                     "scenario": o.scenario.to_dict() if o.scenario else None,
                     "opaque_deps": o.opaque_deps}
                    for o in ranked(r)
                ],
            }
            for r in ordered(results, pack, spec)
        ],
    }


def refuted_facts(spec: Spec, r: PropertyResult) -> dict:
    """#172: what a pack's `refuted` annotations and `properties_first_if` read of a refuted property."""
    prop = next((p for p in spec.properties if p.id == r.id), None)
    roles = sorted({o.role for o in r.obligations if o.verdict == "REFUTED" and o.role})
    open_roles = [x for x in roles if x in spec.identity.open]
    return {"id": r.id, "template": r.template, "table": getattr(prop, "table", None) or "", "roles": roles,
            "open_roles": open_roles, "open": bool(open_roles)}


def ordered(results: list[PropertyResult], pack=None, spec: Spec | None = None) -> list[PropertyResult]:
    """#171: the spec's order, except that a pack's `ranking.properties` lists the refuted properties
    of those templates first (in the order it names the templates), and among them, with
    `properties_first_if`, those whose fact is true first (#172)."""
    first = list(pack.property_order) if pack is not None else []
    fact = pack.properties_first_if if pack is not None and spec is not None else None

    def key(r: PropertyResult) -> tuple:
        if r.verdict != "REFUTED" or r.template not in first:
            return (len(first), False)
        return (first.index(r.template), not refuted_facts(spec, r).get(fact) if fact else False)
    return sorted(results, key=key)


def pack_notes(spec: Spec, r: PropertyResult, pack) -> list[str]:
    """The pack's `refuted` annotations on a refuted property (#172)."""
    from mls.packs import annotations

    if pack is None or r.verdict != "REFUTED":
        return []
    return [t for _, t in annotations(pack, "refuted", refuted_facts(spec, r))]


def to_markdown(spec: Spec, results: list[PropertyResult], every: bool = False, pack=None,
                added: list[str] = ()) -> str:
    """The report.  Unless `every`, each property lists its unconditional refutations and up to
    SHOWN refutations in all, and counts the rest per level; table assumptions are one line per kind.
    `pack`, `added`: the content pack that ordered it and the properties it added (#171)."""
    lines = ["# MLS proof report", ""]
    s = summary(results)
    cond = f" ({s['CONDITIONAL']} conditional on opaque blocks)" if s["CONDITIONAL"] else ""
    base = sum(1 for r in results if r.baseline and r.verdict == "PROVED")
    base = f" ({base} of them baselines, true of the rules they were recorded from)" if base else ""
    lines.append(f"**{s['PROVED']} proved{cond}{base}, {s['REFUTED']} refuted, {s['UNKNOWN']} unknown**")
    costs = opaque_costs(spec, results)
    if costs:  # #168: which opaque SQL the verdicts lean on most, first
        lines += ["", "## What depends on opaque blocks", ""]
        lines += [f"- {c.line(spec, not every)}" for c in (costs if every else costs[:SHOWN])]
        if not every and len(costs) > SHOWN:
            lines.append(f"- and {len(costs) - SHOWN} more (mls prove --all lists them)")
    lines += ["", "## Assumptions", ""]
    opaque = sorted({d for r in results for d in r.conditional_on})
    lines += [f"- {a}" for a in assumptions(spec, results, every, split=True)]
    lines += ["", "## Properties", ""]
    if added:
        lines += [f"Properties {', '.join(added)} come from content pack {pack.name}, not from the spec.", ""]
    for r in ordered(results, pack, spec):
        desc = f" — {r.description}" if r.description else ""
        lines.append(f"### {r.id} ({r.template}{', baseline' if r.baseline else ''}): {r.verdict}{desc}")
        lines += [f"> {pack.name}: {t}" for t in pack_notes(spec, r, pack)]
        if r.conditional_on:
            lines.append(f"conditional on opaque blocks: {', '.join(r.conditional_on)}")
        refuted = [o for o in r.obligations if o.verdict == "REFUTED"]
        if len({o.level for o in refuted}) > 1 or any(o.level == "opaque" for o in refuted):
            counts = [f"{sum(1 for o in refuted if o.level == lv)} {lv}" for lv in LEVELS
                      if any(o.level == lv for o in refuted)]
            lines.append(f"refuted: {', '.join(counts)} (opaque: the counterexample needs an opaque block to "
                         f"return true, which its SQL may never do)" if any(o.level == "opaque" for o in refuted)
                         else f"refuted: {', '.join(counts)}")
        lines.append("")
        obs, hidden = shown(r, every)
        for o in obs:
            level = f" ({o.level})" if o.verdict == "REFUTED" and o.level and len(refuted) > 1 else ""
            lines.append(f"- {o.verdict}{level}: {o.name}" + (f" — {o.message}" if o.message else ""))
            if o.scenario:
                lines.append("  counterexample:")
                lines += ["  " + ln for ln in o.scenario.to_markdown().splitlines()]
            if o.example:
                lines.append("  example:")
                lines += ["  " + ln for ln in o.example.to_markdown().splitlines()]
        if hidden:
            n = sum(hidden.values())
            lines.append(f"- and {n} more refuted ({', '.join(f'{hidden[lv]} {lv}' for lv in LEVELS if lv in hidden)}; "
                         f"mls prove --all lists them)")
        lines.append("")
    if opaque:  # the unverified SQL the verdicts rest on, after the properties so they come first (#165)
        lines += ["## Opaque blocks relied on", ""]
        lines += [f"- {x}" for x in opaque_lines(spec, opaque, short=not every)]
        lines.append("")
    return "\n".join(lines)


def dumps_json(spec: Spec, results: list[PropertyResult], pack=None, added: list[str] = ()) -> str:
    return json.dumps(to_json(spec, results, pack, added), indent=2, default=str)
