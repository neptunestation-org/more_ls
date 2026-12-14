"""Content packs (#171): the judgments MLS's own output leaves out.

The engine states facts and proof levels.  A pack is a named TOML file that a user, or an LLM
acting for one, brings to it: how to order findings, wording attached to finding kinds (hints,
checklists, fix templates), and the `--fail-on` gates CI uses by default.  `mls lint` loads the
built-in `default` pack unless `--pack` names others; `--pack none` loads none.  A pack is either a
built-in name (a file of this directory) or a path to a `.toml` file.

A pack file (every key but `name` optional):

    name = "my-pack"
    goals = "what the pack is for, in a sentence or two"
    extends = "default"              # another pack, loaded first
    fail_on = ["exposure:unconditional"]

    [ranking]
    kinds = ["exposure", "bypass"]   # these kinds first, in this order; the rest after, by name
    levels = true                    # within a kind: unconditional, conditional, opaque
    show_first = "unconditional"     # never hide these behind the per-kind cap
    by_fact = { definer = "trigger" }  # within a kind, by a fact of the finding (false first)
    first_if = { membership = "open" } # within a kind, by a fact of the finding (true first)

    [[annotations]]
    kind = "definer"                 # the finding kind it applies to
    when = "trigger"                 # only if this fact of the finding is true (optional)
    unless = "trigger"               # only if it is false or absent (optional)
    each = "misnamed"                # once per item of this list fact, its keys as fields (optional)
    sep = ": "                       # joins it to the finding's text (default "; ")
    text = "pin it: alter function {function} set search_path = pg_catalog, public"

    [suggest]                        # what `mls suggest` proposes
    generators = ["no_access", "least_privilege", "tenant_isolation"]
    exception_note = "tighten the rules, or keep the exception if it is meant"

    [params]                         # what `--param name=value` fills in the property templates
    tenant_column = "the column that partitions rows among tenants"

    [[properties]]                   # a terse property line; `mls suggest` and `mls prove` add it
    text = "TI tenant_isolation applies_to has_column({tenant_column}): ..."

    [ranking]
    properties = ["tenant_isolation"]  # the report lists refuted properties of these templates first
    properties_first_if = "open"       # and among them, those with this fact true first

An annotation of kind `refuted` is attached to a refuted property in the proof report; its facts
are `id`, `template`, `table`, `roles` (the roles of its refuted obligations), `open_roles` (those
of them `identity.open` names) and `open`; `template` limits it to one property template.

`{name}` in a text is a fact of the finding, or a `--param` value: `table`, `level`, `rules`, `conditional_on`, and the
facts of its kind (`Finding.facts`, listed per kind in the reference); a list is written joined by
"; ".  The JSON output keeps the engine's message and facts apart
from the pack's annotations.
"""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

HERE = Path(__file__).parent
LEVELS = ("unconditional", "conditional", "opaque")
REPORT_KINDS = ("refuted",)  # annotations on the proof report: a refuted property
GENERATORS = ("no_access", "least_privilege", "tenant_isolation")  # what `mls suggest` can propose
TEMPLATES = ("tenant_isolation", "column_immutable", "monotone_in", "write_subset_read", "least_privilege",
             "invariant_preserved", "always_on_update", "changes_only", "custom", "must_allow", "role_separation",
             "no_access")
PARAM_VALUE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


class PackError(Exception):
    pass


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Ranking(_Strict):
    kinds: list[str] | None = None
    levels: bool | None = None
    show_first: str | None = None
    by_fact: dict[str, str] | None = None
    first_if: dict[str, str] | None = None
    properties: list[str] | None = None
    properties_first_if: str | None = None


class Suggest(_Strict):
    generators: list[str] | None = None
    exception_note: str | None = None


class PropertyTemplate(_Strict):
    text: str


DERIVED_NAME = re.compile(r"[a-z][a-z0-9 _-]*")


class DerivedFinding(_Strict):
    """A finding the pack names, made from an engine finding of kind `from` whose facts meet `when`
    (all true) and `unless` (all false): the pack's judgment of what those facts mean."""
    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    kind: str
    from_: str = Field(alias="from")
    when: list[str] = []
    unless: list[str] = []
    level: str | None = None
    text: str


class Annotation(_Strict):
    kind: str
    text: str
    when: str | None = None
    unless: str | None = None
    each: str | None = None
    sep: str = "; "
    template: str | None = None   # kind "refuted": only properties of this template


class PackFile(_Strict):
    name: str
    goals: str = ""
    extends: str | None = None
    fail_on: list[str] | None = None
    ranking: Ranking = Ranking()
    annotations: list[Annotation] = []
    suggest: Suggest = Suggest()
    params: dict[str, str] = {}
    properties: list[PropertyTemplate] = []
    findings: list[DerivedFinding] = []


@dataclass
class Pack:
    """One or more pack files merged: later ones add annotations and override what they set."""
    names: list[str] = field(default_factory=list)
    goals: list[str] = field(default_factory=list)
    fail_on: list[str] = field(default_factory=list)
    kinds: list[str] = field(default_factory=list)
    levels: bool = False
    show_first: str | None = None
    by_fact: dict[str, str] = field(default_factory=dict)
    first_if: dict[str, str] = field(default_factory=dict)
    properties_first_if: str | None = None
    annotations: list[Annotation] = field(default_factory=list)
    generators: list[str] = field(default_factory=list)
    exception_note: str | None = None
    params: dict[str, str] = field(default_factory=dict)
    properties: list[tuple[str, str]] = field(default_factory=list)  # (pack name, terse line)
    property_order: list[str] = field(default_factory=list)
    values: dict[str, str] = field(default_factory=dict)  # the --param values given, readable by annotations
    findings: list[tuple[str, DerivedFinding]] = field(default_factory=list)  # (pack name, derived finding)

    @property
    def name(self) -> str:
        return "+".join(self.names) or "none"

    def add(self, f: PackFile) -> None:
        self.names.append(f.name)
        if f.goals:
            self.goals.append(f.goals.strip())
        if f.fail_on is not None:
            self.fail_on = list(f.fail_on)
        r = f.ranking
        if r.kinds is not None:
            self.kinds = list(r.kinds)
        if r.levels is not None:
            self.levels = r.levels
        if r.show_first is not None:
            self.show_first = r.show_first
        if r.by_fact is not None:
            self.by_fact.update(r.by_fact)
        if r.first_if is not None:
            self.first_if.update(r.first_if)
        if r.properties_first_if is not None:
            self.properties_first_if = r.properties_first_if
        self.annotations += f.annotations
        if r.properties is not None:
            self.property_order = list(r.properties)
        if f.suggest.generators is not None:
            self.generators = list(f.suggest.generators)
        if f.suggest.exception_note is not None:
            self.exception_note = f.suggest.exception_note
        self.params.update(f.params)
        self.properties += [(f.name, t.text) for t in f.properties]
        self.findings += [(f.name, d) for d in f.findings]


NONE = Pack()


def builtin() -> list[str]:
    return sorted(p.stem for p in HERE.glob("*.toml"))


def _file(ref: str) -> Path:
    if ref.endswith(".toml") or "/" in ref:
        path = Path(ref)
        if not path.is_file():
            raise PackError(f"pack file '{ref}' does not exist\n  fix: give the path of a .toml pack file, or one "
                            f"of the built-in packs: {', '.join(builtin())}")
        return path
    path = HERE / f"{ref}.toml"
    if not path.is_file():
        raise PackError(f"'{ref}' is not a built-in pack\n  fix: use one of {', '.join(builtin())}, 'none', or "
                        f"the path of a .toml pack file")
    return path


def _read(ref: str, kinds: tuple[str, ...], seen: tuple[str, ...]) -> list[PackFile]:
    path = _file(ref)
    kinds = tuple(kinds) + tuple(k for k in REPORT_KINDS if k not in kinds)
    try:
        f = PackFile.model_validate(tomllib.loads(path.read_text()))
    except tomllib.TOMLDecodeError as e:
        raise PackError(f"pack {path}: not TOML ({e})\n  fix: correct the file") from None
    except ValidationError as e:
        errs = "; ".join(f"{'.'.join(map(str, x['loc'])) or '(top)'}: {x['msg']}" for x in e.errors())
        raise PackError(f"pack {path}: {errs}\n  fix: the keys a pack may have are name, goals, extends, fail_on, "
                        f"[ranking] (kinds, levels, show_first, by_fact, properties), [[annotations]] (kind, text, "
                        f"when, unless, each, sep, template), [suggest] (generators, exception_note), [params], "
                        f"[[properties]] (text) and [[findings]] (kind, from, when, unless, level, text)") from None
    if f.name in seen:
        raise PackError(f"pack {path}: '{f.name}' extends itself through {' -> '.join(seen)}\n  fix: remove the cycle")
    parents = _read(f.extends, kinds, seen + (f.name,)) if f.extends else []
    base = tuple(k for k in kinds if k not in REPORT_KINDS)
    for i, d in enumerate(f.findings):
        if not DERIVED_NAME.fullmatch(d.kind) or d.kind in kinds:
            raise PackError(f"pack {path}: findings[{i}].kind '{d.kind}' must be a new name (lower case letters, "
                            f"digits, spaces, - and _), not an engine kind\n  fix: name the judgment, e.g. "
                            f"\"caller-supplied identity\"")
        if d.from_ not in base:
            raise PackError(f"pack {path}: findings[{i}].from '{d.from_}' is not an engine finding kind\n  fix: use "
                            f"one of {', '.join(base)}")
        if d.level is not None and d.level not in LEVELS:
            raise PackError(f"pack {path}: findings[{i}].level '{d.level}' is not a level\n  fix: use one of "
                            f"{', '.join(LEVELS)}")
    kinds = tuple(kinds) + tuple(d.kind for p in parents + [f] for d in p.findings)
    for i, a in enumerate(f.annotations):
        if a.kind not in kinds:
            raise PackError(f"pack {path}: annotations[{i}].kind '{a.kind}' is not a finding kind\n  fix: use one "
                            f"of {', '.join(kinds)}")
    for i, a in enumerate(f.annotations):
        if a.template is not None and (a.kind not in REPORT_KINDS or a.template not in TEMPLATES):
            raise PackError(f"pack {path}: annotations[{i}].template applies to kind 'refuted' and names a property "
                            f"template\n  fix: set kind = \"refuted\" and one of {', '.join(TEMPLATES)}")
    for k in (f.ranking.kinds or []) + list(f.ranking.by_fact or {}) + list(f.ranking.first_if or {}):
        if k not in kinds:
            raise PackError(f"pack {path}: ranking names '{k}', which is not a finding kind\n  fix: use one of "
                            f"{', '.join(kinds)}")
    for g in f.suggest.generators or []:
        if g not in GENERATORS:
            raise PackError(f"pack {path}: suggest.generators names '{g}'\n  fix: use one of {', '.join(GENERATORS)}")
    for t in f.ranking.properties or []:
        if t not in TEMPLATES:
            raise PackError(f"pack {path}: ranking.properties names '{t}', which is not a property template\n  fix: "
                            f"use one of {', '.join(TEMPLATES)}")
    if f.ranking.show_first is not None and f.ranking.show_first not in LEVELS:
        raise PackError(f"pack {path}: ranking.show_first '{f.ranking.show_first}' is not a level\n  fix: use one "
                        f"of {', '.join(LEVELS)}")
    for g in f.fail_on or []:
        k, _, lv = g.partition(":")
        if k not in kinds or (lv and lv not in LEVELS):
            raise PackError(f"pack {path}: fail_on '{g}' is not KIND or KIND:LEVEL\n  fix: a kind is one of "
                            f"{', '.join(kinds)}; a level one of {', '.join(LEVELS)}")
    return parents + [f]


def load(refs: list[str] | None, kinds: tuple[str, ...]) -> Pack:
    """The packs `--pack` names (`None`: the built-in `default`; `["none"]`: no pack), merged in order."""
    refs = ["default"] if not refs else refs
    if "none" in refs:
        if len(refs) > 1:
            raise PackError("--pack none cannot be combined with other packs\n  fix: give either none or the packs")
        return Pack()
    pack = Pack()
    done: set[str] = set()
    for ref in refs:
        for f in _read(ref, kinds, ()):
            if f.name not in done:  # a pack two others extend is loaded once
                done.add(f.name)
                pack.add(f)
    return pack


class _Facts(dict):
    def __missing__(self, key: str) -> str:
        raise PackError(f"an annotation reads fact '{key}', which this finding does not have\n  fix: use a fact "
                        f"the finding kind lists in the reference, or guard the annotation with `when`")


def _value(v: Any) -> Any:
    return "; ".join(map(str, v)) if isinstance(v, list) else v


def annotations(pack: Pack, kind: str, facts: dict[str, Any]) -> list[tuple[str, str]]:
    """The (separator, text) pairs the pack attaches to a finding with these facts."""
    out = []
    for a in pack.annotations:
        if a.kind != kind or (a.when and not facts.get(a.when)) or (a.unless and facts.get(a.unless)):
            continue
        if a.template is not None and facts.get("template") != a.template:
            continue
        items = facts.get(a.each) or [] if a.each else [{}]
        for item in items:
            values = _Facts({k: _value(v) for k, v in {**pack.values, **facts, **item}.items()})
            out.append((a.sep, a.text.format_map(values)))
    return out


def parse_params(items: list[str] | None) -> dict[str, str]:
    """`--param name=value` as a dict."""
    out = {}
    for it in items or []:
        name, eq, value = it.partition("=")
        if not eq or not name:
            raise PackError(f"--param '{it}' is not name=value\n  fix: e.g. --param tenant_column=team_id")
        out[name.strip()] = value.strip()
    return out


def properties(pack: Pack, given: dict[str, str]) -> list[dict]:
    """The pack's property templates filled with `given` (`--param`), as property JSON, each
    carrying the pack it came from.  A parameter value is an identifier (a column, relation or role
    name), so a filled line is never other syntax than the template's."""
    from mls.errors import SpecError
    from mls.spec.syntax import parse_section

    for name, value in given.items():
        if name not in pack.params:
            raise PackError(f"--param {name}: pack {pack.name} has no parameter '{name}'\n  fix: its parameters are "
                            f"{', '.join(pack.params) or '(none)'}")
        if not PARAM_VALUE.fullmatch(value):
            raise PackError(f"--param {name}={value}: a value is a name (letters, digits, _)\n  fix: give the "
                            f"column, relation or role name")
    pack.values = dict(given)
    out = []
    for source, text in pack.properties:
        needed = re.findall(r"\{(\w+)\}", text)
        missing = [n for n in dict.fromkeys(needed) if n not in given]
        if missing:
            raise PackError(f"pack {source} needs " + "; ".join(
                f"--param {n}=<{pack.params.get(n, 'a value')}>" for n in missing)
                + f"\n  fix: give {'it' if len(missing) == 1 else 'them'}, or leave the pack out")
        filled = re.sub(r"\{(\w+)\}", lambda m: given[m.group(1)], text)
        try:
            items = parse_section(f"properties {{\n  {filled}\n}}", "properties").data["properties"]
        except SpecError as e:
            raise PackError(f"pack {source}: property template '{filled}' does not parse: {e.errors[0].message}\n"
                            f"  fix: correct the template (REFERENCE section 13 has the property syntax)") from None
        out += [{**p, "_pack": source} for p in items]
    return out


def derived(pack: Pack, kind: str, facts: dict[str, Any]) -> list[tuple[str, DerivedFinding, str]]:
    """The pack's derived findings an engine finding of `kind` with `facts` gives: (pack name, the
    definition, its text)."""
    out = []
    for source, d in pack.findings:
        if d.from_ != kind or not all(facts.get(w) for w in d.when) or any(facts.get(u) for u in d.unless):
            continue
        values = _Facts({k: _value(v) for k, v in {**pack.values, **facts}.items()})
        out.append((source, d, d.text.format_map(values)))
    return out
