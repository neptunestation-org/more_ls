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

    [[annotations]]
    kind = "definer"                 # the finding kind it applies to
    when = "trigger"                 # only if this fact of the finding is true (optional)
    unless = "trigger"               # only if it is false or absent (optional)
    each = "misnamed"                # once per item of this list fact, its keys as fields (optional)
    sep = ": "                       # joins it to the finding's text (default "; ")
    text = "pin it: alter function {function} set search_path = pg_catalog, public"

`{name}` in a text is a fact of the finding: `table`, `level`, `rules`, `conditional_on`, and the
facts of its kind (`Finding.facts`, listed per kind in the reference); a list is written joined by
"; ".  The JSON output keeps the engine's message and facts apart
from the pack's annotations.
"""
from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError

HERE = Path(__file__).parent
LEVELS = ("unconditional", "conditional", "opaque")


class PackError(Exception):
    pass


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Ranking(_Strict):
    kinds: list[str] | None = None
    levels: bool | None = None
    show_first: str | None = None
    by_fact: dict[str, str] | None = None


class Annotation(_Strict):
    kind: str
    text: str
    when: str | None = None
    unless: str | None = None
    each: str | None = None
    sep: str = "; "


class PackFile(_Strict):
    name: str
    goals: str = ""
    extends: str | None = None
    fail_on: list[str] | None = None
    ranking: Ranking = Ranking()
    annotations: list[Annotation] = []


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
    annotations: list[Annotation] = field(default_factory=list)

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
        self.annotations += f.annotations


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
    try:
        f = PackFile.model_validate(tomllib.loads(path.read_text()))
    except tomllib.TOMLDecodeError as e:
        raise PackError(f"pack {path}: not TOML ({e})\n  fix: correct the file") from None
    except ValidationError as e:
        errs = "; ".join(f"{'.'.join(map(str, x['loc'])) or '(top)'}: {x['msg']}" for x in e.errors())
        raise PackError(f"pack {path}: {errs}\n  fix: the keys a pack may have are name, goals, extends, fail_on, "
                        f"[ranking] (kinds, levels, show_first, by_fact) and [[annotations]] (kind, text, when, "
                        f"unless, each, sep)") from None
    if f.name in seen:
        raise PackError(f"pack {path}: '{f.name}' extends itself through {' -> '.join(seen)}\n  fix: remove the cycle")
    for i, a in enumerate(f.annotations):
        if a.kind not in kinds:
            raise PackError(f"pack {path}: annotations[{i}].kind '{a.kind}' is not a finding kind\n  fix: use one "
                            f"of {', '.join(kinds)}")
    for k in (f.ranking.kinds or []) + list((f.ranking.by_fact or {})):
        if k not in kinds:
            raise PackError(f"pack {path}: ranking names '{k}', which is not a finding kind\n  fix: use one of "
                            f"{', '.join(kinds)}")
    if f.ranking.show_first is not None and f.ranking.show_first not in LEVELS:
        raise PackError(f"pack {path}: ranking.show_first '{f.ranking.show_first}' is not a level\n  fix: use one "
                        f"of {', '.join(LEVELS)}")
    for g in f.fail_on or []:
        k, _, lv = g.partition(":")
        if k not in kinds or (lv and lv not in LEVELS):
            raise PackError(f"pack {path}: fail_on '{g}' is not KIND or KIND:LEVEL\n  fix: a kind is one of "
                            f"{', '.join(kinds)}; a level one of {', '.join(LEVELS)}")
    parents = _read(f.extends, kinds, seen + (f.name,)) if f.extends else []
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
        items = facts.get(a.each) or [] if a.each else [{}]
        for item in items:
            values = _Facts({k: _value(v) for k, v in {**facts, **item}.items()})
            out.append((a.sep, a.text.format_map(values)))
    return out
