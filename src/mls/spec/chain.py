"""The levels of a relation (D56).  A base relation is one level, its table's (key, value); a
composed relation adds one level per hop.  Every consumer that needs a relation's tables reads
them here, so a composed relation is never mistaken for one table.

The compiler also needs the prefixes of a chain (the D21 visibility policy of hop `i` reads the
relation up to hop `i - 1`): `name/i` is the relation `name` cut after its `i`-th hop.  A prefix
name never appears in a spec (relation names are identifiers); it is internal to the derived
policies and their encodings."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from mls.spec.model import ComposedRelation, Relation, Spec


@dataclass(frozen=True)
class Level:
    table: str
    key: str | None   # None: the base level of a set relation (#63), no key column
    value: str
    where: Any = None  # the level's condition: the base relation's (D61) or the hop's (#101)
    up: str | None = None  # #101: the base level goes up this hierarchy, to every group above
    elements: bool = False  # #101: a hop to each element of the array column `value`


def is_set(spec: Spec, name: str) -> bool:
    """#63: the relation (or a prefix of one) starts from a set relation: its facts are values only
    (encoded with one fixed key, `logic/tvl.py:SET_KEY`), and a membership in it has no key."""
    rel = spec.relations.get(base_name(spec, name))
    return isinstance(rel, Relation) and rel.key is None


def split(name: str) -> tuple[str, int | None]:
    """`r/2` -> (`r`, 2); `r` -> (`r`, None)."""
    if "/" in name:
        base, _, i = name.partition("/")
        return base, int(i)
    return name, None


def prefix(name: str, hops: int) -> str:
    """The relation `name` cut after `hops` hops (0: its base relation)."""
    return name if hops is None else f"{name}/{hops}"


def levels(spec: Spec, name: str) -> list[Level]:
    rname, cut = split(name)
    rel = spec.relations[rname]
    if isinstance(rel, Relation):
        return [Level(rel.table, rel.key, rel.value, rel.where)]
    assert isinstance(rel, ComposedRelation)
    base = spec.relations[rel.of]
    out = [Level(base.table, base.key, base.value, base.where, rel.up)] + [
        Level(h.table, h.key, h.value, h.where, elements=h.elements) for h in rel.through]
    return out if cut is None else out[:cut + 1]


def single_keys(spec: Spec, table: str) -> set[str]:
    """The columns that are a key of `table` on their own (the primary key or a unique set)."""
    t = spec.tables[table]
    sets = ([t.primary_key] if t.primary_key else []) + list(t.unique or [])
    return {s[0] for s in sets if len(s) == 1}


def is_lookup(spec: Spec, lvl: Level) -> bool:
    """D56: a hop whose value is unique on its own, so that each value has one key and the step back
    from a value is a function.  Every other hop (up a foreign key, #43, or through a membership
    table whose pair alone is unique, #33, or to an array's elements, #101) is read forwards only, as
    its own relation symbol."""
    return not lvl.elements and lvl.value in single_keys(spec, lvl.table)


def is_up(spec: Spec, lvl: Level) -> bool:
    """#43: a hop up a foreign key: its key is unique and its value is not (a project's
    organization), so a value may have many rows and the hop is no function from value to key."""
    keys = single_keys(spec, lvl.table)
    return not lvl.elements and lvl.value not in keys and lvl.key in keys


def cond_tag(cond) -> str:
    """A condition's short name in symbols named after a definition: '' for none."""
    import hashlib
    import json

    if cond is None:
        return ""
    return "#" + hashlib.sha1(json.dumps(cond.model_dump(mode="json", by_alias=True, exclude_none=True),
                                         sort_keys=True).encode()).hexdigest()[:10]


def up_name(spec: Spec, name: str, i: int) -> str:
    """The relation symbol of the chain `name` cut after its upward hop `i` (#43): named after its
    definition, the base relation's table, key, value and condition and then the hops, never a
    relation's name, so identical chains share it (in a spec, and across the two versions a diff
    compares, where an import and the loop name the same relation differently)."""
    lv = levels(spec, name)
    # #101: a hop's condition is part of the definition too, after its step
    return ".".join(f"{h.table}.{h.key}.{h.value}" + ("[]" if h.elements else "")  # #101: its elements
                    + (cond_tag(h.where) if n else "")
                    + (f"^{h.up}" if h.up else "")  # #101: and its way up a hierarchy
                    for n, h in enumerate(lv[:i + 1])) + cond_tag(condition(spec, name))


def base_name(spec: Spec, name: str) -> str:
    """The base relation a relation (or a prefix of one) starts from."""
    rname, _ = split(name)
    rel = spec.relations[rname]
    return rel.of if isinstance(rel, ComposedRelation) else rname


def is_composed(spec: Spec, name: str) -> bool:
    lv = levels(spec, name)
    return len(lv) > 1 or lv[0].up is not None


def up_relations(spec: Spec) -> frozenset[str]:
    """#101: the relations that go up a hierarchy.  Always read through a helper: the walk up is a
    recursive query over the hierarchy's table, which no policy of the caller's could follow."""
    return frozenset(n for n, r in spec.relations.items() if isinstance(r, ComposedRelation) and r.up)


def hop_prefix(spec: Spec, name: str, i: int) -> str:
    """The relation whose values are the keys of level `i` (i ≥ 1): the base relation for the
    first hop, else the prefix `name/(i-1)`."""
    if i == 1 and levels(spec, name)[0].up is None:
        return base_name(spec, name)
    return prefix(split(name)[0], i - 1)  # #101: after a way up, the base level with it, `R/0`


def key_type(spec: Spec, name: str) -> str | None:
    lv = levels(spec, name)[0]
    return None if lv.key is None else spec.tables[lv.table].columns[lv.key].type


def value_type(spec: Spec, name: str) -> str:
    lv = levels(spec, name)[-1]
    return "text" if lv.elements else spec.tables[lv.table].columns[lv.value].type  # #101: an element's


def condition(spec: Spec, name: str):
    """The condition of the base relation a relation (or prefix) starts from (D61), or None."""
    rel = spec.relations[base_name(spec, name)]
    return rel.where if isinstance(rel, Relation) else None


def read_columns(spec: Spec, name: str) -> list[tuple[str, set[str]]]:
    """(table, columns) a membership in `name` reads at each level: the level's key and value,
    and the columns of its condition (D61; a hop's, #101)."""
    from pydantic import BaseModel

    from mls.spec.model import ColRef

    def cols(obj, out: set[str]) -> set[str]:
        if isinstance(obj, ColRef):
            out.add(obj.col)
        elif isinstance(obj, BaseModel):
            for f in type(obj).model_fields:
                cols(getattr(obj, f), out)
        elif isinstance(obj, (list, tuple)):
            for x in obj:
                cols(x, out)
        return out

    out = [(lv.table, {c for c in (lv.key, lv.value) if c is not None}) for lv in levels(spec, name)]
    for (_, cs), lv in zip(out, levels(spec, name)):
        if lv.where is not None:
            cols(lv.where, cs)
    return out
