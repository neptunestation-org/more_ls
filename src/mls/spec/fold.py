"""`mls import --fold` (#156): rules that are the same on several tables become one selector rule.

Two rules fold when they differ only in `id` and `table`: same kind, name, role, command, mode and
predicates (a predicate names columns, not tables, so the same text means the same rule on each
table).  The selector is `has_column [c, type]` when the tables having that column of that type are
exactly the group and the rule reads `c` (a column it does not read would match by coincidence, and a
new table with it would take the rule), else `named [..]`.  The folded rule keeps the
first rule's id and place; the checker expands it back to one rule per table, ids `<id>.<table>`.

Not folded: a rule that reads an opaque block (each block is declared for one table), a rule a
property names by id, and a selector or expanded rule.  The fold is checked: the folded spec's
expansion must equal the input's rules, table by table, or the input is returned unchanged with a
note."""
from __future__ import annotations

import json
import re
from collections import Counter

from mls.spec.model import Spec


def _key(r: dict) -> str:
    return json.dumps({k: v for k, v in r.items() if k not in ("id", "table")}, sort_keys=True)


def _cols(x, out: list[str]) -> list[str]:
    if isinstance(x, dict):
        for k, v in x.items():
            if k == "col" and isinstance(v, str) and v not in out:
                out.append(v)
            else:
                _cols(v, out)
    elif isinstance(x, list):
        for v in x:
            _cols(v, out)
    return out


def _selector(raw: dict, tables: list[str], read: list[str]) -> dict:
    governed = [n for n, t in raw["tables"].items() if t.get("mode", "owned") != "observed"]
    first = raw["tables"][tables[0]]["columns"]
    for c in read:  # a column the rule does not read matching the group would be a coincidence
        if c not in first:
            continue
        typ = first[c]["type"]
        having = [n for n in governed if raw["tables"][n]["columns"].get(c, {}).get("type") == typ]
        if sorted(having) == sorted(tables):
            return {"has_column": [c, typ]}
    return {"named": list(tables)}


def _expanded(spec: Spec) -> Counter:
    return Counter(json.dumps({k: v for k, v in r.model_dump(mode="json", by_alias=True, exclude_none=True).items()
                               if k not in ("id", "from", "applies_to")}, sort_keys=True) for r in spec.rules)


def fold(raw: dict) -> tuple[dict, list[str]]:
    """The spec (JSON) with repeated rules folded into selector rules, and a note per fold and per
    kind of rule left as it was."""
    from mls.spec import check_spec

    named = {ref.get("rule") for p in raw.get("properties", []) if p.get("template") == "invariant_preserved"
             for ref in p.get("invariants", [])}
    groups: dict[str, list[int]] = {}
    opaque: dict[str, list[int]] = {}
    for i, r in enumerate(raw["rules"]):
        if "table" not in r or "applies_to" in r or "from" in r or r["id"] in named:
            continue
        k = _key(r)
        (opaque if '"opaque"' in k else groups).setdefault(k, []).append(i)
    notes: list[str] = []
    drop: set[int] = set()
    replace: dict[int, dict] = {}
    for k, idx in groups.items():
        tables = [raw["rules"][i]["table"] for i in idx]
        if len(idx) < 2 or len(set(tables)) < len(tables):
            continue
        first = raw["rules"][idx[0]]
        sel = _selector(raw, tables, _cols(first, []))
        rule = {k2: v for k2, v in first.items() if k2 != "table"}
        rule["applies_to"] = sel
        replace[idx[0]] = rule
        drop.update(idx[1:])
        how = (f"every governed table with column {sel['has_column'][0]} of type {sel['has_column'][1]}"
               if "has_column" in sel else "the tables it names")
        notes.append(f"rule {first['id']} ({first.get('kind')} {first['name']}) is the same on {len(idx)} tables "
                     f"and is written once, applying to {how}; it stands for "
                     f"{', '.join(raw['rules'][i]['id'] for i in idx)}")
    # rules the same but for their opaque blocks' names: they would fold if the blocks were read
    same: dict[str, list[int]] = {}
    for k, idx in opaque.items():
        same.setdefault(re.sub(r'"opaque": "[^"]*"', '"opaque": ""', k), []).extend(idx)
    left = [idx for idx in same.values() if len(idx) > 1]
    if left:
        notes.append(f"{sum(len(i) for i in left)} rules are the same on several tables but read opaque blocks, "
                     f"each declared for one table, so they are not folded; once import reads the helper they call "
                     f"inline, they fold")
    if not replace:
        return raw, notes
    out = dict(raw)
    out["rules"] = [replace.get(i, r) for i, r in enumerate(raw["rules"]) if i not in drop]
    try:
        same_rules = _expanded(check_spec(Spec.model_validate(out))) == _expanded(check_spec(Spec.model_validate(raw)))
    except Exception as e:  # a fold the checker refuses is no fold
        same_rules, why = False, str(e).splitlines()[0]
    else:
        why = "its expansion differs from the rules"
    if not same_rules:
        return raw, [f"rules not folded: {why}"]
    return out, notes

