"""`mls import --fold` (#156, #160): rules that are the same on several tables become one selector rule.

Two rules fold when they differ only in `id`, `table`, the table's name inside their policy name, and
which opaque block they read, if those blocks have the same signature and SQL.  A predicate names
columns, not tables, so the same text means the same rule on each table.  The folded rule keeps the
first rule's id and place; its name has `{table}` where the table's name was (`{table}_team_read`), so
the expansion gives each table its policy name back; per-table opaque blocks become one block for
each table (`opaque gate on each (team_id) ...`).  The selector is `has_column [c, type]` when the
tables having that column of that type are exactly the group and the rule reads `c` (a column it
does not read would match by coincidence, and a new table with it would take the rule), else
`named [..]`; tables that have the rule's column but another rule are named in a note, as the ones
to look at.

Not folded: a rule a property names by id, a selector or expanded rule, and a rule whose opaque
block another rule also reads.  The fold is checked: the folded spec's expansion must equal the
input's rules, table by table (opaque blocks compared by content), or the input is returned
unchanged with a note."""
from __future__ import annotations

import json
import re
from collections import Counter

from mls.spec.model import Spec


def _sub_table(s: str, table: str) -> str:
    # an underscore is a boundary: policy names join words with it (`docs_team_read`)
    return re.sub(rf"(?<![A-Za-z0-9]){re.escape(table)}(?![A-Za-z0-9])", "{table}", s)


def _deref(x, opaques: dict):
    """The rule (JSON) with each opaque reference replaced by its block's content (no table)."""
    if isinstance(x, dict):
        if set(x) == {"opaque"} and x["opaque"] in opaques:
            o = opaques[x["opaque"]]
            return {"opaque": {k: o.get(k, []) for k in ("columns", "context", "relations", "sql")}}
        return {k: _deref(v, opaques) for k, v in x.items()}
    if isinstance(x, list):
        return [_deref(v, opaques) for v in x]
    return x


def _refs(x, out: list[str]) -> list[str]:
    if isinstance(x, dict):
        if set(x) == {"opaque"} and isinstance(x["opaque"], str):
            out.append(x["opaque"])
        for v in x.values():
            _refs(v, out)
    elif isinstance(x, list):
        for v in x:
            _refs(v, out)
    return out


def _rename(x, names: dict[str, str]):
    if isinstance(x, dict):
        if set(x) == {"opaque"} and x["opaque"] in names:
            return {"opaque": names[x["opaque"]]}
        return {k: _rename(v, names) for k, v in x.items()}
    if isinstance(x, list):
        return [_rename(v, names) for v in x]
    return x


def _key(r: dict, opaques: dict) -> str:
    body = {k: v for k, v in r.items() if k not in ("id", "table", "name")}
    return json.dumps([_sub_table(r["name"], r["table"]), _deref(body, opaques)], sort_keys=True)


def _cols(x, out: list[str]) -> list[str]:
    if isinstance(x, dict):
        for k, v in x.items():
            if k == "col" and isinstance(v, str) and v not in out:
                out.append(v)
            elif k == "columns" and isinstance(v, list):
                out += [c for c in v if isinstance(c, str) and c not in out]
            else:
                _cols(v, out)
    elif isinstance(x, list):
        for v in x:
            _cols(v, out)
    return out


def _selector(raw: dict, tables: list[str], read: list[str]) -> tuple[dict, list[str]]:
    """The selector, and the tables that have the rule's column but are not in the group."""
    governed = [n for n, t in raw["tables"].items() if t.get("mode", "owned") != "observed"]
    first = raw["tables"][tables[0]]["columns"]
    others: list[str] = []
    for c in read:  # a column the rule does not read matching the group would be a coincidence
        if c not in first:
            continue
        typ = first[c]["type"]
        having = [n for n in governed if raw["tables"][n]["columns"].get(c, {}).get("type") == typ]
        if not set(tables) <= set(having):
            continue
        if sorted(having) == sorted(tables):
            return {"has_column": [c, typ]}, []
        others = others or [n for n in having if n not in tables]
    return {"named": list(tables)}, others


def _expanded(spec: Spec) -> Counter:
    opaques = {n: o.model_dump(mode="json", exclude_none=True) for n, o in spec.opaques.items()}
    return Counter(json.dumps(_deref({k: v for k, v in r.model_dump(mode="json", by_alias=True, exclude_none=True)
                                      .items() if k not in ("id", "from", "applies_to")}, opaques), sort_keys=True)
                   for r in spec.rules)


def _block_name(names: list[str], tables: list[str], taken: set[str]) -> str:
    base = re.sub(r"_+", "_", _sub_table(names[0], tables[0]).replace("{table}", "")).strip("_") or "block"
    name, n = base, 1
    while name in taken:
        n += 1
        name = f"{base}_{n}"
    return name


def fold(raw: dict) -> tuple[dict, list[str]]:
    """The spec (JSON) with repeated rules folded into selector rules, and a note per fold and per
    deviation found."""
    from mls.spec import check_spec

    opaques = raw.get("opaques", {})
    named = {ref.get("rule") for p in raw.get("properties", []) if p.get("template") == "invariant_preserved"
             for ref in p.get("invariants", [])}
    readers = Counter(n for r in raw["rules"] for n in set(_refs(r, [])))
    groups: dict[str, list[int]] = {}
    for i, r in enumerate(raw["rules"]):
        if "table" not in r or "applies_to" in r or "from" in r or r["id"] in named:
            continue
        refs = _refs(r, [])
        if any(readers[n] > 1 or n not in opaques or "table" not in opaques[n] for n in refs):
            continue  # a block shared with another rule, or already one for each table
        groups.setdefault(_key(r, opaques), []).append(i)
    notes: list[str] = []
    drop: set[int] = set()
    replace: dict[int, dict] = {}
    new_opaques = {n: o for n, o in opaques.items()}
    taken = set(opaques)
    for k, idx in groups.items():
        tables = [raw["rules"][i]["table"] for i in idx]
        if len(idx) < 2 or len(set(tables)) < len(tables):
            continue
        first = raw["rules"][idx[0]]
        rule = {k2: v for k2, v in first.items() if k2 != "table"}
        if any(raw["rules"][i]["name"] != first["name"] for i in idx):
            rule["name"] = _sub_table(first["name"], first["table"])
        # the opaque blocks become one for each table
        blocks = [_refs(raw["rules"][i], []) for i in idx]
        rename: dict[str, str] = {}
        for pos, name in enumerate(blocks[0]):
            names = [b[pos] for b in blocks]
            gen = _block_name(names, tables, taken)
            taken.add(gen)
            new_opaques[gen] = {k2: v for k2, v in opaques[name].items() if k2 != "table"}
            for n in names:
                new_opaques.pop(n, None)
            rename[name] = gen
        rule = _rename(rule, rename)
        sel, others = _selector(raw, tables, _cols(_deref(first, opaques), []))
        rule["applies_to"] = sel
        replace[idx[0]] = rule
        drop.update(idx[1:])
        how = (f"every governed table with column {sel['has_column'][0]} of type {sel['has_column'][1]}"
               if "has_column" in sel else "the tables it names")
        notes.append(f"rule {first['id']} ({first.get('kind')} {rule['name']}) is the same on {len(idx)} tables "
                     f"and is written once, applying to {how}"
                     + (f", with opaque block{'s' if len(rename) > 1 else ''} {', '.join(rename.values())} for each "
                        f"table" if rename else "")
                     + f"; it stands for {', '.join(raw['rules'][i]['id'] for i in idx)}")
        if others:
            shown = ", ".join(others[:10]) + (f" and {len(others) - 10} more" if len(others) > 10 else "")
            notes.append(f"rule {first['id']}: table{'s' if len(others) > 1 else ''} {shown} "
                         f"{'have' if len(others) > 1 else 'has'} the column it reads but not this rule; "
                         f"look at {'them' if len(others) > 1 else 'it'}")
    if not replace:
        return raw, notes
    out = dict(raw)
    out["rules"] = [replace.get(i, r) for i, r in enumerate(raw["rules"]) if i not in drop]
    if new_opaques or "opaques" in raw:
        out["opaques"] = new_opaques
    try:
        same = _expanded(check_spec(Spec.model_validate(out))) == _expanded(check_spec(Spec.model_validate(raw)))
    except Exception as e:  # a fold the checker refuses is no fold
        same, why = False, str(e).splitlines()[0]
    else:
        why = "its expansion differs from the rules"
    if not same:
        return raw, [f"rules not folded: {why}"]
    return out, notes
