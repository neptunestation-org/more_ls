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

Per-table opaque blocks with the same content on several tables become one block for each table
first, renamed in every rule reading them (#162: a policy's block is read by one rule per role or
command), when every reader is a plain rule on the block's table.  Not folded: a rule a property
names by id, a selector or expanded rule, and a rule reading a block of its own table.  The fold is checked: the folded spec's expansion must equal the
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


def _generic_blocks(raw: dict) -> dict[str, str]:
    """Per-table opaque blocks with the same content on several tables, each to the name of one block
    for each table (#162: a policy's block is read by several rules, one per role or command, and
    each table's block has its own name).  A block qualifies when every rule reading it is a plain rule
    on its own table: renaming it then changes no rule's meaning, only which predicate it names."""
    opaques = raw.get("opaques", {})
    ok = {n for n, o in opaques.items() if "table" in o}
    for r in raw["rules"]:
        for n in _refs(r, []):
            if n in ok and ("applies_to" in r or "from" in r or r.get("table") != opaques[n]["table"]):
                ok.discard(n)
    content: dict[str, list[str]] = {}
    for n in ok:
        o = opaques[n]
        content.setdefault(json.dumps({k: o.get(k, []) for k in ("columns", "context", "relations", "sql")},
                                      sort_keys=True), []).append(n)
    out: dict[str, str] = {}
    taken = set(opaques)
    for names in content.values():
        names = sorted(names, key=list(opaques).index)
        tables = [opaques[n]["table"] for n in names]
        if len(set(tables)) < 2:
            continue
        gen = _block_name(names, tables, (taken - set(names)) | set(out.values()))
        taken.add(gen)
        out.update({n: gen for n in names})
    return out


def fold(raw: dict) -> tuple[dict, list[str]]:
    """The spec (JSON) with repeated rules folded into selector rules, and a note per fold and per
    deviation found."""
    from mls.spec import check_spec

    opaques = raw.get("opaques", {})
    rename = _generic_blocks(raw)
    new_opaques = {}
    for n, o in opaques.items():
        if n not in rename:
            new_opaques[n] = o
        elif rename[n] not in new_opaques:
            new_opaques[rename[n]] = {k: v for k, v in o.items() if k != "table"}
    rules = [_rename(r, rename) for r in raw["rules"]]
    named = {ref.get("rule") for p in raw.get("properties", []) if p.get("template") == "invariant_preserved"
             for ref in p.get("invariants", [])}
    groups: dict[str, list[int]] = {}
    for i, r in enumerate(rules):
        if "table" not in r or "applies_to" in r or "from" in r or r["id"] in named:
            continue
        if any(n not in new_opaques or "table" in new_opaques[n] for n in _refs(r, [])):
            continue  # a block of its own table: the rule is not the same on another table
        groups.setdefault(_key(r, new_opaques), []).append(i)
    notes: list[str] = []
    drop: set[int] = set()
    replace: dict[int, dict] = {}
    for k, idx in groups.items():
        tables = [rules[i]["table"] for i in idx]
        if len(idx) < 2 or len(set(tables)) < len(tables):
            continue
        first = rules[idx[0]]
        rule = {k2: v for k2, v in first.items() if k2 != "table"}
        if any(rules[i]["name"] != first["name"] for i in idx):
            rule["name"] = _sub_table(first["name"], first["table"])
        blocks = list(dict.fromkeys(_refs(first, [])))
        sel, others = _selector(raw, tables, _cols(_deref(first, new_opaques), []))
        rule["applies_to"] = sel
        replace[idx[0]] = rule
        drop.update(idx[1:])
        how = (f"every governed table with column {sel['has_column'][0]} of type {sel['has_column'][1]}"
               if "has_column" in sel else "the tables it names")
        notes.append(f"rule {first['id']} ({first.get('kind')} {rule['name']}) is the same on {len(idx)} tables "
                     f"and is written once, applying to {how}"
                     + (f", with opaque block{'s' if len(blocks) > 1 else ''} {', '.join(blocks)} for each "
                        f"table" if blocks else "")
                     + f"; it stands for {', '.join(rules[i]['id'] for i in idx)}")
        if others:
            shown = ", ".join(others[:10]) + (f" and {len(others) - 10} more" if len(others) > 10 else "")
            notes.append(f"rule {first['id']}: table{'s' if len(others) > 1 else ''} {shown} "
                         f"{'have' if len(others) > 1 else 'has'} the column it reads but not this rule; "
                         f"look at {'them' if len(others) > 1 else 'it'}")
    if not replace:
        return raw, notes
    out = dict(raw)
    out["rules"] = [replace.get(i, r) for i, r in enumerate(rules) if i not in drop]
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
