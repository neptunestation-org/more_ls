"""Render a solver model as a concrete scenario (the human-facing counterexample, D10)."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any

from mls.logic.solve import Model
from mls.logic.term import FALSE, TRUE, Sort
from decimal import Decimal

from mls.logic.tvl import ARRAY_EMPTY, ARRAY_HAS, ARRAY_HAS_NULL, TEXT_LENGTH, TEXT_LOWER, has_parent_fun, hop_exists_fun, hop_key_fun, parent_fun, rel_fun
from mls.props.obligations import Obligation
from mls.spec.model import ARRAY_TYPES, CONTEXT_NOW, MAX_HOPS, ComposedRelation, Spec


@dataclass
class Scenario:
    context: dict[str, Any] = field(default_factory=dict)
    rows: dict[str, dict[str, Any]] = field(default_factory=dict)     # row name -> {table, values}
    relations: dict[str, list[list[Any]]] = field(default_factory=dict)  # "rel[@tag]" -> pairs
    hierarchies: dict[str, list[list[Any]]] = field(default_factory=dict)  # name -> (child, parent)
    hops: dict[str, list[list[Any]]] = field(default_factory=dict)  # "T(key, value)" -> (key, value) rows (D56)

    def to_dict(self) -> dict:
        return asdict(self)

    def to_markdown(self) -> str:
        lines = []
        if self.context:
            lines.append("- context: " + ", ".join(f"{k} not set" if v is None else f"{k} = {v}"
                                                   for k, v in self.context.items()))
        for name, r in self.rows.items():
            vals = ", ".join(f"{k} = {v}" for k, v in r["values"].items())
            lines.append(f"- {name} ({r['table']}): {vals}")
        for name, pairs in self.relations.items():
            # #87: a set's (a relation with no key) members are single values
            shown = ", ".join(f"({p[0]}, {p[1]})" if len(p) == 2 else str(p[0]) for p in pairs) if pairs else "∅"
            lines.append(f"- {name} = {{{shown}}}")
        for name, pairs in self.hierarchies.items():
            shown = ", ".join(f"{a} → {b}" for a, b in pairs) if pairs else "no parent links"
            lines.append(f"- hierarchy {name}: {shown}")
        for name, pairs in self.hops.items():
            shown = ", ".join(f"({a}, {b})" for a, b in pairs) if pairs else "∅"
            lines.append(f"- {name} = {{{shown}}}")
        return "\n".join(lines)


def _render(spec: Spec, type_: str, v: int | None, consts: dict[int, str], now: int | None) -> Any:
    if v is None:
        return None
    if type_ == "bool":
        return v != 0
    if type_ in ("text", "uuid", "enum"):
        if v in consts:
            return consts[v]
        return f"{type_}#{v}"
    if type_ in ("date", "time"):
        return f"{type_}#{v}"  # #116: only its order to the row's other values of its type matters
    if type_ == "timestamp":
        if now is not None:
            d = v - now
            return "now" if d == 0 else (f"now+{d}" if d > 0 else f"now{d}")
        return f"t#{v}"
    return v


def render_scenario(spec: Spec, ob: Obligation, model: Model) -> Scenario:
    consts: dict[int, str] = {}
    for e in ob.encoders:
        for s, i in e.consts.items():
            consts[i] = repr(s)
    sc = Scenario()
    universe: dict[str, set[int]] = {}  # type -> integers that appear with that type
    const_types: dict[str, set[str]] = {}  # encoders may share the interning table
    for e in ob.encoders:
        for value, tys in e.const_types.items():
            const_types.setdefault(value, set()).update(tys)
    for e in ob.encoders:
        for value, i in e.consts.items():
            for ty in const_types.get(value, {"text", "uuid"}):
                universe.setdefault(ty, set()).add(i)
    now = model.var(f"ctx.{CONTEXT_NOW}", Sort.INT)
    for name in [*spec.identity.context, CONTEXT_NOW]:
        v = model.var(f"ctx.{name}", Sort.INT)
        cv = spec.identity.context.get(name)
        if v is not None and cv is not None and cv.array:
            # #121: the list holds the tested rows' values it has (other values change no verdict),
            # NULL for a NULL element; an empty list holds nothing
            elems: list[str] = []
            if not model.app(ARRAY_EMPTY, v):
                for r, table, col in sorted({x for e in ob.encoders for x in e.ctx_elements.get(name, ())}):
                    x = model.var(f"{r}.{col}", Sort.INT)
                    c = spec.tables[table].columns[col]
                    null = c.nullable and model.var(f"{r}.{col}.null", Sort.BOOL)
                    if x is not None and not null and model.app(ARRAY_HAS, v, x):
                        universe.setdefault(c.type, set()).add(x)
                        elems.append(_render(spec, c.type, x, consts, now))
                for k in sorted({x for e in ob.encoders for x in e.ctx_consts.get(name, ())}, key=str):
                    i = k if isinstance(k, int) else ob.encoders[0].const_id(k)  # #123: a tested constant
                    if model.app(ARRAY_HAS, v, i):
                        elems.append(_render(spec, cv.type, i, consts, now))
                if model.app(ARRAY_HAS_NULL, v):
                    elems.append("NULL")
                if not elems:  # not empty, yet none of the tested values: a value no row has
                    elems.append(f"another {cv.type}")
            sc.context[name] = "{" + ", ".join(dict.fromkeys(elems)) + "}"
        elif v is not None:
            ty = spec.context_type(name)
            universe.setdefault(ty, set()).add(v)
            sc.context[name] = _render(spec, ty, v, consts, now)
        null = ob.encoders[0].ctx_null(name) if ob.encoders and name in spec.identity.context else FALSE
        if null == TRUE or (null not in (TRUE, FALSE) and model.var(f"ctx.{name}.null", Sort.BOOL)):
            sc.context[name] = None  # #78: a caller who lacks the value (#98: or whose sessions never have it)
    tested: dict[tuple[str, str], set[str]] = {}  # D88: per array column, the labels the obligation tested
    for e in ob.encoders:
        for k, xs in e.array_labels.items():
            tested.setdefault(k, set()).update(xs)
    ids = {x: i for e in ob.encoders for x, i in e.consts.items()}
    lengths = any(e.lengths_used for e in ob.encoders)
    lowers = any(e.lowers_used for e in ob.encoders)
    for row, table in ob.rows.items():
        values = {}
        for col, c in spec.tables[table].columns.items():
            v = model.var(f"{row}.{col}", Sort.INT)
            if v is None:
                continue  # column not mentioned by the obligation
            if c.nullable and model.var(f"{row}.{col}.null", Sort.BOOL):
                values[col] = None
            elif c.type in ARRAY_TYPES:
                # D88: the labels tested on this column that it holds, and NULL for a NULL element
                # (any other label changes no verdict); an array no label was tested on is a value
                labels = sorted(tested.get((table, col), ()))
                if not labels:
                    values[col] = f"array#{v}"
                    continue
                elems = [repr(x) for x in labels if model.app(ARRAY_HAS, v, ids[x])]
                if model.app(ARRAY_HAS_NULL, v):
                    elems.append("NULL")
                values[col] = "{" + ", ".join(elems) + "}"
            elif c.type == "numeric":  # #117: the integer is the value times 10^scale
                values[col] = str(Decimal(v).scaleb(-c.scale))
            else:
                universe.setdefault(c.type, set()).add(v)
                values[col] = _render(spec, c.type, v, consts, now)
                if lengths and c.type in ("text", "citext") and v not in consts:
                    n = model.app(TEXT_LENGTH, v)  # #112: the one thing a length rule reads of the value
                    if n is not None:
                        values[col] = f"{values[col]} ({n} characters)"
                if lowers and c.type == "text" and v not in consts:
                    low = model.app(TEXT_LOWER, v)  # #135: the one thing a lower rule reads of the value
                    if low is not None and low in consts:
                        values[col] = f"{values[col]} (in lower case {consts[low]})"
        sc.rows[row] = {"table": table, "values": values}
    # D56: the hop rows the solver's chains went through (value -> key), followed level by level
    # so that the base relation's values join the universe before its facts are listed
    hops = sorted({h for e in ob.encoders for h in e.hops_used})
    found: dict[tuple[str, str, str], list[tuple[int, int]]] = {h[:3]: [] for h in hops}
    for _ in range(MAX_HOPS):
        for (table, key, value, tag) in hops:
            vt = spec.tables[table].columns[value].type
            kt = spec.tables[table].columns[key].type
            for a in sorted(universe.get(vt, ())):
                if model.app(hop_exists_fun(table, value, tag), a):
                    b = model.app(hop_key_fun(table, key, value), a)
                    if b is not None and (b, a) not in found[(table, key, value)]:
                        found[(table, key, value)].append((b, a))
                        universe.setdefault(kt, set()).add(b)
    for (table, key, value), pairs in found.items():
        kt = spec.tables[table].columns[key].type
        vt = spec.tables[table].columns[value].type
        sc.hops[f"{table}({key}, {value})"] = [[_render(spec, kt, b, consts, now), _render(spec, vt, a, consts, now)]
                                               for b, a in sorted(pairs)]
    # a composed relation (D56) is its base relation's pairs and the hop rows listed above: list
    # the base relation in its place
    listed: list[tuple[str, str | None]] = []
    for rname, tag in ob.relations:
        rel = spec.relations[rname]
        base = (rel.of, tag) if isinstance(rel, ComposedRelation) else (rname, tag)
        if base not in listed:
            listed.append(base)
    for rname, tag in listed:
        rel = spec.relations[rname]
        vt = spec.tables[rel.table].columns[rel.value].type
        f = rel_fun(rname, tag)
        if rel.key is None:  # #63: a set's facts are its values, all with the one key
            from mls.logic.tvl import SET_KEY

            sc.relations[rname + (f"@{tag}" if tag else "")] = [
                [_render(spec, vt, b, consts, now)] for b in sorted(universe.get(vt, ()))
                if model.app(f, SET_KEY.value, b)]
            continue
        kt = spec.tables[rel.table].columns[rel.key].type
        pairs = [[_render(spec, kt, a, consts, now), _render(spec, vt, b, consts, now)]
                 for a in sorted(universe.get(kt, ())) for b in sorted(universe.get(vt, ()))
                 if model.app(f, a, b)]
        sc.relations[rname + (f"@{tag}" if tag else "")] = pairs
    used = sorted({(h, e.hier_tags.get(h)) for e in ob.encoders for h in e.hierarchies_used},
                  key=lambda x: (x[0], x[1] or ""))
    for hname, tag in used:
        h = spec.hierarchies[hname]
        it = spec.tables[h.table].columns[h.id].type
        par, has = parent_fun(hname, tag), has_parent_fun(hname, tag)
        nodes = set(universe.get(it, ()))
        links = []
        frontier = list(nodes)
        for _ in range(h.max_depth):  # follow parents so the chain the solver used is shown
            nxt = []
            for a in frontier:
                if model.app(has, a):
                    b = model.app(par, a)
                    if (a, b) not in links:
                        links.append((a, b))
                        if b not in nodes:
                            nodes.add(b)
                            nxt.append(b)
            frontier = nxt
        sc.hierarchies[hname + (f"@{tag}" if tag else "")] = [
            [_render(spec, it, a, consts, now), _render(spec, it, b, consts, now)] for a, b in sorted(links)]
    return sc
