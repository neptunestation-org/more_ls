"""#170: what a function's row filters read, as facts.

For each statement of a function body that reads, updates or deletes rows of a table (`select`,
`return query select`, `perform`, `update`, `delete`), the comparisons its `where` and join
conditions make on that table's columns, each with what the other side is: a parameter of the
function, a session value (a call the identity adapter compiles a context value to, such as
`auth.uid()`), a column of another table, a variable of the body, or a constant.  Comments are
stripped first (`catalog.without_comments`).  A statement the lifter's parser cannot read gives no
fact, and the result says so.  Facts only: whether a filter by a parameter is a risk is for the
reader to judge.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from mls.pg.catalog import without_comments
from mls.pg.lift import And, Cmp, Col, Exists, Func, InList, Node, Not, Num, Or, Select, Str, Unreadable, parse


@dataclass
class Filter:
    table: str
    compares: list[tuple[str, str, str, str]] = field(default_factory=list)  # (column, op, kind, what)
    unread: int = 0       # statements on the table the parser could not read
    unfiltered: int = 0   # statements that read it with no condition on its columns
    inserts: list[tuple[str, str, str]] = field(default_factory=list)  # (column, kind, what) of an insert's values


def _statements(body: str, lang: str) -> list[str]:
    text = without_comments(body)
    if lang == "plpgsql":
        m = re.search(r"\bbegin\b(.*)\bend\b\s*;?\s*$", text, re.IGNORECASE | re.DOTALL)
        text = m.group(1) if m else text
    out, depth, quote, start = [], 0, False, 0
    for j, ch in enumerate(text):
        if ch == "'":
            quote = not quote
        elif not quote and ch == "(":
            depth += 1
        elif not quote and ch == ")":
            depth -= 1
        elif not quote and ch == ";" and depth == 0:
            out.append(text[start:j].strip())
            start = j + 1
    out.append(text[start:].strip())
    return [s for s in out if s]


def _top_level(text: str, word: str) -> int | None:
    """The offset of `word` outside parentheses and quotes, or None."""
    depth, quote = 0, False
    for m in re.finditer(rf"\b{word}\b|[()']", text, re.IGNORECASE):
        t = m.group(0)
        if t == "'":
            quote = not quote
        elif quote:
            continue
        elif t == "(":
            depth += 1
        elif t == ")":
            depth -= 1
        elif depth == 0:
            return m.start()
    return None


def _as_exists(stmt: str) -> str | None:
    """The statement as `exists (select 1 from ... where ...)`, its targets and SET list dropped."""
    s = re.sub(r"^\s*(?:return\s+query\s+)", "", stmt, flags=re.IGNORECASE)
    s = re.sub(r"^\s*perform\b", "select", s, flags=re.IGNORECASE)
    m = re.match(r"\s*update\s+(?:only\s+)?(\S+(?:\s+(?:as\s+)?(?!set\b)\w+)?)\s+set\b", s, re.IGNORECASE)
    if m:
        w = _top_level(s, "where")
        return f"exists (select 1 from {m.group(1)}" + (f" {s[w:]})" if w is not None else ")")
    m = re.match(r"\s*delete\s+from\s+(?:only\s+)?", s, re.IGNORECASE)
    if m:
        return f"exists (select 1 from {s[m.end():]})"
    if re.match(r"\s*select\b", s, re.IGNORECASE):
        f = _top_level(s, "from")
        if f is None:
            return None
        rest = s[f:]
        for word in ("into", "group", "order", "limit", "having", "union", "returning"):
            k = _top_level(rest, word)
            if k is not None:
                rest = rest[:k]
        return f"exists (select 1 {rest})"
    return None


def _classify(x: Node, text: str, params: list[str], session_calls: dict[str, str],
              aliases: dict[str, str]) -> tuple[str, str] | None:
    """What a compared or inserted value is: (kind, what)."""
    if isinstance(x, Col) and x.qual is None and x.name.lower() in params:
        return "parameter", x.name
    if isinstance(x, Col) and x.qual is None and re.fullmatch(r"mls_param_\d+", x.name):
        return "parameter", "$" + x.name[len("mls_param_"):]
    if isinstance(x, Func) and x.name in session_calls:
        return "session", f"@{session_calls[x.name]}"
    if isinstance(x, Func) and x.name == "current_setting":
        return "session", "a setting"
    if isinstance(x, Col) and x.qual is not None:
        return "column", f"{aliases.get(x.qual.lower(), x.qual)}.{x.name}"
    if isinstance(x, Col):
        return "variable", x.name
    if isinstance(x, (Num, Str)):
        return "constant", text[x.start:x.end]
    return None


def _walk(n: Node, out: list[Node]) -> list[Node]:
    if isinstance(n, (And, Or)):
        for x in n.items:
            _walk(x, out)
    elif isinstance(n, Not):
        _walk(n.x, out)
    elif isinstance(n, (Cmp, InList)):
        out.append(n)
    return out


def filters(body: str, lang: str, params: list[str], tables: dict[str, set[str]], schema: str,
            session_calls: dict[str, str]) -> list[Filter]:
    """Per table of `tables` (name -> its columns) the body reaches, its filter facts.
    `session_calls`: a function name (lower case, as the parser spells it) -> the context value it is."""
    params = [p.lower() for p in params if p]
    out: dict[str, Filter] = {}
    for stmt in _statements(body, lang):
        named = [t for t in tables if re.search(rf"(?<![\w$]){re.escape(t)}(?![\w$])", stmt, re.IGNORECASE)]
        if not named:
            continue
        ins = re.match(r"\s*insert\s+into\s+([\w.\"]+)\s*(?:as\s+\w+\s*)?\(([^)]*)\)\s*values\s*\((.*)\)\s*"
                       r"(?:on\s+conflict\b.*|returning\b.*)?$", stmt, re.IGNORECASE | re.DOTALL)
        if ins is not None:
            t = ins.group(1).split(".")[-1].strip('"')
            if t in tables:
                from mls.pg.lift import split_args

                f = out.setdefault(t, Filter(t))
                cols = [c.strip().strip('"') for c in ins.group(2).split(",")]
                vals = split_args(ins.group(3))
                if len(cols) != len(vals):
                    f.unread += 1
                    continue
                for c, v in zip(cols, vals):
                    try:
                        node = parse(re.sub(r"\$(\d+)", r"mls_param_\1", v))
                    except Unreadable:
                        node = None
                    s = _classify(node, v, params, session_calls, {}) if node is not None else None
                    f.inserts.append((c, *(s or ("value", v.strip()))))
                continue
        text = _as_exists(stmt)
        if text:  # `$1` as a name the parser reads
            text = re.sub(rf"\b{re.escape(schema)}\.", "", re.sub(r"\$(\d+)", r"mls_param_\1", text))
        try:
            node = parse(text) if text else None
        except Unreadable:
            node = None
        if not isinstance(node, Exists):
            for t in named:
                out.setdefault(t, Filter(t)).unread += 1
            continue
        sel: Select = node.select
        aliases: dict[str, str] = {}
        for t, a in [(sel.table, sel.table_alias), *[(j[0], j[1]) for j in sel.joins]]:
            if t in tables:
                aliases[(a or t).lower()] = t
        conds = _walk(sel.where, []) if sel.where is not None else []
        for j in sel.joins:
            _walk(j[2], conds)

        def side(x: Node) -> tuple[str, str] | None:
            return _classify(x, text, params, session_calls, aliases)

        def mine(x: Node) -> tuple[str, str] | None:
            if isinstance(x, Col):
                t = aliases.get(x.qual.lower()) if x.qual else next((t for t in aliases.values()
                                                                       if x.name in tables[t]), None)
                if t is not None and x.name in tables[t]:
                    return t, x.name
            return None

        seen = set()
        flip = {"<": ">", ">": "<", "<=": ">=", ">=": "<="}
        for c in conds:
            pairs = ([(c.l, c.op, c.r), (c.r, flip.get(c.op, c.op), c.l)] if isinstance(c, Cmp)
                     else [(c.l, "<>" if c.negated else "=", i) for i in c.items])
            for a, op, b in pairs:
                m, s = mine(a), side(b)
                if m is not None and s is not None:
                    f = out.setdefault(m[0], Filter(m[0]))
                    if (m[1], op, *s) not in f.compares:
                        f.compares.append((m[1], op, *s))
                    seen.add(m[0])
        for t in set(aliases.values()) - seen:
            out.setdefault(t, Filter(t)).unfiltered += 1
    return sorted(out.values(), key=lambda f: f.table)


def fact(name: str, f: Filter) -> str:
    """One sentence: `f filters members by user_id = parameter p_user_id; it reads no session value`."""
    parts = []
    if f.compares:
        parts.append(f"{name} filters {f.table} by " + ", ".join(
            f"{c} {op} {kind} {what}" if kind in ("parameter", "variable", "constant") else f"{c} {op} {what}"
            for c, op, kind, what in f.compares))
        sess = sorted({w for _, _, k, w in f.compares if k == "session"})
        parts.append("it reads no session value" if not sess else f"it reads {', '.join(sess)}")
    if f.unfiltered:
        parts.append(f"{'a statement' if f.unfiltered == 1 else f'{f.unfiltered} statements'} reach"
                     f"{'es' if f.unfiltered == 1 else ''} {f.table} with no condition on its columns" if f.compares else
                     f"{name} reaches {f.table} with no condition on its columns")
    if f.inserts:
        parts.append(f"{name} inserts into {f.table} " + ", ".join(
            f"{c} = {kind} {what}" if kind in ("parameter", "variable", "constant", "value") else f"{c} = {what}"
            for c, kind, what in f.inserts))
        if not f.compares:
            sess = sorted({w for _, k, w in f.inserts if k == "session"})
            parts.append("it reads no session value" if not sess else f"it reads {', '.join(sess)}")
    if f.unread:
        parts.append(f"{f.unread} statement{'s' if f.unread > 1 else ''} on {f.table} not read")
    return "; ".join(parts)
