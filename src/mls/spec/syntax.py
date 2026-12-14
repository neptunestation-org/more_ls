"""The terse syntax as an input (D50): a recursive-descent parser over the grammar of
`mls/terse.py` into the JSON shape of the model, with a source span per node.

`parse(text)` returns the validated `Spec`; `parse_data(text)` the JSON-shaped dict and the
spans (`{json_path: (line, col)}`) the checker can quote (D50, source-span errors).  The
grammar is not the definition of the language: the model is, and this parser only spells its
JSON.  Round trip is the evidence: `parse(render(spec)) == spec` (tests/test_terse.py,
tests/spec/test_syntax.py).  Sections may come in any order; each of `identity`, `roles`,
`rules`, `properties` at most once.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mls.errors import MlsError, Span, SpecError
from mls.spec.model import Spec

KINDS = ("policy", "check", "inclusion", "transition", "cardinality", "column_rule")
TEMPLATES = ("tenant_isolation", "column_immutable", "monotone_in", "write_subset_read", "least_privilege",
             "invariant_preserved", "always_on_update", "changes_only", "custom", "must_allow", "role_separation",
             "no_access")
COMMANDS = ("select", "insert", "update", "delete", "all")
MODES = ("permissive", "restrictive")
TYPES = ("int", "bigint", "text", "bool", "timestamp", "date", "time", "uuid", "enum", "citext")
COL_TYPES = (*TYPES, "numeric")  # #117: `numeric(p, s)`, a column's only
TABLE_MODES = ("owned", "adopted", "observed")
CMP_OPS = ("=", "<>", "<", "<=", ">", ">=")


@dataclass
class Tok:
    kind: str   # ident | qident | str | num | dollar | op | eof
    text: str   # the source text (quotes stripped for qident/str; the SQL for dollar)
    line: int
    col: int


_TOKEN = re.compile(r"""
    (?P<ws>\s+)
  | (?P<comment>\#[^\n]*)
  | (?P<dollar>\$(?P<tag>[A-Za-z0-9_]*)\$)
  | (?P<qident>"(?:[^"]|"")*")
  | (?P<str>'(?:[^']|'')*')
  | (?P<num>\d+(?:\.\d+)?)
  | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<op>->|<>|<=|>=|[=<>(){}\[\],;:.@|\-])
""", re.VERBOSE)


class ParseError(Exception):
    def __init__(self, message: str, line: int, col: int, path: str):
        super().__init__(message)
        self.message, self.line, self.col, self.path = message, line, col, path


def _positioned(production):
    """Record the start token of the node a production returns (by identity; the JSON path of a
    predicate or selector node is only known once the tree is built, see `_assign_spans`)."""
    def wrapper(self, *args):
        t = self.tok
        node = production(self, *args)
        if isinstance(node, dict):
            self.pos[id(node)] = (t.line, t.col)
        return node
    return wrapper


def _assign_spans(node, path: str, pos: dict[int, tuple[int, int]], spans: dict[str, tuple[int, int]]) -> None:
    if isinstance(node, dict):
        if id(node) in pos:
            spans.setdefault(path, pos[id(node)])
        for k, v in node.items():
            _assign_spans(v, f"{path}.{k}", pos, spans)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            _assign_spans(v, f"{path}[{i}]", pos, spans)


def tokenize(text: str) -> list[Tok]:
    out: list[Tok] = []
    pos, line, line_start = 0, 1, 0
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if m is None:
            raise ParseError(f"unexpected character {text[pos]!r}", line, pos - line_start + 1, "$")
        kind = m.lastgroup if m.lastgroup not in ("tag",) else "dollar"
        if m.group("dollar") is not None:
            kind = "dollar"
        s = m.group(kind) if kind in ("ws", "comment", "qident", "str", "num", "ident", "op") else m.group("dollar")
        col = pos - line_start + 1
        if kind == "dollar":
            close = text.find(s, m.end())
            if close < 0:
                raise ParseError(f"unterminated {s} ... {s}", line, col, "$")
            body = text[m.end():close]
            if body.startswith(" "):
                body = body[1:]
            if body.endswith(" "):
                body = body[:-1]
            out.append(Tok("dollar", body, line, col))
            consumed = text[pos:close + len(s)]
            pos = close + len(s)
        else:
            consumed = s
            pos = m.end()
            if kind == "qident":
                out.append(Tok("qident", s[1:-1].replace('""', '"'), line, col))
            elif kind == "str":
                out.append(Tok("str", s[1:-1].replace("''", "'"), line, col))
            elif kind not in ("ws", "comment"):
                out.append(Tok(kind, s, line, col))
        nl = consumed.count("\n")
        if nl:
            line += nl
            line_start = pos - (len(consumed) - consumed.rfind("\n") - 1)
    out.append(Tok("eof", "", line, pos - line_start + 1))
    return out


@dataclass
class Parsed:
    data: dict[str, Any]
    spans: dict[str, tuple[int, int]] = field(default_factory=dict)


class Parser:
    def __init__(self, text: str):
        self.toks = tokenize(text)
        self.i = 0
        self.spans: dict[str, tuple[int, int]] = {}
        self.pos: dict[int, tuple[int, int]] = {}  # id(node) -> start, for nodes without a path yet
        self.path = "$"

    # ------------------------------------------------------------------ token helpers
    @property
    def tok(self) -> Tok:
        return self.toks[self.i]

    def peek(self, k: int = 1) -> Tok:
        return self.toks[min(self.i + k, len(self.toks) - 1)]

    def fail(self, expected: str, tok: Tok | None = None) -> ParseError:
        t = tok or self.tok
        found = "end of input" if t.kind == "eof" else repr(t.text)
        return ParseError(f"expected {expected}, found {found}", t.line, t.col, self.path)

    def at(self, text: str, kind: str = "op") -> bool:
        return self.tok.kind == kind and self.tok.text == text

    def at_word(self, *words: str) -> bool:
        return self.tok.kind == "ident" and self.tok.text in words

    def eat(self, text: str, kind: str = "op") -> Tok:
        if not self.at(text, kind):
            raise self.fail(repr(text))
        return self.advance()

    def word(self, *words: str) -> str:
        if not self.at_word(*words):
            raise self.fail(" or ".join(repr(w) for w in words))
        return self.advance().text

    def advance(self) -> Tok:
        t = self.tok
        self.i += 1
        return t

    def mark(self, path: str) -> None:
        self.spans[path] = (self.tok.line, self.tok.col)

    def name(self, what: str = "a name") -> str:
        """A bare identifier or a "quoted" one."""
        if self.tok.kind in ("ident", "qident"):
            return self.advance().text
        raise self.fail(what)

    def dotted(self, what: str = "a name") -> str:
        """ident ('.' ident)*, as rule ids (`R2.docs`) and identity sources (`auth.uid`) are."""
        if self.tok.kind == "qident":
            return self.advance().text
        if self.tok.kind != "ident":
            raise self.fail(what)
        s = self.advance().text
        while self.at(".") and self.peek().kind == "ident":
            self.advance()
            s += "." + self.advance().text
        return s

    def string(self, what: str = "a 'string'") -> str:
        if self.tok.kind != "str":
            raise self.fail(what)
        return self.advance().text

    def integer(self, what: str = "a number") -> int:
        if self.tok.kind != "num" or "." in self.tok.text:
            raise self.fail(what)
        return int(self.advance().text)

    def role_list(self) -> list[str]:
        """'for' NAME (',' NAME)*: the roles of a context value's availability."""
        self.advance()
        out = [self.name("a role")]
        while self.at(","):
            self.advance()
            out.append(self.name("a role"))
        return out

    def names(self, close: str = ")") -> list[str]:
        out: list[str] = []
        if self.at(close):
            return out
        out.append(self.name())
        while self.at(","):
            self.advance()
            out.append(self.name())
        return out

    # ------------------------------------------------------------------ spec
    def spec(self) -> dict[str, Any]:
        d: dict[str, Any] = {}
        tables: dict[str, Any] = {}
        relations: dict[str, Any] = {}
        hierarchies: dict[str, Any] = {}
        opaques: dict[str, Any] = {}
        enums: dict[str, Any] = {}
        seen: set[str] = set()
        while self.tok.kind != "eof":
            if self.tok.kind != "ident":
                raise self.fail("a section (mls, comment, identity, roles, enum, table, relation, hierarchy, opaque, "
                                "rules, properties)")
            w = self.tok.text
            if w in ("mls", "comment", "identity", "roles", "rules", "properties") and w in seen:
                raise ParseError(f"'{w}' appears twice", self.tok.line, self.tok.col, "$")
            seen.add(w)
            if w == "mls":
                self.path = "$.mls_version"
                self.mark(self.path)
                self.advance()
                if self.tok.kind != "num":
                    raise self.fail("the version (0.1)")
                d["mls_version"] = self.advance().text
            elif w == "comment":
                self.path = "$.$comment"
                self.mark(self.path)
                self.advance()
                d["$comment"] = self.string()
            elif w == "identity":
                d["identity"] = self.identity()
            elif w == "roles":
                self.path = "$.roles"
                self.mark(self.path)
                self.advance()
                roles = [self.name("a role")]
                while self.at(","):
                    self.advance()
                    roles.append(self.name("a role"))
                d["roles"] = roles
            elif w == "enum":
                name, labels = self.enum()
                enums[name] = labels
            elif w == "table":
                name, t = self.table()
                tables[name] = t
            elif w == "relation":
                name, r = self.relation()
                relations[name] = r
            elif w == "hierarchy":
                name, h = self.hierarchy()
                hierarchies[name] = h
            elif w == "opaque":
                name, o = self.opaque()
                opaques[name] = o
            elif w == "rules":
                d["rules"] = self.rules()
            elif w == "properties":
                d["properties"] = self.properties()
            else:
                raise self.fail("a section (mls, comment, identity, roles, enum, table, relation, hierarchy, opaque, "
                                "rules, properties)")
        self.path = "$"
        if enums:
            d["enums"] = enums
        d["tables"] = tables
        if relations:
            d["relations"] = relations
        if hierarchies:
            d["hierarchies"] = hierarchies
        if opaques:
            d["opaques"] = opaques
        return d

    def identity(self) -> dict[str, Any]:
        self.path = "$.identity"
        self.mark(self.path)
        self.advance()
        adapter = self.name("an adapter")
        self.eat("{")
        ctx: dict[str, Any] = {}
        while not self.at("}"):
            n = self.name("a context value name")
            self.mark(f"$.identity.context.{n}")
            self.eat(":")
            source = self.dotted("a source (auth.uid, jwt.claims.<name>, current_user, app.<name>, "
                                 "<schema>.<function>)")
            ctx[n] = {"source": source, "type": self.word(*TYPES)}
            if self.at("["):  # #121: an array of the type, `uuid[]`
                self.mark(f"$.identity.context.{n}.array")
                self.advance()
                self.eat("]")
                ctx[n]["array"] = True
            if self.tok.kind in ("ident", "qident") and not self.at_word("md5", "optional", "unset"):  # #89
                self.mark(f"$.identity.context.{n}.enum")
                ctx[n]["enum"] = self.name("the enum type's name")
            if self.at_word("md5"):
                self.advance()
                ctx[n]["md5"] = self.string("the md5 of the function's body")
            while self.at_word("optional"):  # #75
                self.advance()
                if self.at_word("for"):  # #98
                    self.mark(f"$.identity.context.{n}.optional_for")
                    ctx[n]["optional_for"] = self.role_list()
                else:
                    ctx[n]["optional"] = True
            if self.at_word("unset"):  # #98
                self.advance()
                if not self.at_word("for"):
                    raise self.fail("'for' and the roles whose sessions never have the value")
                self.mark(f"$.identity.context.{n}.unset_for")
                ctx[n]["unset_for"] = self.role_list()
            if not self.at("}"):
                self.eat(";")
        self.eat("}")
        out: dict[str, Any] = {"adapter": adapter, "context": ctx}
        if self.at_word("open"):  # #169: roles anyone can obtain a session of
            self.mark("$.identity.open")
            out["open"] = self.role_list()  # skips `open`
        return out

    def enum(self) -> tuple[str, list[str]]:
        self.advance()
        name = self.name("an enum type name")
        self.path = f"$.enums.{name}"
        self.mark(self.path)
        self.eat("(")
        labels = [] if self.at(")") else [self.string()]  # none is the checker's error, with its path
        while self.at(","):
            self.advance()
            labels.append(self.string())
        self.eat(")")
        return name, labels

    def table(self) -> tuple[str, dict[str, Any]]:
        self.advance()
        name = self.name("a table name")
        self.path = f"$.tables.{name}"
        self.mark(self.path)
        t: dict[str, Any] = {"columns": {}, "mode": self.word(*TABLE_MODES)}
        self.eat("{")
        options = ("primary_key", "unique", "tags", "assume")
        while not self.at("}") and not self.at(";") and not self.at_word(*options):
            c = self.name("a column name")
            self.mark(f"{self.path}.columns.{c}")
            col = {"type": self.word(*COL_TYPES), "nullable": True}
            if col["type"] == "numeric" and self.at("("):  # #117: numeric(precision, scale)
                self.advance()
                col["precision"] = self.integer()
                self.eat(",")
                col["scale"] = self.integer()
                self.eat(")")
            if col["type"] in ("text", "enum") and self.at("["):  # D88: an array of text or of an enum
                self.advance()
                self.eat("]")
                col["type"] += "[]"
            # an enum column's type name (missing, or on another type: the checker's error at its path)
            if self.tok.kind in ("ident", "qident") and not self.at_word("not", "default", "composite"):
                self.mark(f"{self.path}.columns.{c}.enum")
                col["enum"] = self.name("the enum type's name")
            if self.at_word("composite"):  # #94: a field of a composite column names its type
                self.advance()
                self.mark(f"{self.path}.columns.{c}.composite")
                col["composite"] = self.name("the composite type's name")
            if self.at_word("not"):
                self.advance()
                self.word("null")
                col["nullable"] = False
            if self.at_word("default"):  # #76
                self.advance()
                if self.at_word("fresh"):
                    self.advance()
                    col["default"] = "fresh"
                else:
                    col["default"] = self.term(f"{self.path}.columns.{c}.default")
            t["columns"][c] = col
            if self.at(","):
                self.advance()
            elif not (self.at("}") or self.at(";")):
                raise self.fail("',' or ';' or '}'")
        while self.at(";") or self.at_word(*options):
            if self.at(";"):
                self.advance()
            opt = self.word(*options)
            self.mark(f"{self.path}.{opt}")
            self.eat("(")
            if opt == "assume":
                items = [self.string("an assumption ('owner r', 'bypassrls r', 'rls not_forced', 'bypass view v')")]
                while self.at(","):
                    self.advance()
                    items.append(self.string())
                t["assume"] = []
                for s in items:
                    parts = s.split(" ", 1)
                    if len(parts) != 2 or parts[0] not in ("owner", "bypassrls", "rls", "bypass", "inlined", "delegate",
                                                           "trigger") \
                            or not parts[1]:
                        raise ParseError(f"an assumption is 'owner <role>', 'bypassrls <role>', 'rls not_forced', "
                                         f"'bypass view <v>' / 'bypass function <f>(<types>)', "
                                         f"'inlined function <f>(<types>) md5 <hex>' or "
                                         f"'delegate view <v> as <role> to <roles>', "
                                         f"'trigger <name> after <events> for each row executes <f>() ..', "
                                         f"not {s!r}", self.tok.line, self.tok.col, f"{self.path}.assume")
                    t["assume"].append({parts[0]: parts[1]})
            elif opt == "unique":
                t.setdefault("unique", []).append(self.names())
            else:
                t[opt] = self.names()
            self.eat(")")
        self.eat("}")
        return name, t

    def relation(self) -> tuple[str, dict[str, Any]]:
        self.advance()
        name = self.name("a relation name")
        self.path = f"$.relations.{name}"
        self.mark(self.path)
        self.eat("=")
        first = self.name("a table, or the base relation of a composed one")
        if self.at("."):  # D56: base [. up hierarchy] . table(key, value) [. table(key, value)]...
            hops = []
            up = None
            while self.at("."):
                self.advance()
                if not hops and up is None and self.at_word("up") and self.peek().text != "(":
                    self.advance()  # #101: from the base relation's groups up a hierarchy
                    self.mark(f"{self.path}.up")
                    up = self.name("a hierarchy name")
                    continue
                self.mark(f"{self.path}.through[{len(hops)}]")
                hop = {"table": self.name("a hop table")}
                self.eat("(")
                hop["key"] = self.name("the hop's key column")
                self.eat(",")
                hop["value"] = self.name("the hop's value column")
                if self.at("["):  # #101: `c[]`, each element of the array column
                    self.advance()
                    self.eat("]")
                    hop["elements"] = True
                self.eat(")")
                if self.at_word("where"):  # #101: the rows of the hop table the step keeps
                    self.advance()
                    hop["where"] = self.pred(f"{self.path}.through[{len(hops)}].where")
                hops.append(hop)
            return name, {"of": first, **({"up": up} if up is not None else {}), "through": hops}
        self.eat("(")
        key = self.name("the key column")
        if self.at(","):
            self.advance()
            value = self.name("the value column")
            out = {"table": first, "key": key, "value": value}
        else:  # #63: one column, a set of values
            out = {"table": first, "value": key}
        self.eat(")")
        if self.at_word("where"):  # D61: the rows of the table the relation keeps
            self.advance()
            out["where"] = self.pred(f"{self.path}.where")
        return name, out

    def relations_section(self) -> dict[str, Any]:
        """`relations { relation ... }`: the relations pass's answer (#28), not a spec section."""
        self.path = "$.relations"
        self.mark(self.path)
        self.advance()
        self.eat("{")
        out: dict[str, Any] = {}
        while not self.at("}"):
            if not self.at_word("relation"):
                raise self.fail("a 'relation NAME = ...' line or '}'")
            name, r = self.relation()
            if name in out:
                raise ParseError(f"relation '{name}' appears twice", self.tok.line, self.tok.col, self.path)
            out[name] = r
        self.advance()
        self.path = "$"
        return out

    def hierarchy(self) -> tuple[str, dict[str, Any]]:
        self.advance()
        name = self.name("a hierarchy name")
        self.path = f"$.hierarchies.{name}"
        self.mark(self.path)
        self.eat("=")
        h: dict[str, Any] = {"table": self.name("a table")}
        for kw in ("id", "parent", "depth"):
            self.word(kw)
            h[kw] = self.name(f"the {kw} column")
        self.word("max_depth")
        h["max_depth"] = self.integer()
        self.word("members")
        h["members"] = self.name("a relation")
        return name, h

    def opaque(self) -> tuple[str, dict[str, Any]]:
        self.advance()
        name = self.name("an opaque block name")
        self.path = f"$.opaques.{name}"
        self.mark(self.path)
        self.word("on")
        if self.at_word("each"):  # a block for each table a rule reading it is on
            self.advance()
            o: dict[str, Any] = {"columns": [], "context": []}
        else:
            o = {"table": self.name("a table or each"), "columns": [], "context": []}
        self.eat("(")
        while not self.at(")"):
            if self.at("@"):
                self.advance()
                o["context"].append(self.name("a context value"))
            else:
                o["columns"].append(self.name("a column or @context"))
            if self.at(","):
                self.advance()
            elif not self.at(")"):
                raise self.fail("',' or ')'")
        self.eat(")")
        self.word("relations")
        self.eat("(")
        o["relations"] = self.names()
        self.eat(")")
        self.word("sql")
        if self.tok.kind != "dollar":
            raise self.fail("$$ sql $$")
        o["sql"] = self.advance().text
        if self.at_word("means"):  # #168: the declared meaning
            self.advance()
            o["means"] = self.pred(f"{self.path}.means")
        return name, o

    # ------------------------------------------------------------------ rules
    def rules(self) -> list[dict[str, Any]]:
        self.advance()
        self.eat("{")
        out: list[dict[str, Any]] = []
        while not self.at("}"):
            self.path = f"$.rules[{len(out)}]"
            self.mark(self.path)
            out.append(self.rule())
        self.eat("}")
        return out

    def rule(self) -> dict[str, Any]:
        base = self.path
        r: dict[str, Any] = {"id": self.dotted("a rule id"), "kind": self.word(*KINDS)}
        if not self.at_word("on", "applies_to"):
            r["name"] = self.name("the rule's name, 'on' or 'applies_to'")
        if self.at_word("on"):
            self.advance()
            r["table"] = self.name("a table")
        else:
            self.word("applies_to")
            self.mark(f"{base}.applies_to")
            r["applies_to"] = self.selector()
        if self.at_word("from"):
            self.advance()
            r["from"] = self.dotted("the selector rule's id")
        self.eat(":")
        kind = r["kind"]
        if kind == "policy":
            r["role"] = self.name("a role")
            r["command"] = self.word(*COMMANDS)
            r["mode"] = self.word(*MODES)
            if self.at_word("using"):
                self.advance()
                self.mark(f"{base}.using")
                r["using"] = self.pred(f"{base}.using")
            if self.at_word("check"):
                self.advance()
                self.mark(f"{base}.check")
                r["check"] = self.pred(f"{base}.check")
        elif kind in ("check", "transition"):
            self.mark(f"{base}.predicate")
            r["predicate"] = self.pred(f"{base}.predicate")
        elif kind == "inclusion":
            self.eat("(")
            c1 = self.name("a column")
            self.eat(",")
            c2 = self.name("a column")
            self.eat(")")
            self.word("in")
            r["columns"] = [c1, c2]
            r["relation"] = self.name("a relation")
            self.word("on_delete")
            r["on_delete"] = self.word("restrict", "cascade", "set_null")
            if self.at_word("deferred"):
                self.advance()
                r["deferred"] = True
        elif kind == "cardinality":
            r["group"] = self.name("the group column")
            self.eat("->")
            r["parent"] = self.name("the parent table")
            if not self.at_word("max", "min"):
                self.word("max", "min")
            if self.at_word("max"):
                self.advance()
                r["max"] = self.integer()
            if self.at_word("min"):
                self.advance()
                r["min"] = self.integer()
            if self.at_word("where"):
                self.advance()
                r["where"] = self.pred(f"{base}.where")
        else:  # column_rule
            r["role"] = self.name("a role")
            r["access"] = self.word("read", "write")
            r["columns"] = [self.name("a column")]
            while self.at(","):
                self.advance()
                r["columns"].append(self.name("a column"))
            if self.at_word("when"):
                self.advance()
                self.mark(f"{base}.when")
                r["when"] = self.pred(f"{base}.when")
        if self.at_word("requirement"):
            self.advance()
            r["requirement"] = self.string()
        return r

    @_positioned
    def selector(self) -> dict[str, Any]:
        w = self.word("has_column", "named", "tagged", "all", "and", "or")
        if w == "all":
            return {"all": True}
        self.eat("(")
        if w == "has_column":
            cols = [self.name("a column")]
            if self.at_word(*COL_TYPES):
                cols.append(self.advance().text)
            sel: dict[str, Any] = {"has_column": cols}
        elif w == "named":
            sel = {"named": self.names()}
        elif w == "tagged":
            sel = {"tagged": self.name("a tag")}
        else:
            subs = [self.selector()]
            while self.at(","):
                self.advance()
                subs.append(self.selector())
            sel = {w: subs}
        self.eat(")")
        return sel

    # ------------------------------------------------------------------ properties
    def properties(self) -> list[dict[str, Any]]:
        self.advance()
        self.eat("{")
        out: list[dict[str, Any]] = []
        while not self.at("}"):
            self.path = f"$.properties[{len(out)}]"
            self.mark(self.path)
            out.append(self.property())
        self.eat("}")
        return out

    def property(self) -> dict[str, Any]:
        base = self.path
        p: dict[str, Any] = {"id": self.dotted("a property id"), "template": self.word(*TEMPLATES)}
        t = p["template"]
        if t in ("tenant_isolation", "column_immutable"):  # #169: a table or a selector
            if self.at_word("applies_to"):
                self.advance()
                self.mark(f"{base}.applies_to")
                p["applies_to"] = self.selector()
            else:
                p["table"] = self.name("a table or 'applies_to'")
                if self.at_word("from"):
                    self.advance()
                    p["from"] = self.dotted("the selector property's id")
        if t == "tenant_isolation":
            self.eat(":")
            p["column"] = self.name("a column")
            self.word("in")
            p["relation"] = self.name("a relation")
            self.eat("(")
            p["key"] = self.term(f"{base}.key")
            self.eat(")")
            self.word("for")
            p["commands"] = [self.word(*COMMANDS[:4])]
            while self.at(","):
                self.advance()
                p["commands"].append(self.word(*COMMANDS[:4]))
        elif t == "column_immutable":
            self.eat(":")
            p["column"] = self.name("a column")
        elif t == "monotone_in":
            self.eat(":")
            p["relation"] = self.name("a relation")
        elif t == "write_subset_read":
            p["table"] = self.name("a table")
        elif t == "least_privilege":
            self.eat(":")
            allowed: dict[str, dict[str, list[str]]] = {}
            if self.at("["):  # `[]`: no role at all
                self.advance()
                self.eat("]")
            else:
                while True:
                    role = self.name("a role")
                    if self.at("["):  # `role []`: a role with no table
                        self.advance()
                        self.eat("]")
                        allowed.setdefault(role, {})
                    else:
                        table = self.name("a table")
                        self.eat("[")
                        cmds: list[str] = []
                        while not self.at("]"):
                            cmds.append(self.word(*COMMANDS[:4]))
                            if self.at(","):
                                self.advance()
                        self.eat("]")
                        allowed.setdefault(role, {})[table] = cmds
                    if not self.at(";"):
                        break
                    self.advance()
            p["allowed"] = allowed
        elif t == "invariant_preserved":
            self.eat(":")
            invs: list[dict[str, Any]] = []
            while True:
                self.mark(f"{base}.invariants[{len(invs)}]")
                if self.peek().kind == "op" and self.peek().text == ":":
                    table = self.name("a table")
                    self.eat(":")
                    invs.append({"table": table, "predicate": self.pred(f"{base}.invariants[{len(invs)}].predicate")})
                else:
                    invs.append({"rule": self.dotted("a rule id or 'table: predicate'")})
                if self.at(";"):
                    self.advance()
                else:
                    break
            p["invariants"] = invs
        elif t == "always_on_update":
            p["table"] = self.name("a table")
            self.eat(":")
            p["predicate"] = self.pred(f"{base}.predicate")
        elif t == "changes_only":
            p["table"] = self.name("a table")
            p["role"] = self.name("a role")
            self.eat(":")
            p["columns"] = [self.name("a column")]
            while self.at(","):
                self.advance()
                p["columns"].append(self.name("a column"))
            if self.at_word("when"):
                self.advance()
                p["when"] = self.pred(f"{base}.when")
        elif t == "custom":
            p["table"] = self.name("a table")
            p["role"] = self.name("a role")
            p["command"] = self.word(*COMMANDS[:4])
            p["which"] = self.word("old", "new")
            self.eat(":")
            p["goal"] = self.pred(f"{base}.goal")
        elif t == "must_allow":
            p["table"] = self.name("a table")
            p["role"] = self.name("a role")
            p["command"] = self.word(*COMMANDS[:4])
            self.eat(":")
            p["when"] = self.pred(f"{base}.when")
        elif t == "no_access":
            p["roles"] = [self.name("a role")]
            while self.at(","):
                self.advance()
                p["roles"].append(self.name("a role"))
            if self.at_word("except"):
                self.advance()
                exc: dict[str, list[str]] = {}
                while True:
                    table = self.name("a table")
                    if self.at("["):
                        self.advance()
                        cmds = [self.word(*COMMANDS[:4])]
                        while self.at(","):
                            self.advance()
                            cmds.append(self.word(*COMMANDS[:4]))
                        self.eat("]")
                    else:
                        cmds = list(COMMANDS[:4])
                    exc[table] = cmds
                    if not self.at(","):
                        break
                    self.advance()
                p["except"] = exc
        else:  # role_separation
            p["table"] = self.name("a table")
            p["command"] = self.word(*COMMANDS[:4])
            self.eat(":")
            a = self.name("a role")
            self.eat("|")
            p["roles"] = [a, self.name("a role")]
        if self.at_word("baseline"):
            self.advance()
            p["baseline"] = True
        if self.at_word("description"):
            self.advance()
            p["description"] = self.string()
        return p

    # ------------------------------------------------------------------ predicates
    def pred(self, path: str) -> dict[str, Any]:
        self.spans.setdefault(path, (self.tok.line, self.tok.col))
        return self.or_expr(path)

    @_positioned
    def or_expr(self, path: str) -> dict[str, Any]:
        parts = [self.and_expr(path)]
        while self.at_word("or"):
            self.advance()
            parts.append(self.and_expr(path))
        return parts[0] if len(parts) == 1 else {"or": parts}

    @_positioned
    def and_expr(self, path: str) -> dict[str, Any]:
        parts = [self.not_expr(path)]
        while self.at_word("and"):
            self.advance()
            parts.append(self.not_expr(path))
        return parts[0] if len(parts) == 1 else {"and": parts}

    @_positioned
    def not_expr(self, path: str) -> dict[str, Any]:
        if self.at_word("not"):
            self.advance()
            return {"not": self.not_expr(path)}
        return self.atom(path)

    @_positioned
    def atom(self, path: str) -> dict[str, Any]:
        t = self.tok
        if self.at("("):
            self.advance()
            p = self.or_expr(path)
            self.eat(")")
            return p
        if t.kind == "ident" and self.peek().kind == "op" and self.peek().text == "(" \
                and t.text in ("in_group", "now_between", "opaque"):
            self.advance()
            self.eat("(")
            if t.text == "opaque":
                p = {"opaque": self.name("an opaque block")}
            elif t.text == "in_group":
                h = self.name("a hierarchy")
                self.eat(",")
                key = self.term(path)
                self.eat(",")
                p = {"in_group": {"hierarchy": h, "key": key, "value": self.term(path)}}
            else:
                lo = self.bound(path)
                self.eat(",")
                hi = self.bound(path)
                body: dict[str, Any] = {}
                if lo is not None:
                    body["from"] = lo
                if hi is not None:
                    body["until"] = hi
                p = {"now_between": body}
            self.eat(")")
            return p
        if t.kind in ("ident", "qident") and self.peek().kind == "op" and self.peek().text == "(" \
                and t.text not in ("old", "new") and not (t.kind == "ident" and t.text in ("char_length", "lower")):
            rel = self.name()
            self.eat("(")
            key = self.term(path)
            if not self.at(","):  # #63: a set relation's membership names the value only
                self.eat(")")
                return {"member": {"relation": rel, "value": key}}
            self.eat(",")
            if self.tok.kind == "ident" and self.tok.text == "_" and self.peek().text == ")":  # #101: some value
                self.advance()
                self.eat(")")
                return {"member": {"relation": rel, "key": key}}
            value = self.term(path)
            self.eat(")")
            return {"member": {"relation": rel, "key": key, "value": value}}
        if t.kind == "ident" and t.text in ("true", "false") and not self._term_follows():
            self.advance()
            return {"lit": t.text == "true"}
        left = self.term(path)
        if self.at_word("is"):
            self.advance()
            self.word("null")
            return {"is_null": left}
        if self.at_word("in"):
            self.advance()
            self.eat("(")
            consts = [] if self.at(")") else [self.const()]  # empty is the checker's error, with its path
            while self.at(","):
                self.advance()
                consts.append(self.const())
            self.eat(")")
            return {"in": [left, consts]}
        if self.at("=") and self.peek().kind == "ident" and self.peek().text == "any" \
                and self.peek(2).kind == "op" and self.peek(2).text == "(":  # D88: 'label' = any(column)
            self.advance()
            self.advance()
            self.eat("(")
            col = self.term(path)
            self.eat(")")
            return {"has": [col, left]}
        if self.tok.kind == "op" and self.tok.text in CMP_OPS:
            op = self.advance().text
            return {"cmp": [left, op, self.term(path)]}
        raise self.fail("a comparison operator, 'is null' or 'in (...)'")

    def _term_follows(self) -> bool:
        n = self.peek()
        return (n.kind == "op" and n.text in CMP_OPS) or (n.kind == "ident" and n.text in ("is", "in"))

    def bound(self, path: str) -> dict[str, Any] | None:
        if self.at("-") and self.peek().kind == "op" and self.peek().text in (",", ")"):
            self.advance()
            return None
        return self.term(path)

    def const(self) -> dict[str, Any]:
        t = self.term("$")
        if "const" not in t:
            raise ParseError("an in-list holds constants only", self.tok.line, self.tok.col, self.path)
        return t

    @_positioned
    def term(self, path: str) -> dict[str, Any]:
        t = self.tok
        if t.kind == "str":
            self.advance()
            return {"const": t.text}
        if t.kind == "num" or (self.at("-") and self.peek().kind == "num"):
            neg = self.at("-")
            if neg:
                self.advance()
            n = self.advance()
            if "." in n.text:
                raise ParseError("the fragment has no decimal numbers", n.line, n.col, path)
            return {"const": -int(n.text) if neg else int(n.text)}
        if self.at("@"):
            self.advance()
            return {"ctx": self.name("a context value")}
        if t.kind == "ident" and t.text in ("old", "new") and self.peek().kind == "op" and self.peek().text == ".":
            self.advance()
            self.advance()
            return {t.text: self.name("a column")}
        if t.kind == "ident" and t.text in ("true", "false"):
            self.advance()
            return {"const": t.text == "true"}
        if t.kind == "ident" and t.text in ("char_length", "lower") and self.peek().kind == "op" \
                and self.peek().text == "(":
            self.advance()
            self.eat("(")
            arg = self.term(path)
            self.eat(")")
            return {t.text: arg}
        if t.kind in ("ident", "qident"):
            self.advance()
            return {"col": t.text}
        raise self.fail("a term (column, old.column, new.column, @context, 'text', a number, true, false)")


@dataclass
class Source:
    """A terse text with its spans: where an error's JSON path is in the file (invariant 7)."""
    filename: str
    text: str
    spans: dict[str, tuple[int, int]] = field(default_factory=dict)

    def line_text(self, line: int) -> str:
        lines = self.text.split("\n")
        return lines[line - 1] if 0 < line <= len(lines) else ""

    def at(self, line: int, col: int) -> Span:
        return Span(self.filename, line, col, self.line_text(line))

    def span(self, path: str) -> Span | None:
        """The span of the longest recorded path that `path` is or lies under."""
        best = None
        for k in self.spans:
            if (path == k or path.startswith(k + ".") or path.startswith(k + "[")) and \
                    (best is None or len(k) > len(best)):
                best = k
        return self.at(*self.spans[best]) if best is not None else None

    def locate(self, errors: list[MlsError]) -> list[MlsError]:
        """Attach a span to every error that has none and whose path the source knows."""
        for e in errors:
            if e.span is None:
                e.span = self.span(e.path)
        return errors


def parse_data(text: str, filename: str = "<terse>") -> Parsed:
    """The JSON shape and the spans; syntax errors as SpecError with a span (file:line:col and the
    offending line) and the expected tokens as the message."""
    try:
        p = Parser(text)
        data = p.spec()
    except ParseError as e:
        raise SpecError([MlsError(path=e.path, message=e.message, fix="see the grammar (REFERENCE §13)",
                                  code="syntax", span=Source(filename, text).at(e.line, e.col))]) from None
    _assign_spans(data, "$", p.pos, p.spans)
    return Parsed(data, p.spans)


def parse_section(text: str, key: str, filename: str = "<terse>") -> Parsed:
    """One `rules { ... }`, `properties { ... }` or `relations { ... }` section alone (what an
    LLM pass answers with, D50): the JSON shape `{key: [...]}` with spans under `$.<key>[i]`, or
    for relations `{"relations": {name: relation}}` with spans under `$.relations.<name>`, and
    nothing else in the text.  A `relations` section is only an answer: its lines are the
    spec's own `relation` lines (#28).  Syntax errors as `parse_data` reports them."""
    assert key in ("rules", "properties", "relations")
    try:
        p = Parser(text)
        if not p.at_word(key):
            raise p.fail(f"a '{key} {{ ... }}' section")
        items = {"rules": p.rules, "properties": p.properties, "relations": p.relations_section}[key]()
        if p.tok.kind != "eof":
            raise p.fail(f"nothing after the '{key}' section")
    except ParseError as e:
        raise SpecError([MlsError(path=e.path, message=e.message, fix="see the grammar (REFERENCE §13)",
                                  code="syntax", span=Source(filename, text).at(e.line, e.col))]) from None
    data = {key: items}
    _assign_spans(data, "$", p.pos, p.spans)
    return Parsed(data, p.spans)


def parse_source(text: str, filename: str = "<terse>") -> tuple[Spec, Source]:
    """A terse spec, validated at the schema level, with its source for locating later errors
    (`check_spec` does not see the text: locate its errors with `source.locate`)."""
    from pydantic import ValidationError

    from mls.spec.check import pydantic_errors_to_mls

    parsed = parse_data(text, filename)
    source = Source(filename, text, parsed.spans)
    try:
        return Spec.model_validate(parsed.data), source
    except ValidationError as e:
        raise SpecError(source.locate(pydantic_errors_to_mls(e))) from None


def parse(text: str, filename: str = "<terse>") -> Spec:
    """A terse spec, validated at the schema level (run check_spec for types and the fragment)."""
    return parse_source(text, filename)[0]


def locate(path: str | Path, errors: list[MlsError]) -> list[MlsError]:
    """Attach spans to `errors` when `path` is a terse file (re-read and re-parsed: the error path
    is the rare one); JSON input leaves them as they are."""
    from mls.spec.model import is_terse

    if not is_terse(path):
        return errors
    text = Path(path).read_text()
    try:
        parsed = parse_data(text, str(path))
    except SpecError:
        return errors
    return Source(str(path), text, parsed.spans).locate(errors)
