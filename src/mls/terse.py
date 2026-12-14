"""Terse syntax: the whole spec rendered as text (D44, completed to the spec by D50).

One model, two concrete syntaxes: the JSON (canonical, D15) and this.  The renderer is a fixed
function of the pydantic model; `mls explain --terse` prints it, the `before`/`after` lines of
`mls diff` and the `spec_terse` of LLM transcripts use its predicate and rule forms, and the
parser (D50, `.mls` files, `mls fmt`) reads it back.  The English of `mls/english.py` stays the
approval artifact (D10, D33).  The grammar:

    spec       := 'mls' VERSION comment? identity roles enum* table* relation* hierarchy* opaque*
                  'rules' '{' rule* '}' 'properties' '{' property* '}'
    comment    := 'comment' STRING                               ($comment, an author's note)
    identity   := 'identity' ADAPTER '{' [ctx (';' ctx)*] '}' ['open' NAME (',' NAME)*]    ctx := NAME ':' SOURCE TYPE [ENUM] ['md5' STRING] ['optional' ['for' NAME (',' NAME)*]] ['unset' 'for' NAME (',' NAME)*]
    roles      := 'roles' NAME (',' NAME)*
    table      := 'table' NAME MODE '{' [column (',' column)* [';']] [option (';' option)*] '}'
    enum       := 'enum' NAME '(' STRING (',' STRING)* ')'        (a Postgres enum type and its labels, in order)
    column     := NAME TYPE ['(' precision ',' scale ')'] ['composite' NAME] ['not null'] ['default' (term | 'fresh')]  (a bare column is nullable; TYPE 'enum' NAME for an enum,
                                                                   'text[]' or 'enum[]' NAME for an array; a field of a composite column
                                                                   is named "c.f" and names its composite type)
    option     := 'primary_key' '(' names ')' | 'unique' '(' names ')' | 'tags' '(' names ')'
                | 'assume' '(' STRING (',' STRING)* ')'           ('owner r' | 'bypassrls r' | 'rls not_forced' | 'bypass view v' | 'bypass function f(t)' | 'inlined function f(t) md5 h'
                                                                   | 'delegate view v as r to r1, r2')
    relation   := 'relation' NAME '=' TABLE '(' KEY ',' VALUE ')' ['where' pred]
                | 'relation' NAME '=' TABLE '(' VALUE ')' ['where' pred]        (a set of values, no key)
                | 'relation' NAME '=' RELATION ['.' 'up' HIERARCHY] ('.' TABLE '(' KEY ',' VALUE ['[' ']'] ')' ['where' pred])*   (D56, ≤ 6 hops; at least one hop or the way up)
    hierarchy  := 'hierarchy' NAME '=' TABLE 'id' COL 'parent' COL 'depth' COL 'max_depth' INT 'members' REL
    opaque     := 'opaque' NAME 'on' (TABLE | 'each') '(' [input (',' input)*] ')' 'relations' '(' [names] ')' 'sql' DOLLAR
                  ['means' pred]
    input      := COL | '@' CTX                                   DOLLAR := '$$' sql '$$' | '$tag$' sql '$tag$'
    rule       := ID KIND [NAME] ('on' TABLE | 'applies_to' selector) ['from' ID] ':' body ['requirement' STRING]
                  (an inclusion's body ends `on_delete` (`restrict` | `cascade` | `set_null`) [`deferred`]; a write column rule's may end
                  `when` pred)
    selector   := 'has_column' '(' COL [TYPE] ')' | 'named' '(' names ')' | 'tagged' '(' NAME ')' | 'all'
                | 'and' '(' selector (',' selector)* ')' | 'or' '(' selector (',' selector)* ')'
    property   := ID TEMPLATE [table role command which]: ... ['baseline'] ['description' STRING]
                  (tenant_isolation and column_immutable: TABLE ['from' ID] | 'applies_to' selector)
    term       := column | old.column | new.column | char_length(column) | lower(column) | @context | 'text' | 123 | true | false
    atom       := term op term | term in (const, ...) | term is null | relation(key, value) | relation(key, _) | relation(value)
                | 'label' = any(column)                          (a constant label among an array column's elements)
                | in_group(h, key, value) | now_between(from | -, until | -) | opaque(name) | true | false
    pred       := atom | not pred | pred and pred | pred or pred   (not > and > or; a nested same-
                                                                   connective group keeps its parens)
    least_privilege body := grant (';' grant)* | '[]'   grant := ROLE TABLE '[' [commands] ']' | ROLE '[]'

`# comments` to the end of a line.  Keywords (`RESERVED`) are reserved: a name spelled like one,
or not an identifier, is written `"quoted"`; `'strings'` double their quotes.  Every item is one
line, except a table, whose columns and options are one per line, so that a diff shows one
changed rule or column as one changed line.
"""
from __future__ import annotations

import re
from typing import Any

from mls.spec.model import (
    AlwaysOnUpdate, And, AppliesTo, ChangesOnly, CardinalityRule, CheckRule, ColRef, ColumnImmutable, ColumnRule, Cmp, Const, CtxRef, Custom,
    Hierarchy, Identity, In, InclusionRule, InGroup, InvariantPreserved, IsNull, Has, LeastPrivilege, Lit, Member,
    Length, Lower, MonotoneIn, MustAllow, NewRef, NoAccess, Not, NowBetween, OldRef, Opaque, OpaqueRef, Or, PolicyRule, Pred, Property,
    Relation, ComposedRelation, Hop, RoleSeparation, Rule, RuleBase, SelectedProp, Spec, Table, TenantIsolation, TransitionRule, WriteSubsetRead,
    OwnerAssumed, BypassAssumed, RlsAssumed, PathAssumed, InlinedAssumed, DelegateAssumed, TriggerAssumed, ContextVar, Column,
)

OR, AND, NOT, ATOM = 1, 2, 3, 4

RESERVED = frozenset("""
mls comment identity roles enum table relation hierarchy opaque rules properties
on each applies_to from requirement baseline description using check for max min on_delete restrict cascade set_null deferred max_depth where when
and or not is null true false in in_group now_between old new
primary_key unique tags assume composite sql relations has_column named tagged all
owned adopted observed select insert update delete permissive restrictive read write
policy inclusion transition cardinality column_rule
tenant_isolation column_immutable monotone_in write_subset_read least_privilege invariant_preserved always_on_update changes_only custom
must_allow role_separation no_access except char_length lower means
""".split())

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_DOTTED = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")

# what the renderer covers; tests/test_terse.py compares these with the model so that a construct
# added without a terse form fails the fast suite (D50)
RENDERED_FIELDS: dict[type, set[str]] = {
    Spec: {"comment", "mls_version", "identity", "roles", "enums", "tables", "relations", "hierarchies", "opaques",
           "rules", "properties"},
    Identity: {"adapter", "context", "open"}, ContextVar: {"source", "type", "enum", "array", "md5", "optional",
                                                            "optional_for", "unset_for"},
    Table: {"columns", "primary_key", "unique", "mode", "assume", "tags"}, Column: {"type", "nullable", "enum", "default", "composite",
                                                                                           "precision", "scale"},
    Relation: {"table", "key", "value", "where"}, ComposedRelation: {"of", "up", "through"},
    Hop: {"table", "key", "value", "where", "elements"},
    Hierarchy: {"table", "id", "parent", "depth", "max_depth", "members"},
    Opaque: {"table", "columns", "context", "relations", "sql", "means"},
    RuleBase: {"id", "name", "table", "applies_to", "from_", "requirement"},
    SelectedProp: {"id", "description", "baseline", "table", "applies_to", "from_"},  # #169
    AppliesTo: {"has_column", "named", "tagged", "all", "and_", "or_"},
}
RENDERED_CLASSES: set[type] = {
    PolicyRule, CheckRule, InclusionRule, TransitionRule, CardinalityRule, ColumnRule,
    TenantIsolation, ColumnImmutable, MonotoneIn, WriteSubsetRead, LeastPrivilege, InvariantPreserved, AlwaysOnUpdate, ChangesOnly,
    Custom, MustAllow, NoAccess, RoleSeparation,
    Lit, And, Or, Not, IsNull, Has, Cmp, In, Member, InGroup, NowBetween, OpaqueRef,
    ColRef, OldRef, NewRef, CtxRef, Const, Length, Lower,
    OwnerAssumed, BypassAssumed, RlsAssumed, PathAssumed, InlinedAssumed, DelegateAssumed, TriggerAssumed,
}


# ----------------------------------------------------------------------------- lexical
def ident(name: str, dotted: bool = False) -> str:
    """A name as the grammar spells it: bare when it is an identifier and not a keyword."""
    ok = (_DOTTED if dotted else _IDENT).match(name) and name not in RESERVED
    return name if ok else '"' + name.replace('"', '""') + '"'


def string(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def value(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, str):
        return string(v)
    return str(v)


def dollar(sql: str) -> str:
    """Dollar-quoted, as Postgres does: `$$ ... $$`, or a tag the SQL does not contain."""
    tag = "$$"
    n = 0
    while tag in sql:
        n += 1
        tag = f"$mls{n if n > 1 else ''}$"
    return f"{tag} {sql} {tag}"


# ----------------------------------------------------------------------------- predicates
def term(t) -> str:
    if isinstance(t, ColRef):
        return ident(t.col)
    if isinstance(t, OldRef):
        return f"old.{ident(t.old)}"
    if isinstance(t, NewRef):
        return f"new.{ident(t.new)}"
    if isinstance(t, CtxRef):
        return f"@{ident(t.ctx)}"
    if isinstance(t, Const):
        return value(t.const)
    if isinstance(t, Length):
        return f"char_length({term(t.char_length)})"
    if isinstance(t, Lower):
        return f"lower({term(t.lower)})"
    raise TypeError(t)


def _pred(p: Pred) -> tuple[str, int]:
    """The rendering and its precedence level."""
    if isinstance(p, Lit):
        return ("true" if p.lit else "false"), ATOM
    if isinstance(p, And):
        return " and ".join(_sub(a, AND) for a in p.and_), (AND if len(p.and_) > 1 else _pred(p.and_[0])[1])
    if isinstance(p, Or):
        return " or ".join(_sub(a, OR) for a in p.or_), (OR if len(p.or_) > 1 else _pred(p.or_[0])[1])
    if isinstance(p, Not):
        return f"not {_sub(p.not_, NOT)}", NOT
    if isinstance(p, IsNull):
        return f"{term(p.is_null)} is null", ATOM
    if isinstance(p, Has):  # D88; #121: `col = any(@ids)`, the same shape
        col, label = p.has
        return f"{term(label)} = any({term(col)})", ATOM
    if isinstance(p, Cmp):
        l, op, r = p.cmp
        return f"{term(l)} {op} {term(r)}", ATOM
    if isinstance(p, In):
        t, consts = p.in_
        return f"{term(t)} in ({', '.join(term(c) for c in consts)})", ATOM
    if isinstance(p, Member):
        m = p.member
        if m.key is None:  # #63: a set relation
            return f"{ident(m.relation)}({term(m.value)})", ATOM
        if m.value is None:  # #101: the key has some value
            return f"{ident(m.relation)}({term(m.key)}, _)", ATOM
        return f"{ident(m.relation)}({term(m.key)}, {term(m.value)})", ATOM
    if isinstance(p, InGroup):
        g = p.in_group
        return f"in_group({ident(g.hierarchy)}, {term(g.key)}, {term(g.value)})", ATOM
    if isinstance(p, NowBetween):
        nb = p.now_between
        lo = "-" if nb.from_ is None else term(nb.from_)
        hi = "-" if nb.until is None else term(nb.until)
        return f"now_between({lo}, {hi})", ATOM
    if isinstance(p, OpaqueRef):
        return f"opaque({ident(p.opaque)})", ATOM
    raise TypeError(p)


def _sub(p: Pred, context: int) -> str:
    """A sub-predicate, parenthesized when its precedence is lower, and also when it is a
    connective group nested in a group of the same kind (`a and (b and c)`): the tree reads
    back as written, which the round trip needs (D50); `and`/`or` are associative, so the
    meaning is the same either way."""
    s, prec = _pred(p)
    same = prec == context and ((isinstance(p, And) and len(p.and_) > 1) or (isinstance(p, Or) and len(p.or_) > 1))
    return f"({s})" if prec < context or same else s


def pred(p: Pred) -> str:
    return _pred(p)[0]


# ----------------------------------------------------------------------------- rules
def selector(sel: AppliesTo) -> str:
    if sel.has_column is not None:
        return f"has_column({' '.join(ident(x) if i == 0 else x for i, x in enumerate(sel.has_column))})"
    if sel.named is not None:
        return f"named({', '.join(ident(t) for t in sel.named)})"
    if sel.tagged is not None:
        return f"tagged({ident(sel.tagged)})"
    if sel.all:
        return "all"
    if sel.and_ is not None:
        return f"and({', '.join(selector(s) for s in sel.and_)})"
    if sel.or_ is not None:
        return f"or({', '.join(selector(s) for s in sel.or_)})"
    raise TypeError(sel)


def _head(r: Rule) -> str:
    """`ID kind [name] on table | applies_to sel [from ID]`.  An expanded selector rule (D48) shows
    its table and `from`; the selector itself is shown on the rule that carries no `from`."""
    s = f"{ident(r.id, dotted=True)} {r.kind}"
    if r.name is not None:
        s += f" {ident(r.name)}"
    if r.from_ is not None or r.applies_to is None:
        s += f" on {ident(r.table)}"
    else:
        s += f" applies_to {selector(r.applies_to)}"
    if r.from_ is not None:
        s += f" from {ident(r.from_, dotted=True)}"
    return s + ":"


def _tail(r: Rule) -> str:
    return f" requirement {string(r.requirement)}" if r.requirement is not None else ""


def rule(r: Rule) -> str:
    head = _head(r)
    if isinstance(r, PolicyRule):
        s = f"{head} {ident(r.role)} {r.command} {r.mode}"
        if r.using is not None:
            s += f" using {pred(r.using)}"
        if r.check is not None:
            s += f" check {pred(r.check)}"
        return s + _tail(r)
    if isinstance(r, CheckRule):
        return f"{head} {pred(r.predicate)}" + _tail(r)
    if isinstance(r, InclusionRule):
        c1, c2 = r.columns
        return (f"{head} ({ident(c1)}, {ident(c2)}) in {ident(r.relation)} on_delete {r.on_delete}"
                + (" deferred" if r.deferred else "") + _tail(r))
    if isinstance(r, TransitionRule):
        return f"{head} {pred(r.predicate)}" + _tail(r)
    if isinstance(r, CardinalityRule):
        bounds = (f" max {r.max}" if r.max is not None else "") + (f" min {r.min}" if r.min is not None else "")
        where = f" where {pred(r.where)}" if r.where is not None else ""
        return f"{head} {ident(r.group)} -> {ident(r.parent)}{bounds}{where}" + _tail(r)
    if isinstance(r, ColumnRule):
        when = f" when {pred(r.when)}" if r.when is not None else ""
        return f"{head} {ident(r.role)} {r.access} {', '.join(ident(c) for c in r.columns)}{when}" + _tail(r)
    raise TypeError(r)


# ----------------------------------------------------------------------------- properties
def _on(p: SelectedProp) -> str:
    """#169: a property's table, `applies_to sel`, or an expansion's `table from ID`."""
    if p.from_ is not None or p.applies_to is None:
        return ident(p.table) + (f" from {ident(p.from_, dotted=True)}" if p.from_ is not None else "")
    return f"applies_to {selector(p.applies_to)}"


def prop(p: Property) -> str:
    pid = ident(p.id, dotted=True)
    if isinstance(p, TenantIsolation):
        s = (f"{pid} tenant_isolation {_on(p)}: {ident(p.column)} in {ident(p.relation)}({term(p.key)}) "
             f"for {', '.join(p.commands)}")
    elif isinstance(p, ColumnImmutable):
        s = f"{pid} column_immutable {_on(p)}: {ident(p.column)}"
    elif isinstance(p, MonotoneIn):
        s = f"{pid} monotone_in: {ident(p.relation)}"
    elif isinstance(p, WriteSubsetRead):
        s = f"{pid} write_subset_read {ident(p.table)}"
    elif isinstance(p, LeastPrivilege):
        parts = [f"{ident(role)} {ident(table)}[{', '.join(cmds)}]" if tables else f"{ident(role)} []"
                 for role, tables in p.allowed.items() for table, cmds in (tables.items() or [(None, None)])]
        s = f"{pid} least_privilege: " + ("; ".join(parts) or "[]")
    elif isinstance(p, InvariantPreserved):
        parts = [ident(inv.rule, dotted=True) if inv.rule is not None else f"{ident(inv.table)}: {pred(inv.predicate)}"
                 for inv in p.invariants]
        s = f"{pid} invariant_preserved: " + "; ".join(parts)
    elif isinstance(p, AlwaysOnUpdate):
        s = f"{pid} always_on_update {ident(p.table)}: {pred(p.predicate)}"
    elif isinstance(p, ChangesOnly):
        s = (f"{pid} changes_only {ident(p.table)} {ident(p.role)}: {', '.join(ident(c) for c in p.columns)}"
             + (f" when {pred(p.when)}" if p.when is not None else ""))
    elif isinstance(p, Custom):
        s = f"{pid} custom {ident(p.table)} {ident(p.role)} {p.command} {p.which}: {pred(p.goal)}"
    elif isinstance(p, MustAllow):
        s = f"{pid} must_allow {ident(p.table)} {ident(p.role)} {p.command}: {pred(p.when)}"
    elif isinstance(p, RoleSeparation):
        s = f"{pid} role_separation {ident(p.table)} {p.command}: {ident(p.roles[0])} | {ident(p.roles[1])}"
    elif isinstance(p, NoAccess):
        every = ["select", "insert", "update", "delete"]
        exc = [ident(t) if cmds == every else f"{ident(t)}[{', '.join(cmds)}]" for t, cmds in p.except_.items()]
        s = f"{pid} no_access {', '.join(ident(r) for r in p.roles)}" + (f" except {', '.join(exc)}" if exc else "")
    else:
        raise TypeError(p)
    s += " baseline" if p.baseline else ""
    return s + (f" description {string(p.description)}" if p.description is not None else "")


# ----------------------------------------------------------------------------- scenarios
def scenario(sc) -> str:
    """`@uid = uuid#1; old: docs {tenant_id = 1}; member_of = {(uuid#1, 1)}`"""
    parts = [f"@{k} = {value(v)}" for k, v in sc.context.items()]
    for name, r in sc.rows.items():
        vals = ", ".join(f"{k} = {value(v)}" for k, v in r["values"].items())
        parts.append(f"{name}: {r['table']} {{{vals}}}")
    for name, pairs in sc.relations.items():
        shown = ", ".join(f"({value(a)}, {value(b)})" for a, b in pairs)
        parts.append(f"{name} = {{{shown}}}")
    for name, pairs in getattr(sc, "hops", {}).items():
        shown = ", ".join(f"({value(a)}, {value(b)})" for a, b in pairs)
        parts.append(f"{name} = {{{shown}}}")
    return "; ".join(parts) if parts else "(no particular data)"


# ----------------------------------------------------------------------------- the spec
def identity(i: Identity) -> str:
    ctx = "; ".join(f"{ident(n)}: {ident(c.source, dotted=True)} {c.type}" + ("[]" if c.array else "")
                    + (f" {ident(c.enum)}" if c.enum else "")
                    + (f" md5 '{c.md5}'" if c.md5 else "") + (" optional" if c.optional else "")
                    + (f" optional for {', '.join(map(ident, c.optional_for))}" if c.optional_for else "")
                    + (f" unset for {', '.join(map(ident, c.unset_for))}" if c.unset_for else "")
                    for n, c in i.context.items())
    head = f"identity {i.adapter} {{ {ctx} }}" if ctx else f"identity {i.adapter} {{ }}"
    return head + (f" open {', '.join(map(ident, i.open))}" if i.open else "")


def assumption(a) -> str:
    if isinstance(a, OwnerAssumed):
        return string(f"owner {a.owner}")
    if isinstance(a, BypassAssumed):
        return string(f"bypassrls {a.bypassrls}")
    if isinstance(a, RlsAssumed):
        return string(f"rls {a.rls}")
    if isinstance(a, PathAssumed):
        return string(f"bypass {a.bypass}")
    if isinstance(a, InlinedAssumed):
        return string(f"inlined {a.inlined}")
    if isinstance(a, DelegateAssumed):
        return string(f"delegate {a.delegate}")
    if isinstance(a, TriggerAssumed):
        return string(f"trigger {a.trigger}")
    raise TypeError(a)


def table(name: str, t: Table) -> list[str]:
    cols = [f"{ident(c)} {col.type}" + (f"({col.precision}, {col.scale})" if col.type == "numeric" else "")
            + (f" {ident(col.enum)}" if col.enum is not None else "")
            + (f" composite {ident(col.composite)}" if col.composite is not None else "")
            + ("" if col.nullable else " not null")
            + ("" if col.default is None else " default " + ("fresh" if col.default == "fresh" else term(col.default)))
            for c, col in t.columns.items()]
    options = []
    if t.primary_key is not None:
        options.append(f"primary_key ({', '.join(ident(c) for c in t.primary_key)})")
    for u in t.unique:
        options.append(f"unique ({', '.join(ident(c) for c in u)})")
    if t.tags:
        options.append(f"tags ({', '.join(ident(x) for x in t.tags)})")
    if t.assume:
        options.append(f"assume ({', '.join(assumption(a) for a in t.assume)})")
    items = [c + "," for c in cols[:-1]] + ([cols[-1] + (";" if options else "")] if cols else [])
    items += [o + ";" for o in options[:-1]] + options[-1:]
    return [f"table {ident(name)} {t.mode} {{"] + [f"  {x}" for x in items] + ["}"]


def enum(name: str, labels: list[str]) -> str:
    return f"enum {ident(name)} ({', '.join(string(x) for x in labels)})"


def relation(name: str, r: Relation | ComposedRelation) -> str:
    if isinstance(r, ComposedRelation):
        hops = " . ".join(f"{ident(h.table)}({ident(h.key)}, {ident(h.value)}{'[]' if h.elements else ''})"
                          + (f" where {pred(h.where)}" if h.where is not None else "") for h in r.through)
        up = f" . up {ident(r.up)}" if r.up is not None else ""  # #101: the way up a hierarchy
        return f"relation {ident(name)} = {ident(r.of)}{up}" + (f" . {hops}" if hops else "")
    cols = ident(r.value) if r.key is None else f"{ident(r.key)}, {ident(r.value)}"
    out = f"relation {ident(name)} = {ident(r.table)}({cols})"
    return out + (f" where {pred(r.where)}" if r.where is not None else "")


def hierarchy(name: str, h: Hierarchy) -> str:
    return (f"hierarchy {ident(name)} = {ident(h.table)} id {ident(h.id)} parent {ident(h.parent)} "
            f"depth {ident(h.depth)} max_depth {h.max_depth} members {ident(h.members)}")


def opaque(name: str, o: Opaque) -> str:
    inputs = [ident(c) for c in o.columns] + [f"@{ident(c)}" for c in o.context]
    return (f"opaque {ident(name)} on {'each' if o.table is None else ident(o.table)} ({', '.join(inputs)}) "
            f"relations ({', '.join(ident(r) for r in o.relations)}) sql {dollar(o.sql)}"
            + (f" means {pred(o.means)}" if o.means is not None else ""))


def render(spec: Spec) -> str:
    """The whole spec in the terse syntax (D50)."""
    out: list[str] = [f"mls {spec.mls_version}"]
    if spec.comment is not None:
        out.append(f"comment {string(spec.comment)}")
    out += ["", identity(spec.identity), f"roles {', '.join(ident(r) for r in spec.roles)}"]
    if spec.enums:
        out += [""] + [enum(n, labels) for n, labels in spec.enums.items()]
    for name, t in spec.tables.items():
        out += [""] + table(name, t)
    for section, fn in ((spec.relations, relation), (spec.hierarchies, hierarchy), (spec.opaques, opaque)):
        if section:
            out += [""] + [fn(n, x) for n, x in section.items()]
    out += ["", "rules {"] + [f"  {rule(r)}" for r in spec.rules] + ["}"]
    out += ["", "properties {"] + [f"  {prop(p)}" for p in spec.properties] + ["}"]
    return "\n".join(out) + "\n"


def section(key: str, items) -> str:
    """One `rules { ... }`, `properties { ... }` or `relations { ... }` section from model objects
    (what the LLM loop quotes back as the previous answer when it has no text of the model's
    own); `items` is a dict of relations for `relations`."""
    if key == "relations":
        return "\n".join(["relations {"] + [f"  {relation(n, r)}" for n, r in items.items()] + ["}"])
    fn = rule if key == "rules" else prop
    return "\n".join([f"{key} {{"] + [f"  {fn(x)}" for x in items] + ["}"])


spec_listing = render  # the D44 name
