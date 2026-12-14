"""The MLS spec model (pydantic v2).  The JSON Schema is exported from these models (D15).

JSON shape (D-open-detail "exact JSON shape": explicit, no silent defaults):

  {"mls_version": "0.1",
   "identity": {"adapter": "supabase", "context": {"uid": {"source": "auth.uid", "type": "uuid"}}},
   "roles": ["authenticated"],
   "tables": {name: {"columns": {col: {"type": T, "nullable": bool}}, "primary_key": [..], "unique": [[..]],
                     "mode": "owned" | "adopted" | "observed", "assume": [..], "tags": [..]}},
   "relations": {name: {"table": t, "key": col, "value": col}},
   "hierarchies": {name: {"table": t, "id": col, "parent": col, "depth": col, "max_depth": d, "members": rel}},
   "opaques": {name: {"table": t, "columns": [..], "context": [..], "sql": "..."}},
   "rules": [ {"id", "kind", "name", "table", ...} ],
   "properties": [ {"id", "template", ...} ]}

Predicates are single-key objects:  {"and": [...]}, {"or": [...]}, {"not": p}, {"lit": true},
  {"cmp": [term, op, term]}, {"in": [term, [const, ...]]} (sugar: expanded by the checker into
  an "or" of "=" comparisons, spec/expand.py), {"member": {"relation", "key": term, "value": term}},
  {"in_group": {"hierarchy", "key": term, "value": term}},
  {"now_between": {"from": term|null, "until": term|null}}, {"is_null": term}, {"opaque": name},
  {"has": [term, const]} (a constant label among an array column's elements, D88), or
  {"has": [{"ctx": name}, term]} (a column's value among an array context value's elements, #121).
Terms are single-key objects: {"col": c}, {"ctx": name}, {"const": v}, {"old": c}, {"new": c},
  {"char_length": {"col": c}} (the number of characters of a text column's value; NULL when it is NULL),
  {"lower": {"col": c}} (a text column's value in lower case; NULL when it is NULL).
"""
from __future__ import annotations

import json
import re

from mls.errors import MlsError as MlsErrorRef
from pathlib import Path
from typing import Annotated, Any, Literal, Union

from pydantic import BaseModel, ConfigDict, Discriminator, Field, Tag, model_validator

ColType = Literal["int", "bigint", "text", "bool", "timestamp", "date", "time", "uuid", "enum", "text[]", "enum[]",
                  "citext", "numeric"]
ARRAY_TYPES = ("text[]", "enum[]")  # D88: tested only by `has` with a constant label, compared with nothing
# D53: the integer types differ only in range (the fragment has no arithmetic), so they compare
# with each other and share the SMT sort; the range bounds constants
INT_RANGE: dict[str, tuple[int, int]] = {"int": (-2**31, 2**31 - 1), "bigint": (-2**63, 2**63 - 1)}


def comparable(a: str, b: str) -> bool:
    """Whether values of the two column types compare (equal types, or both integer types).  An
    enum is never comparable here: a comparison checks it apart (`check._cmp`: its own labels, or
    another reference of the same enum type, #39), and a relation's key or value never matches one."""
    if a in ("enum", "citext") or b in ("enum", "citext") or a in ARRAY_TYPES or b in ARRAY_TYPES:
        return False
    return a == b or (a in INT_RANGE and b in INT_RANGE)


def pair_unique(keys, key: str, value: str, fixed=()) -> bool:
    """Whether a table with these key sets (primary key, unique constraints) holds each (key, value)
    pair at most once: some key set lies within the pair (D60), e.g. `interviews(userId, id)` with
    `id` the primary key; among the rows a condition admits, the columns it fixes to a constant
    (`fixed`, #115) count too, e.g. `user_roles(profile_id, salon_id) where role_name = 'admin'`
    with the key (profile_id, salon_id, role_name)."""
    return any(frozenset(k) <= {key, value, *fixed} for k in keys)


def fixed_columns(p) -> dict[str, "Const"]:
    """#115: the columns a condition fixes to one constant: its conjuncts `c = const` (either way
    round), at the top or under a top-level `and`.  A row it admits has those values."""
    conj = p.and_ if isinstance(p, And) else [p] if p is not None else []
    out: dict[str, Const] = {}
    for q in conj:
        if isinstance(q, Cmp) and q.cmp[1] == "=":
            l, _, r = q.cmp
            if isinstance(l, ColRef) and isinstance(r, Const):
                out[l.col] = r
            elif isinstance(r, ColRef) and isinstance(l, Const):
                out[r.col] = l
    return out
Command = Literal["select", "insert", "update", "delete", "all"]
CmpOp = Literal["=", "<>", "<", "<=", ">", ">="]

CONTEXT_NOW = "now"  # built-in context value: transaction start time (SEMANTICS §2)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ----------------------------------------------------------------------------- terms
class ColRef(Strict):
    col: str


class CtxRef(Strict):
    ctx: str


class Const(Strict):
    const: Union[bool, int, str]  # bool must precede int so True is not coerced to 1


class OldRef(Strict):
    old: str


class NewRef(Strict):
    new: str


class Length(Strict):
    """#112: `char_length(c)`, the number of characters of a text column's value (an int term); `c` is
    a column term ({"col"}, or {"old"}/{"new"} in a transition), so that rewriting a predicate onto a
    trigger's old or new row reaches it."""
    char_length: "Term"


class Lower(Strict):
    """#135: `lower(c)`, a text column's value in lower case (a text term, compared with lower-case
    ASCII constants); `c` is a column term, as for `char_length`."""
    lower: "Term"


def _single_key(v: Any) -> str:
    if isinstance(v, dict):
        if len(v) != 1:
            return "?"
        return next(iter(v))
    for tag in ("col", "ctx", "const", "old", "new", "char_length", "lower", "cmp", "in", "member", "in_group", "now_between",
                "is_null", "has", "opaque", "and", "or", "not", "lit", "owner", "bypassrls", "rls", "bypass", "inlined", "delegate", "trigger"):
        if hasattr(v, tag) or hasattr(v, tag + "_"):
            return tag
    return "?"


Term = Annotated[
    Union[
        Annotated[ColRef, Tag("col")],
        Annotated[CtxRef, Tag("ctx")],
        Annotated[Const, Tag("const")],
        Annotated[OldRef, Tag("old")],
        Annotated[NewRef, Tag("new")],
        Annotated[Length, Tag("char_length")],
        Annotated[Lower, Tag("lower")],
    ],
    Discriminator(_single_key, custom_error_type="invalid_term",
                  custom_error_message="a term is one of {col}, {ctx}, {const}, {old}, {new}, {char_length}, {lower}"),
]


Length.model_rebuild()
Lower.model_rebuild()


# ----------------------------------------------------------------------------- predicates
class Cmp(Strict):
    cmp: tuple[Term, CmpOp, Term]


class In(Strict):
    """`term` equals one of the constants: sugar for `{"or": [{"cmp": [term, "=", c]}, ...]}`.
    The checker expands it before anything else sees the spec; the compiler renders the
    expanded shape as an IN list."""
    in_: tuple[Term, list[Const]] = Field(alias="in")


class MemberBody(Strict):
    """`(key, value) ∈ relation`; for a set relation (no key column, #63) only `value ∈ relation`,
    and `key` is absent; without `value` (#101), the key has some value in the relation."""
    relation: str
    key: Term | None = None
    value: Term | None = None


class Member(Strict):
    member: MemberBody


class NowBetweenBody(Strict):
    from_: Term | None = Field(default=None, alias="from")
    until: Term | None = None


class NowBetween(Strict):
    now_between: NowBetweenBody


class InGroupBody(Strict):
    hierarchy: str
    key: Term
    value: Term


class InGroup(Strict):
    """`value` is a group of hierarchy `hierarchy` that `key` is a member of, or lies below one
    (within the hierarchy's max_depth levels)."""
    in_group: InGroupBody


class IsNull(Strict):
    is_null: Term


class Has(Strict):
    """D88: the constant label is among the array column's elements, SQL `'label' = any(col)`: TRUE
    when an element equals it, UNKNOWN when the array is NULL or has a NULL element and none
    equals it, FALSE otherwise (an empty array too).  #121: the array may be an array context
    value and the element a column, SQL `col = any(@ctx)`, with the same meaning; a NULL element
    value is UNKNOWN against a non-empty array and FALSE against an empty one."""
    has: tuple[Term, Term]  # (array column, text constant) or (array context value, column)


class OpaqueRef(Strict):
    opaque: str


class And(Strict):
    and_: list["Pred"] = Field(alias="and", min_length=1)


class Or(Strict):
    or_: list["Pred"] = Field(alias="or", min_length=1)


class Not(Strict):
    not_: "Pred" = Field(alias="not")


class Lit(Strict):
    lit: bool


Pred = Annotated[
    Union[
        Annotated[Cmp, Tag("cmp")],
        Annotated[In, Tag("in")],
        Annotated[Member, Tag("member")],
        Annotated[InGroup, Tag("in_group")],
        Annotated[NowBetween, Tag("now_between")],
        Annotated[IsNull, Tag("is_null")],
        Annotated[Has, Tag("has")],
        Annotated[OpaqueRef, Tag("opaque")],
        Annotated[And, Tag("and")],
        Annotated[Or, Tag("or")],
        Annotated[Not, Tag("not")],
        Annotated[Lit, Tag("lit")],
    ],
    Discriminator(_single_key, custom_error_type="invalid_predicate",
                  custom_error_message="a predicate is one of {cmp}, {in}, {member}, {in_group}, "
                                       "{now_between}, {is_null}, {has}, {opaque}, {and}, {or}, {not}, {lit}"),
]

And.model_rebuild()
Or.model_rebuild()
Not.model_rebuild()


# ----------------------------------------------------------------------------- schema
class Column(Strict):
    type: ColType
    nullable: bool
    enum: str | None = None  # the declared enum type of an `enum` or `enum[]` column (D59, D88)
    # #76: what the database writes when an insert leaves the column out (adopted tables): a
    # constant, a context value (`now` included), or "fresh" (a value it generates)
    default: Const | CtxRef | Literal["fresh"] | None = None
    # #94: a field of a composite-type column (adopted tables): the column is named `c.f` (`c` the
    # table's column, `f` the field) and this is the composite type's name
    composite: str | None = None
    # #117: a `numeric` column's precision and scale (`numeric(10, 2)`): values are encoded as
    # integers scaled by 10^scale, so both are required, and only on a numeric column
    precision: int | None = None
    scale: int | None = None

    @model_validator(mode="after")
    def _numeric_shape(self) -> "Column":
        if self.type == "numeric":
            if self.precision is None or self.scale is None:
                raise ValueError("a numeric column needs its precision and scale (numeric(10, 2) is "
                                 "{\"precision\": 10, \"scale\": 2}); an unconstrained numeric has no fixed "
                                 "scale and is not modelled")
            if not (1 <= self.precision <= 1000 and 0 <= self.scale <= self.precision):
                raise ValueError(f"numeric({self.precision}, {self.scale}): the precision must be 1 to 1000 "
                                 f"and the scale 0 to the precision")
        elif self.precision is not None or self.scale is not None:
            raise ValueError("precision and scale are for numeric columns only")
        return self

    @staticmethod
    def field_parts(name: str) -> tuple[str, str] | None:
        """#94: (column, field) of a field column's name `c.f`, else None."""
        c, dot, f = name.partition(".")
        return (c, f) if dot else None


TableMode = Literal["owned", "adopted", "observed"]


class OwnerAssumed(Strict):
    """The table's owner is the app role named here and is trusted (D45; D13 hardening it replaces:
    app roles are not table owners)."""
    owner: str


class BypassAssumed(Strict):
    """The app role named here has BYPASSRLS, reads and writes the table unfiltered, and is trusted."""
    bypassrls: str


class PathAssumed(Strict):
    """A bypass path (D54) the table's policies do not bind, trusted: `view v` (a view that is not
    `security_invoker`, or a materialized view, over the table that an app role may use) or
    `function f(argtypes)` (a SECURITY DEFINER function an app role may execute whose owner
    bypasses the table's policies and whose body names it), spelled as drift reports it."""
    bypass: str


# #92: a delegation as drift spells it (`pg/catalog.py:delegation_text`)
DELEGATION = re.compile(r'(?P<view>view [\w."$]+) as (?P<owner>[\w"$-]+) to (?P<callers>[\w"$-]+(?:, [\w"$-]+)*)')


class DelegateAssumed(Strict):
    """#92: `view v as owner to r1, r2` (or `to public`): a view that is not `security_invoker`, over
    the table, owned by the app role `owner`, whom the table's policies bind.  The roles named use it,
    and so act as `owner` on the table: what is proved for `owner` holds for them.  Spelled as drift
    and import report it; drift compares it with the catalog."""
    delegate: str


class InlinedAssumed(Strict):
    """A helper the import read inline (#52): `function f(argtypes) md5 <hex>`, a one-statement SQL
    function whose calls in the table's policies the spec reads as its body, assumed to keep the
    body whose md5 is given; drift compares it with the catalog."""
    inlined: str


# #170: a trigger as import spells it
TRIGGER = re.compile(r'(?P<name>[\w"$-]+) (?P<timing>before|after|instead of) (?P<events>.+?) '
                     r'(?P<level>for each (?:row|statement)) executes (?P<function>[\w."$]+\(\))'
                     r'(?P<definer> definer)?(?: writes (?P<writes>[\w"$-]+(?:, [\w"$-]+)*))?')


class TriggerAssumed(Strict):
    """#170: a trigger on the table the spec does not model: `name after insert for each row executes
    f() [definer] [writes t1, t2]` (`writes`: the governed tables its function inserts into, updates or
    deletes from).  The proofs do not model what it does; the report states it, drift compares its
    definition with the catalog, and the lint's membership check reads a definer one that writes a
    relation's table."""
    trigger: str


class RlsAssumed(Strict):
    """`not_forced`: row level security is not forced on the table; its owner bypasses every policy
    and is trusted.  (No other value: a table without row level security *enabled* is `observed`.)"""
    rls: str


Assumption = Annotated[
    Union[
        Annotated[OwnerAssumed, Tag("owner")],
        Annotated[BypassAssumed, Tag("bypassrls")],
        Annotated[RlsAssumed, Tag("rls")],
        Annotated[PathAssumed, Tag("bypass")],
        Annotated[InlinedAssumed, Tag("inlined")],
        Annotated[DelegateAssumed, Tag("delegate")],
        Annotated[TriggerAssumed, Tag("trigger")],
    ],
    Discriminator(_single_key, custom_error_type="invalid_assumption",
                  custom_error_message="an assumption is one of {owner}, {bypassrls}, {rls}, {bypass}, {inlined}, "
                                       "{delegate}, {trigger}"),
]


class Table(Strict):
    """`mode` (D45): `owned` — MLS creates the table and emits and verifies its hardening;
    `adopted` — the table exists, MLS adds rules to it, the hardening it cannot establish is
    stated under `assume`; `observed` — in the schema, mentioned, not governed: no rule may name
    it.  `tags` are free strings for selectors (D48)."""
    columns: dict[str, Column]
    primary_key: list[str] | None = None
    unique: list[list[str]] = Field(default_factory=list)
    mode: TableMode = "owned"
    assume: list[Assumption] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)


class Relation(Strict):
    """A membership relation: the (key, value) projection of a table, or of its rows where the
    condition `where` is TRUE (D61).  Without a key (#63) it is a set: the values of the rows
    where `where` is TRUE (every row without one), `value` a single-column key of the table."""
    table: str
    key: str | None = None
    value: str
    where: Pred | None = None


MAX_HOPS = 6  # D56, #101: a composed relation's chain is at most this long (invariant 6)


class Hop(Strict):
    """One step of a composed relation (D56): from a value of the previous level, the rows of
    `table` whose `key` is that value, to their `value`; the pair is unique in the table.  A row
    with NULL in either column is no step (#101); with `where`, nor is a row for which the
    condition is not TRUE (#101, as a base relation's, D61).  With `elements` (#101), `value` is an
    array column and the step goes to each of its non-NULL elements (no pair need be unique)."""
    table: str
    key: str
    value: str
    where: Pred | None = None
    elements: bool = False


class ComposedRelation(Strict):
    """A relation composed through keyed hops (D56): `(k, v)` is in it iff `(k, t)` is in the base
    relation `of` and a chain of hop rows leads from `t` to `v`.  With `up` (#101), a hierarchy,
    the chain starts from every group at or above one of the base relation's values `t`; it may
    then have no hops."""
    of: str
    up: str | None = None
    through: list[Hop] = Field(default_factory=list)


def _relation_kind(v: Any) -> str:
    if isinstance(v, dict):
        return "of" if "of" in v else "table"
    return "of" if isinstance(v, ComposedRelation) else "table"


AnyRelation = Annotated[
    Union[Annotated[Relation, Tag("table")], Annotated[ComposedRelation, Tag("of")]],
    Discriminator(_relation_kind, custom_error_type="invalid_relation",
                  custom_error_message="a relation is {table, key, value} or {of, through}"),
]


MAX_HIERARCHY_DEPTH = 16  # the solver unrolls reachability this many times at most


class Hierarchy(Strict):
    """A tree over `table` (D5): `id` is the primary key, `parent` a nullable column of the same
    type referencing `id`, `depth` an int NOT NULL column the compiler maintains (root 0, child =
    parent + 1) and bounds by `max_depth`; `parent` is immutable.  `members` is the relation
    (user -> id) that places a user in a group."""
    table: str
    id: str
    parent: str
    depth: str
    max_depth: int = Field(ge=1, le=MAX_HIERARCHY_DEPTH)
    members: str


class ContextVar(Strict):
    """A context value.  `source` grammar depends on the adapter:
    supabase: 'auth.uid' | 'jwt.claims.<name>';  pg_roles: 'current_user';
    session_setting: 'app.<name>' (read with current_setting, D47);
    trusted_function: '<schema>.<function>' (a zero-argument function, #72), with the md5 of its
    body, which drift compares."""
    source: str
    type: ColType
    # #89: the enum type of an enum value (a claim cast to one of the schema's enums)
    enum: str | None = None
    # #121: the value is an array of `type` (a set the trusted path supplies, `app.program_ids`),
    # tested only by `has` with a column: `c = any(@ids)`
    array: bool = False
    md5: str | None = None
    # #75: a caller may lack the value (a visitor with no current user): NULL, which policies read
    # as UNKNOWN and properties may test with `is null`.  Otherwise the value is always set.
    optional: bool = False
    # #98: per role, in place of an adapter's anonymous roles (D98): in sessions of an `unset_for`
    # role the value is never set (NULL); in those of an `optional_for` one it may be unset.
    # `optional` is the same for every role.
    unset_for: list[str] = Field(default_factory=list)
    optional_for: list[str] = Field(default_factory=list)

    def availability(self, role: str | None) -> Literal["set", "optional", "unset"]:
        """Whether the value is set in sessions of `role`; for no one role (a formula about every
        caller), optional when some role's sessions may lack it."""
        if role is None:
            return "optional" if self.optional or self.unset_for or self.optional_for else "set"
        if role in self.unset_for:
            return "unset"
        return "optional" if self.optional or role in self.optional_for else "set"


class Identity(Strict):
    adapter: Literal["supabase", "pg_roles", "session_setting", "trusted_function"]
    context: dict[str, ContextVar] = Field(default_factory=dict)
    # #169: the roles anyone can obtain a session of, without being granted it (an open sign-up):
    # a fact about the deployment the database does not record.  Stated, never used by a proof.
    open: list[str] = Field(default_factory=list)


class Opaque(Strict):
    """Raw SQL with a declared signature (D3).  Modeled as an uninterpreted predicate over
    the declared columns (of `table`) and context values.  #160: `table` None is a block for each
    table a rule reading it is on (the same SQL, its columns that table's; one predicate per table)."""
    table: str | None = None
    columns: list[str] = Field(default_factory=list)
    context: list[str] = Field(default_factory=list)
    relations: list[str] = Field(default_factory=list)  # relations the SQL reads (state-dependent)
    sql: str
    # #168: what the block is declared to mean, a predicate in the fragment over its own columns,
    # context and relations; the proofs use it, the report states it as an assumption, and
    # `mls test --meanings` compares it with the SQL on a database that has the SQL's functions
    means: Pred | None = None


# ----------------------------------------------------------------------------- rules
class AppliesTo(Strict):
    """A selector (D48): which tables a rule applies to, in place of `table`.  One key:
    `has_column: [name]` or `[name, type]`, `named: [t, ...]`, `tagged: tag`, `all: true`,
    `and: [...]`, `or: [...]`.  The checker expands the rule into one rule per matching governed
    table before anything else sees the spec (`spec/selectors.py`)."""
    has_column: list[str] | None = Field(default=None, min_length=1, max_length=2)
    named: list[str] | None = Field(default=None, min_length=1)
    tagged: str | None = None
    all: Literal[True] | None = None
    and_: list["AppliesTo"] | None = Field(default=None, alias="and", min_length=1)
    or_: list["AppliesTo"] | None = Field(default=None, alias="or", min_length=1)

    @model_validator(mode="after")
    def _one_key(self) -> "AppliesTo":
        keys = [k for k in ("has_column", "named", "tagged", "all", "and_", "or_") if getattr(self, k) is not None]
        if len(keys) != 1:
            raise ValueError("a selector is exactly one of {has_column}, {named}, {tagged}, {all}, {and}, {or}")
        return self


AppliesTo.model_rebuild()


class RuleBase(Strict):
    """`table` names the table; `applies_to` (D48) selects tables instead, and the checker
    expands the rule into one per matching table, with ids `<id>.<table>` and `from` naming the
    selector rule (an expanded rule carries `table`, `applies_to` and `from` together)."""
    id: str
    name: str
    table: str | None = None
    applies_to: AppliesTo | None = None
    from_: str | None = Field(default=None, alias="from")
    requirement: str | None = None

    @model_validator(mode="after")
    def _table_or_selector(self) -> "RuleBase":
        if self.table is None and self.applies_to is None:
            raise ValueError("a rule needs \"table\" (one table) or \"applies_to\" (a selector)")
        if self.table is not None and self.applies_to is not None and self.from_ is None:
            raise ValueError("\"table\" and \"applies_to\" are exclusive (only an expanded rule, which carries "
                             "\"from\", has both)")
        if self.from_ is not None and self.table is None:
            raise ValueError("an expanded rule (\"from\") names its table")
        return self


class PolicyRule(RuleBase):
    kind: Literal["policy"]
    role: str
    command: Command
    mode: Literal["permissive", "restrictive"]
    using: Pred | None = None
    check: Pred | None = None


class CheckRule(RuleBase):
    kind: Literal["check"]
    predicate: Pred


class InclusionRule(RuleBase):
    kind: Literal["inclusion"]
    columns: list[str] = Field(min_length=2, max_length=2)
    relation: str
    # #60 (D79, amends D22): `cascade` deletes the referencing rows with the referenced one; #62:
    # `set_null` sets their first column NULL instead; a change of the referenced pair stays
    # refused either way
    on_delete: Literal["restrict", "cascade", "set_null"]
    # #35: checked when the transaction commits (DEFERRABLE INITIALLY DEFERRED), so a cycle of
    # foreign keys through it can be written in two statements; the proofs do not assume it
    deferred: bool | None = None


class TransitionRule(RuleBase):
    kind: Literal["transition"]
    predicate: Pred


class CardinalityRule(RuleBase):
    """At most `max` rows of `table` share one value of `group` (D4).  `parent` is the table whose
    primary key `group` references; the compiled trigger locks that parent row before counting,
    which makes the bound hold under READ COMMITTED.  NULL groups are not counted.  #61: `min`
    instead (or as well) keeps at least that many: no transaction leaves a parent row it lowered
    below `min` (checked at commit, so a parent and its rows go together, and a new parent may
    start with none).  `where` counts only the rows it is TRUE of."""
    kind: Literal["cardinality"]
    group: str
    parent: str
    max: int | None = Field(None, ge=1)
    min: int | None = Field(None, ge=1)
    where: Pred | None = None


class ColumnRule(RuleBase):
    """`role` may read or write only `columns` of `table` (column privileges).  A write rule with
    `when` (#50) is a guard instead: when `when` is TRUE of the row being edited, an update by
    `role` changes no other column (a trigger; the grants are untouched).  It limits a role whose
    users differ by row (a rider of this delivery), which one database role cannot."""
    kind: Literal["column_rule"]
    name: str | None = None
    role: str
    columns: list[str] = Field(min_length=1)
    access: Literal["read", "write"]
    when: Pred | None = None


Rule = Annotated[
    Union[PolicyRule, CheckRule, InclusionRule, TransitionRule, CardinalityRule, ColumnRule],
    Field(discriminator="kind"),
]


# ----------------------------------------------------------------------------- properties
class PropBase(Strict):
    id: str
    description: str | None = None
    # #159: recorded from the spec as it stood (`mls suggest`): true by construction, so it guards
    # against a change, and `status` does not count it as a proof about a table
    baseline: bool = False


class SelectedProp(PropBase):
    """A property of one table (#169): `table` names it, or `applies_to` selects tables as a rule's
    selector does (D48), and the checker expands the property into one per matching table, with id
    `<id>.<table>` and `from` naming the selector property (an expansion carries `table`,
    `applies_to` and `from` together)."""
    table: str | None = None
    applies_to: AppliesTo | None = None
    from_: str | None = Field(default=None, alias="from")

    @model_validator(mode="after")
    def _table_or_selector(self) -> "SelectedProp":
        if self.table is None and self.applies_to is None:
            raise ValueError("this property needs \"table\" (one table) or \"applies_to\" (a selector)")
        if self.table is not None and self.applies_to is not None and self.from_ is None:
            raise ValueError("\"table\" and \"applies_to\" are exclusive (only an expanded property, which "
                             "carries \"from\", has both)")
        if self.from_ is not None and self.table is None:
            raise ValueError("an expanded property (\"from\") names its table")
        return self


class TenantIsolation(SelectedProp):
    """Every row a role can SELECT / INSERT / UPDATE (new row) / DELETE on `table` has
    `column` in relation(key) for the user `key` (a context value)."""
    template: Literal["tenant_isolation"]
    column: str
    relation: str
    key: Term
    commands: list[Literal["select", "insert", "update", "delete"]]


class ColumnImmutable(SelectedProp):
    """No UPDATE admitted by the rules changes `column` (NULL-aware equality)."""
    template: Literal["column_immutable"]
    column: str


class MonotoneIn(PropBase):
    """Shrinking `relation` never grants access (every table, role, command)."""
    template: Literal["monotone_in"]
    relation: str


class WriteSubsetRead(PropBase):
    """Every row a role can INSERT or UPDATE (new image) on `table` it can also SELECT."""
    template: Literal["write_subset_read"]
    table: str


class LeastPrivilege(PropBase):
    """No role gets a privilege on a table beyond what is declared here (propositional)."""
    template: Literal["least_privilege"]
    allowed: dict[str, dict[str, list[Literal["select", "insert", "update", "delete"]]]]


class InvariantRef(Strict):
    rule: str | None = None
    table: str | None = None
    predicate: Pred | None = None

    @model_validator(mode="after")
    def _one_form(self) -> "InvariantRef":
        if self.rule is not None and (self.table is not None or self.predicate is not None):
            raise ValueError("an invariant is either {rule: id} or {table, predicate}, not both")
        if self.rule is None and (self.table is None or self.predicate is None):
            raise ValueError("an invariant is either {rule: id} or {table, predicate}")
        return self


class InvariantPreserved(PropBase):
    """Inductive: every compiled transition on every table the invariants mention preserves them."""
    template: Literal["invariant_preserved"]
    invariants: list[InvariantRef] = Field(min_length=1)


class AlwaysOnUpdate(PropBase):
    """Every update of a row of `table` by any writer, the trusted roles that bypass the policies
    included, satisfies `predicate` (old/new): the two-state counterpart of invariant_preserved,
    proved from the stored-row constraints and the transition rules alone (#40)."""
    template: Literal["always_on_update"]
    table: str
    predicate: Pred


class ChangesOnly(PropBase):
    """The upper bound a column guard enforces (#56): an update by `role` of a row of `table` for
    which `when` is TRUE of the row being edited (all rows without one) changes no column outside
    `columns`.  Proved from the role's update assumptions, the guards included."""
    template: Literal["changes_only"]
    table: str
    role: str
    columns: list[str] = Field(min_length=1)
    when: Pred | None = None


class Custom(PropBase):
    """For `role` and `command` on `table`: effective(row) -> goal(row).
    `which` selects the row image for update: 'old' (USING) or 'new' (WITH CHECK)."""
    template: Literal["custom"]
    table: str
    role: str
    command: Literal["select", "insert", "update", "delete"]
    which: Literal["old", "new"] = "new"
    goal: Pred


class MustAllow(PropBase):
    """The lower bound (liveness, D40): every row that satisfies `when` and the stored-row
    constraints is admitted to `role`'s `command` on `table`, all layers together (policies, and
    for a write the constraints on the written image, the transition rules and the column
    privileges).  For update `when` ranges over {"old": c} / {"new": c}; a bare {"col": c} is the
    new image.  A `when` no row can satisfy refutes the property (it would require nothing)."""
    template: Literal["must_allow"]
    table: str
    role: str
    command: Literal["select", "insert", "update", "delete"]
    when: Pred


class RoleSeparation(PropBase):
    """No row is admitted to `command` on `table` for both roles (D49): the English form of the
    `custom` property it already was.  The two roles are evaluated with the same context values
    (the same user acting under either role) and, for update, both the targeted and the written
    row must be admitted to both."""
    template: Literal["role_separation"]
    table: str
    roles: list[str] = Field(min_length=2, max_length=2)
    command: Literal["select", "insert", "update", "delete"]

    @model_validator(mode="after")
    def _distinct(self) -> "RoleSeparation":
        if self.roles[0] == self.roles[1]:
            raise ValueError("role_separation needs two different roles")
        return self


class NoAccess(PropBase):
    """An upper bound over every table (#157): no session of `roles` is admitted any row of a governed
    table, all layers together (policies, column privileges, transition rules; the role's context
    availability applies), except the commands `except` lists per table.  Where `least_privilege`
    bounds the grants, this bounds the rows: a role granted a table by default and admitted by a
    `true` policy breaks this one, not that one."""
    template: Literal["no_access"]
    roles: list[str] = Field(min_length=1)
    except_: dict[str, list[Literal["select", "insert", "update", "delete"]]] = Field(
        default_factory=dict, alias="except")


Property = Annotated[
    Union[TenantIsolation, ColumnImmutable, MonotoneIn, WriteSubsetRead, LeastPrivilege,
          InvariantPreserved, AlwaysOnUpdate, ChangesOnly, Custom, MustAllow, RoleSeparation, NoAccess],
    Field(discriminator="template"),
]


# ----------------------------------------------------------------------------- spec
class Spec(Strict):
    comment: str | None = Field(default=None, alias="$comment")
    mls_version: Literal["0.1"]
    identity: Identity
    roles: list[str] = Field(min_length=1)
    enums: dict[str, list[str]] = Field(default_factory=dict)  # Postgres enum type -> labels, in order (D59)
    tables: dict[str, Table]
    relations: dict[str, AnyRelation] = Field(default_factory=dict)
    hierarchies: dict[str, Hierarchy] = Field(default_factory=dict)
    opaques: dict[str, Opaque] = Field(default_factory=dict)
    rules: list[Rule] = Field(default_factory=list)
    properties: list[Property] = Field(default_factory=list)

    # convenience accessors (no validation here; see spec/check.py)
    def opaque_tables(self, name: str) -> list[str]:
        """The tables an opaque block is for: its `table`, or for a block for each table (#160) the
        tables of the concrete rules that read it, in rule order."""
        o = self.opaques[name]
        if o.table is not None:
            return [o.table]
        needle = f'"opaque":"{name}"'
        out: list[str] = []
        for r in self.rules:
            if r.table is not None and r.table not in out and needle in r.model_dump_json(by_alias=True):
                out.append(r.table)
        return out

    def expansions(self, rule_id: str) -> list[Rule]:
        """The rules a selector rule `rule_id` expanded into (empty when it is not a selector)."""
        return [r for r in self.rules if r.from_ == rule_id]

    def prop_expansions(self, prop_id: str) -> list["Property"]:
        """#169: the properties a selector property `prop_id` expanded into."""
        return [p for p in self.properties if getattr(p, "from_", None) == prop_id]

    def base_relations(self) -> dict[str, Relation]:
        """The relations that are one table's (key, value) projection; composed ones (D56) are
        read through `spec/chain.py`."""
        return {n: r for n, r in self.relations.items() if isinstance(r, Relation)}

    def governed(self) -> dict[str, Table]:
        """The tables MLS compiles for: `owned` and `adopted` (D45)."""
        return {n: t for n, t in self.tables.items() if t.mode != "observed"}

    def rule(self, rule_id: str) -> Rule:
        for r in self.rules:
            if r.id == rule_id:
                return r
        raise KeyError(rule_id)

    def policies(self) -> list[PolicyRule]:
        return [r for r in self.rules if isinstance(r, PolicyRule)]

    def checks(self) -> list[CheckRule]:
        return [r for r in self.rules if isinstance(r, CheckRule)]

    def inclusions(self) -> list[InclusionRule]:
        return [r for r in self.rules if isinstance(r, InclusionRule)]

    def transitions(self) -> list[TransitionRule]:
        return [r for r in self.rules if isinstance(r, TransitionRule)]

    def cardinalities(self) -> list[CardinalityRule]:
        return [r for r in self.rules if isinstance(r, CardinalityRule)]

    def column_rules(self) -> list[ColumnRule]:
        return [r for r in self.rules if isinstance(r, ColumnRule)]

    def column_guards(self) -> list[ColumnRule]:
        """The write column rules with a condition (#50): triggers, not grants."""
        return [r for r in self.column_rules() if r.when is not None]

    def caller_reads(self) -> list[tuple[Rule, str, str, list[Pred]]]:
        """(rule, role, table, predicates) for every rule whose predicates the database evaluates
        as the caller, so that its memberships read the relation tables under their policies: the
        policies (using, check) and the column guards' conditions (#50), in rule order."""
        out: list[tuple[Rule, str, str, list[Pred]]] = []
        for r in self.rules:
            if isinstance(r, PolicyRule):
                out.append((r, r.role, r.table, [e for e in (r.using, r.check) if e is not None]))
            elif isinstance(r, ColumnRule) and r.when is not None:
                out.append((r, r.role, r.table, [r.when]))
        return out

    def context_type(self, name: str) -> ColType | None:
        if name == CONTEXT_NOW:
            return "timestamp"
        cv = self.identity.context.get(name)
        return cv.type if cv else None


def is_terse(path: str | Path) -> bool:
    """`.mls` is the terse syntax, anything else (`.mls.json`, `.json`) is JSON (D50)."""
    return Path(path).suffix == ".mls"


def load_spec(path: str | Path) -> Spec:
    """Parse and validate a spec file (schema level only; run check_spec for types/fragment).
    The syntax is chosen by extension: `.mls` is terse (`spec/syntax.py`), otherwise JSON."""
    from mls.spec.check import pydantic_errors_to_mls
    from mls.errors import SpecError
    from pydantic import ValidationError

    text = Path(path).read_text()
    if is_terse(path):
        from mls.spec.syntax import parse

        return parse(text, str(path))
    try:
        return Spec.model_validate(json.loads(text))
    except json.JSONDecodeError as e:
        from mls.errors import Span

        lines = text.split("\n")
        raise SpecError([MlsErrorRef(path="$", message=f"not JSON: {e.msg}",
                                     fix="a spec is one JSON object (or terse syntax in a .mls file)", code="syntax",
                                     span=Span(str(path), e.lineno, e.colno,
                                               lines[e.lineno - 1] if 0 < e.lineno <= len(lines) else ""))]) from None
    except ValidationError as e:
        raise SpecError(pydantic_errors_to_mls(e)) from None


def spec_to_json(spec: Spec) -> str:
    """The canonical serialization (D15): the JSON of the model, aliases, no nulls."""
    return json.dumps(spec.model_dump(by_alias=True, exclude_none=True), indent=1) + "\n"


def spec_json_schema() -> dict:
    return Spec.model_json_schema()
