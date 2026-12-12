"""Prompts of the two passes and of the repair rounds.  Stable material (role, language
reference, the schema of the output) comes first so the prefix caches; the requirements and any
feedback come last."""
from __future__ import annotations

import json
import re

from mls.errors import MlsError
from mls.llm.terse_prompt import LANGUAGE_TERSE, terse_output_reference

LANGUAGE = """
# MLS in brief

An MLS spec states who may see and change which rows of which tables, and which invariants the
data must satisfy.  Everything is three-valued (SQL semantics): a predicate that is UNKNOWN (NULL)
denies in a policy and passes in a check.  The toolchain proves properties about the rules with
an SMT solver and compiles the rules to PostgreSQL (RLS policies, CHECK constraints, foreign keys,
triggers, grants).  You never write SQL.

## Terms
- {"col": "name"}            a column of the row (in transitions use {"old": "name"} / {"new": "name"})
- {"ctx": "name"}            a context value of the current user (declared in identity.context)
- {"char_length": {"col": "c"}}  the number of characters of a text column (an int; NULL when it is NULL);
                             in a policy only on the left of a comparison
- {"lower": {"col": "c"}}    a text column in lower case, compared by = <> or in with lower-case ASCII constants
                             only ({"in": [{"lower": {"col": "role"}}, ["admin", "owner"]]}); in a policy on the left
- {"const": 3 | "x" | true}  a constant (a numeric column's decimal is a string, "12.50", of at most its scale's places;
                             no timestamp, date or time constants; an enum column's constant is one of the
                             labels its type lists under "enums", compared by = <> or "in")

## Predicates
- {"cmp": [term, op, term]}  op in = <> < <= > >=; the right-hand side is a context value or a constant
- {"in": [term, [{"const": c1}, {"const": c2}, ...]]}  term equals one of the constants (sugar for an "or" of "=")
- {"member": {"relation": R, "key": {"ctx": c}, "value": {"col": v}}}   (ctx, col) is a pair of relation R
- {"member": {"relation": R, "key": {"ctx": c}}}   the user has some value in R (terse R(@c, _)): the same for
  every row ("a user with any role that holds the permission"); not in invariants
- {"in_group": {"hierarchy": H, "key": {"ctx": c}, "value": {"col": v}}}  col is one of the user's groups in
  hierarchy H or lies below one (policies only)
- {"now_between": {"from": term|null, "until": term|null}}   from <= now < until, NULL bound = open
- {"has": [{"col": arr}, {"const": "x"}]}   the array column arr (text[] or enum[]) has an element 'x'
  (UNKNOWN when arr is NULL, or has a NULL element and no 'x'); an array column is tested only this way
- {"has": [{"ctx": ids}, {"col": c}]}   the column c is one of the elements of ids, a context value declared
  with "array": true (UNKNOWN when ids is unset, or c or an element is NULL and none equals c); a
  constant may take the column's place, {"has": [{"ctx": "roles"}, {"const": "admin"}]}; a list
  context value is tested only these ways
- {"is_null": term}, {"and": [...]}, {"or": [...]}, {"not": p}, {"lit": true|false}, {"opaque": name}
- {"is_null": {"ctx": c}} only for a context value the identity declares optional: a caller may lack it
  (a visitor with no current user).  "Signed in" is {"not": {"is_null": {"ctx": "uid"}}}; any comparison
  with an unset value is UNKNOWN.  Other context values are always set.
- A negated member is allowed in a policy's "using" only when it reads no column of the row: its value
  is a constant, or absent (some value), e.g. {"not": {"member": {"relation": "suspended", "key": {"ctx":
  "uid"}}}}.  A policy's "check" may also negate one of a column (not one's own post: {"not": {"member":
  {"relation": "authored", "key": {"ctx": "uid"}, "value": {"col": "post_id"}}}}).  A member's key is a
  context value or constant, except in a policy's "check", which may key it by a column of the written row
  (a pilot names a collaboration of its own project: {"member": {"relation": "collab_assignment", "key":
  {"col": "collab_id"}, "value": {"col": "assignment_id"}}}).  Negated in_group is not allowed in policies.  Context values are not allowed in checks.

## Relations (part of the schema: "relations": {name: relation})
- {"table": t, "key": k, "value": v}   the (k, v) pairs of table t (the user, the group they belong to);
  k and v are different columns (a row with NULL in either is no pair), and the pair, or one of them,
  is the primary key or a unique constraint of t.  The owner of a row is one: {"table": "buildings", "key": "owner_id", "value": "id"}
- {"table": t, "key": k, "value": v, "where": p}   only the rows of t where p is TRUE; p reads t's own
  columns and constants only, and now_between over them for a grant that lapses ({"now_between":
  {"from": null, "until": {"col": "expires_at"}}}).  E.g. the managers: {"table": "building_staff", "key": "user_id",
  "value": "building_id", "where": {"cmp": [{"col": "role"}, "=", {"const": "manager"}]}}.  Not in
  invariants or hierarchies.  In a policy the key is a context value or a constant,
  never a column.  A constant key asks about the parent row's state: is the floor open? A relation
  keyed by the state column, text, bool or enum, read with a constant: {"table": "floors", "key":
  "status", "value": "id"} as {"member": {"relation": "floor_in_state", "key": {"const": "open"},
  "value": {"col": "floor_id"}}}, or keyed by a bool column with {"const": true}.  It grants no rows:
  only whether the floor is open.
- {"table": t, "value": v, "where": p}   a set, no key: the v of every row of t where p is TRUE (every
  row without "where"); v is the primary key or a single-column unique column of t.  A row whose
  parent row meets a condition: {"table": "floors", "value": "id", "where": {"cmp": [{"col":
  "visibility"}, "<>", {"const": "private"}]}} as public_floors, read as {"member": {"relation":
  "public_floors", "value": {"col": "floor_id"}}}, with no key; the user among a table of users:
  {"member": {"relation": "wardens", "value": {"ctx": "uid"}}}.  A composed relation may start from
  a set.  Not in inclusion rules, invariants, hierarchies or tenant_isolation.
- {"of": R, "through": [{"table": t1, "key": k1, "value": v1}, ...]}   composed: (u, x) when (u, y) is a
  pair of the base relation R, a t1 row has k1 = y and v1 = x (and so on through each hop); 1 to 6
  hops; each hop's key and value are different columns (a row with NULL in either is no step), the
  key has the type of the previous value, and the value, the key or the pair (key, value) is the
  primary key or unique in the hop table: down to the rows a value names, up a foreign key to the
  row it refers to, e.g. from a floor to its building, {"table": "floors", "key": "id", "value":
  "building_id"}, or through a membership table keyed by the pair, e.g. the users who share a
  building with a user: {"of": "staff_of", "through": [{"table": "building_staff", "key":
  "building_id", "value": "user_id"}]}.  A hop may add "where": a predicate on its own table's
  columns and constants (no now_between), and then steps only through the rows it keeps.
  A hop may add "elements": true when its value is a text[] column: it steps to each element, e.g.
  the rooms tagged with a tag a user's building lists: {"of": "staff_of", "through": [{"table":
  "buildings", "key": "id", "value": "room_tags", "elements": true}, {"table": "rooms", "key": "tag",
  "value": "id"}]}.  Such a hop needs no unique pair, and some value or a negated constant cannot end at it.
  E.g. the rooms of the floors of the buildings a user works in: {"of": "staff_of", "through":
  [{"table": "floors", "key": "building_id", "value": "id"}, {"table": "rooms", "key": "floor_id", "value": "id"}]}
  With "up": H (a hierarchy), the chain starts from the base relation's groups and every group above
  them in H (the base relation's value is a group id), then follows its hops, if any: what is granted
  to a unit reaches the members of the units below it, {"of": "staff_of_wing", "up": "wings",
  "through": [{"table": "wing_keys", "key": "wing_id", "value": "id"}]}.
- A composed relation is used in member (policies, goals, must_allow) and tenant_isolation only: not in
  inclusion rules, invariants, hierarchies or monotone_in.

## Rules (every rule has a unique "id", a "name" (identifier), a "table" and may cite a "requirement")
- policy: {"kind": "policy", "role", "command": select|insert|update|delete|all, "mode": permissive|restrictive,
  "using": p (rows the command may touch / read), "check": p (new rows it may write)}.
  Permissive policies of a command are OR-ed, restrictive ones AND-ed on top (PostgreSQL semantics).
  insert has only "check"; select and delete only "using"; update may have both.
- check: {"kind": "check", "predicate": p}  every stored row satisfies p (p may be UNKNOWN)
- inclusion: {"kind": "inclusion", "columns": [a, b], "relation": R, "on_delete": "restrict"}  (a, b) of every
  row is a pair of R (NULLs pass); the referenced pair cannot be deleted.  "on_delete": "cascade" instead
  deletes the rows that refer to it ("a product's variants go with it"); only on a table no relation
  reads, and every role that deletes the referenced row must be able to delete those rows itself.
  "on_delete": "set_null" keeps them and sets a (nullable) first column NULL ("a delivery whose rider
  is deleted is unassigned"); the role must be able to make that edit itself.
  Add "deferred": true when its
  foreign key closes a cycle (R's table refers back to this one, as a membership refers to its
  organization): it is then checked at commit, so both rows can be written in one transaction.
  R may have a condition ("an organization's owner is one of its members with role 'owner'"); then it
  is always "on_delete": "restrict", "deferred": true, and demoting or removing the referenced row is
  refused
- transition: {"kind": "transition", "predicate": p over {"old": c} and {"new": c}}  every update satisfies p
- cardinality: {"kind": "cardinality", "group": col, "parent": table, "max": N}  at most N rows per group value.
  "min": N instead (or as well): no transaction removes or changes the rows of a parent so that fewer
  than N are left, unless it deletes the parent too ("a squad always keeps a captain"; a new parent may
  start with none); "where": p counts only the rows p is TRUE of (the row's own columns and constants;
  and the group among a set, {"not": {"member": {"relation": "big_squads", "value": {"col": "squad_id"}}}},
  to exempt the groups the set names).
- column_rule: {"kind": "column_rule", "role", "columns": [...], "access": read|write}  the role may read or
  write only these columns of the table (without a column rule the role's policies cover all columns)
- column_rule with "when": p (access write, a name required): when p holds of the row being edited (p as
  in a policy: columns, context values, memberships; unlike a policy it may negate a membership, since
  a trigger checks it), an edit by the role changes only these columns;
  for users of one role who differ by row ("a rider edits only the status of a delivery assigned to
  them").  The role's other edits, and the server's, are not limited
  A column rule is per role, not per row: a column some users may see only on some rows (their own
  salary) is its own table, one row per parent row, with its own policies; there is no masking construct.
A role has a privilege on a table only through its policies; a command with no policy is denied.
One implicit privilege: a role whose policy uses a relation R (member / in_group) can thereby read
the key and value columns of R's table (the membership lookup runs as the user), and nothing else.

## Properties (each has a unique "id" and a plain-English "description")
- tenant_isolation: {"table", "column", "relation", "key": {"ctx": c}, "commands": [...]}  every row the
  role can touch has column in relation(key)
- column_immutable: {"table", "column"}  no admitted update changes the column
- monotone_in: {"relation"}  removing a pair from the relation never grants access
- write_subset_read: {"table"}  whatever a role can insert or update it can also read
- least_privilege: {"allowed": {role: {table: [commands]}}}  no role has more privileges than listed; at most one per spec, listing every role (a role it does not list is allowed nothing)
  (include "select" on the tables of the relations the role's policies will need; see the implicit
  privilege above)
- invariant_preserved: {"invariants": [{"rule": id} | {"table", "predicate"}]}  every admitted change
  keeps the invariants (inductive proof)
- always_on_update: {"table", "predicate": p over {"old": c} / {"new": c}}  every update of the table by
  anyone, the server's roles that bypass the policies included, satisfies p; only transition rules and
  checks can make it hold.  Use it for a requirement that says "whoever", "the server included",
  "nobody ever"; column_immutable and custom cover the app's roles only
- changes_only: {"table", "role", "columns": [c, ...], "when": p (optional)}  an edit by the role of a
  row p holds of (p as a column rule's when: the row being edited, context values, memberships,
  negation allowed) changes only these columns ("a rider changes only the status of a delivery
  assigned to them"); without when, of every row.  The upper bound for a write column_rule with when
- custom: {"table", "role", "command", "which": old|new, "goal": p}  every row the role can <command>
  satisfies goal (an upper bound on access)
- role_separation: {"table", "roles": [a, b], "command"}  no row is admitted to <command> for both roles
  (the same user under either role)
- no_access: {"roles": [r, ...], "except": {"<table>": [commands]}}  the roles reach no row of any table,
  all layers together, except the listed commands ("visitors who are not signed in see only the
  catalogue"); except is optional
- must_allow: {"table", "role", "command", "when": p}  every valid row where p holds is admitted by
  the role's <command> (a lower bound: catches policies, transitions and column rules that deny too
  much).  The rows are assumed to satisfy the table's checks and inclusions, so p states what the
  user can do, not the integrity rules.  For update p ranges over {"old": c} / {"new": c} (a bare
  {"col": c} is the new image); state the whole change, e.g. the status goes from open to closed
  and the other columns stay the same.  A p that no valid row can meet refutes the property.
""".strip()

ROLE_PROPERTIES = """You write the PROPERTIES a database access-control rule set must satisfy, from business
requirements.  Properties are what a human reviewer approves; they must restate the requirements as
checkable statements (who may never see what, what never changes, what the data must always
satisfy, and what must be possible), be independent of how the rules will be written, and cover
every requirement in both directions: an upper bound for every restriction (tenant_isolation,
custom, ...) and a must_allow for every grant the requirements state, so that rules that deny too
much are caught too.  Prefer template properties; use custom for anything else.  Do not write rules.  A property's predicate
must be TRUE to hold, so guard nullable columns: an optional owner that must be a member is
{"or": [{"is_null": {"col": "owner_id"}}, {"member": ...}]}, not the bare membership.  Write the plain-English
"description" of each property so a product owner can verify it against the requirements.  Put any
doubt about the requirements in "notes".  Answer with JSON only, matching the output schema."""

ROLE_RELATIONS = """You complete the SCHEMA of a database access-control spec, before anyone writes its rules
or properties: you write the RELATIONS the business requirements need that the schema does not
already have.  A relation names who belongs to what: a base relation is the (key, value) projection
of one table (the user column, the group column), possibly only of its rows that meet a condition
on that table's own columns (the managers among the staff), or a set without a key, the rows of one
table that meet a condition (the floors open to the public), for a row readable when its parent
row meets one; a composed relation follows a base relation
through up to six tables, each by a key, to the rows a requirement reaches only indirectly (the
rooms of the floors of the buildings a user works in).  A fact about the data that ties a row to a row of
another table ("a room is always in the same building as its floor") needs a relation too: the other
table's (key, value), here floor_building on floors with key id and value building_id, which the rules use to
enforce the fact; that the fact holds is no reason to leave the relation out.  Write a relation only where a requirement needs one and
the schema has none that says the same; never restate, rename or change the schema's relations.
Name each by what it means (staff_of, in_room).  Many schemas need none: then answer with no
relations.  Do not write rules or properties.  Put any
doubt about the requirements in "notes".  Answer with JSON only, matching the output schema."""

ANSWER_TERSE = {
    "properties": "Answer with one `properties { ... }` section in the MLS terse syntax below (in a ```mls fence, "
                  "one property per line); any doubt about the requirements goes in prose outside the fence.  "
                  "Do not write rules.",
    "rules": "Answer with one `rules { ... }` section in the MLS terse syntax below (in a ```mls fence, one rule "
             "per line); any doubt about the requirements goes in prose outside the fence.",
    "relations": "Answer with one `relations { ... }` section (in a ```mls fence, one `relation` line per "
                 "relation, as in the schema; `relations { }` when none is needed); any doubt about the "
                 "requirements goes in prose outside the fence.",
}


def role_text(role: str, syntax: str) -> str:
    """The role paragraph for the syntax: JSON asks for JSON under the schema, terse for a section."""
    if syntax == "json":
        return role
    key = {ROLE_PROPERTIES: "properties", ROLE_RELATIONS: "relations"}.get(role, "rules")
    return (role.replace('{"or": [{"is_null": {"col": "owner_id"}}, {"member": ...}]}', "`owner_id is null or R(@uid, ...)`")
                .replace('Put any\ndoubt about the requirements in "notes".  Answer with JSON only, matching the output schema.',
                         ANSWER_TERSE[key])
                .replace('"description"', "description").replace('"id"', "id"))

ROLE_RULES = """You write the RULES (policies, checks, inclusions, transitions, cardinality limits, column
rules) of a database access-control spec from business requirements, for the given schema.  Cover
every requirement exactly: nothing more permissive, nothing more restrictive.  Give each rule a
stable id (R1, R2, ...) and cite the requirement it implements.  Remember that NULL denies in
policies: make membership columns and comparisons NULL-safe where the requirement allows it.  Put any
doubt about the requirements in "notes".  Answer with JSON only, matching the output schema."""


def next_rule_id(fixed_rules: list[dict]) -> str:
    """The first `R<n>` after the fixed rules' ids (`R1` when there are none)."""
    ns = [int(m.group(1)) for r in fixed_rules if (m := re.fullmatch(r"R(\d+)", str(r.get("id", ""))))]
    return f"R{max(ns, default=0) + 1}"


def fixed_rules_text(fixed_rules: list[dict], syntax: str) -> str:
    """The rules the skeleton already has (#26: an import's CHECKs, FK-shaped inclusions): kept as
    they are and added to the answer, so the model must neither restate nor reuse them."""
    head = (f"# Rules the spec already has (read from the database): they are kept as they are and "
            f"added to your rules.  Do not restate or change them, and do not reuse their ids or names; "
            f"number your rules from {next_rule_id(fixed_rules)}.\n")
    if syntax == "json":
        return head + json.dumps(fixed_rules, indent=1)
    from pydantic import TypeAdapter

    from mls.spec.model import Rule
    from mls.terse import section

    return head + section("rules", TypeAdapter(list[Rule]).validate_python(fixed_rules))


def system_prompt(role: str, skeleton: dict, schema: dict, syntax: str = "json",
                  fixed_rules: list[dict] = ()) -> str:
    """Role, language reference, the fixed skeleton (and the rules it already has), and the output
    contract: the JSON Schema of the pass, or (terse, D50) the grammar and three examples."""
    # `$comment` is the author's note on the spec, not part of the schema: in the eval corpus it
    # names the case (and, for a bad reference, the planted defect), so the model never sees it.
    skel = {k: v for k, v in skeleton.items() if k != "$comment"}
    fixed = [fixed_rules_text(list(fixed_rules), syntax)] if fixed_rules else []
    if syntax == "json":
        return "\n\n".join([
            role, LANGUAGE,
            "# The schema (tables, relations, hierarchies, identity, roles) is fixed:\n" + json.dumps(skel, indent=1),
            *fixed,
            "# Output JSON Schema:\n" + json.dumps(schema, separators=(",", ":")),
        ])
    from mls.spec.model import Spec
    from mls.terse import render

    skel_text = render(Spec.model_validate({**skel, "rules": [], "properties": []}))
    skel_text = skel_text[:skel_text.index("\nrules {")].rstrip()
    return "\n\n".join([
        role_text(role, syntax), LANGUAGE_TERSE,
        "# The schema (identity, roles, tables, relations, hierarchies) is fixed; your section completes it:\n"
        + skel_text,
        *fixed,
        terse_output_reference(),
    ])


def user_requirements(requirements: str) -> str:
    return "# Requirements\n" + requirements.strip()


def errors_text(errors: list[MlsError]) -> str:
    """One line per error: the path (and the source position when the answer was terse), the
    message, the fix."""
    def where(e: MlsError) -> str:
        return f"{e.path} ({e.span.line}:{e.span.col}: {e.span.text.strip()})" if e.span else e.path

    return "\n".join(f"- at {where(e)}: {e.message}" + (f" (fix: {e.fix})" if e.fix else "") for e in errors)


def user_repair(requirements: str, previous: dict | list | str, feedback: str, key: str) -> str:
    """`previous` is the JSON of the last answer, or (terse) its section text as the model wrote
    it, so that the line:col of the feedback point into what is quoted."""
    quoted = previous if isinstance(previous, str) else json.dumps(previous, indent=1)
    ask = (f"Return the complete corrected `{key} {{ ... }}` section (all {key}, not a diff)." if isinstance(previous, str)
           else f"Return the complete corrected answer (all {key}, not a diff).")
    return "\n\n".join([
        user_requirements(requirements),
        f"# Your previous answer ({key})\n" + quoted,
        "# Problems found by the checker\n" + feedback,
        ask + "  Keep ids stable where the item is unchanged.",
    ])
