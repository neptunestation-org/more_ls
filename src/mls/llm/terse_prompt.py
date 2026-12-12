"""The terse-syntax material of the LLM prompts (D50, #16): the language reference in terse
notation, the grammar, and three complete examples that parse, check and prove (the fast suite
holds them to that).  The examples are purpose-made and share no table with the eval corpus."""
from __future__ import annotations

LANGUAGE_TERSE = """
# MLS in brief

An MLS spec states who may see and change which rows of which tables, and which invariants the
data must satisfy.  Everything is three-valued (SQL semantics): a predicate that is UNKNOWN (NULL)
denies in a policy and passes in a check.  The toolchain proves properties about the rules with
an SMT solver and compiles the rules to PostgreSQL (RLS policies, CHECK constraints, foreign keys,
triggers, grants).  You never write SQL.

## Terms
- name                       a column of the row (in transitions: old.name / new.name)
- @name                      a context value of the current user (declared in identity)
- char_length(c)             the number of characters of the text column c (an int)
- lower(c)                   the text column c in lower case, compared by = <> or in with lower-case ASCII
                             constants only: lower(role) in ('admin', 'owner')
- 3 | -1 | 'x' | true        a constant (no timestamp constants; a '' inside a string doubles the quote;
                             an enum column's constant is one of the labels of its type's enum line,
                             compared by = <> or in)

## Predicates
- a op b                     op in = <> < <= > >=; the right-hand side is a context value or a constant
- a in (c1, c2, ...)         a equals one of the constants (sugar for an "or" of =)
- R(@c, v)                   (@c, v) is a pair of relation R (the user @c is a member of v)
- in_group(H, @c, v)         v is one of the user's groups in hierarchy H or lies below one (policies only)
- now_between(from, until)   from <= now < until; `-` for an open bound
- 'x' = any(arr)              the array column arr (text[] or enum[]) has an element 'x' (UNKNOWN when
                             arr is NULL, or has a NULL element and no 'x'); an array column is tested
                             only this way
- c = any(@ids)               the column c is one of the elements of @ids, a context value declared as a list
- 'admin' = any(@roles)       the constant is one of the elements of @roles, a context value declared as a list
                             (`ids: app.ids uuid[]`); UNKNOWN when @ids is unset, or c or an element is NULL
                             and none equals c; a list context value is tested only this way
- a is null, p and q, p or q, not p, true, false, opaque(name); parentheses group; not binds
  tighter than and, and tighter than or
- A negated R(...) is allowed in a policy's using only when it reads no column of the row: not R(@c, _)
  or not R(@c, 'x'); a policy's check may also negate one of a column (not authored(@uid, post_id)).
  R(k, v)'s key is @context or a constant, except in a policy's check, which may key it by a column of
  the written row (collab_assignment(collab_id, assignment_id)).  Negated in_group is not allowed in policies.  Context values are not allowed in checks.
- A name that is a keyword (check, select, ...) or not an identifier is written "quoted".

## Relations: one `relation` line each, part of the schema
- relation R = t(k, v)                the (k, v) pairs of table t (the user, the group they belong
  to); k and v are different columns (a row with NULL in either is no pair), and the pair, or one
  of them, is the primary key or a unique constraint of t.  The owner of a row is one: relation owns_building = buildings(owner_id, id)
- relation R = t(k, v) where p        only the rows of t where p is TRUE; p reads t's own columns and
  constants only, and now_between over them for a grant that lapses (where now_between(-, expires_at)).
  E.g. relation manager_of = building_staff(user_id, building_id) where role = 'manager'.
  Not in invariants or hierarchies.  In a policy the key is a context value or a
  constant, never a column.  A constant key asks about the parent row's state: is the floor open? A
  relation keyed by the state column, text, bool or enum, read with a constant: relation
  floor_in_state = floors(status, id) read as floor_in_state('open', floor_id), or a bool column
  read with true.  It grants no rows: only whether the floor is open.
- relation S = t(v) where p        a set, no key: the v of every row of t where p is TRUE (every row
  without p); v is the primary key or a single-column unique column of t.  A row whose parent row
  meets a condition: relation public_floors = floors(id) where visibility <> 'private', read as
  public_floors(floor_id), with no key; the user among a table of users, relation wardens =
  wardens(user_id), read as wardens(@uid).  A composed relation may start from a set: relation
  public_rooms = public_floors . rooms(floor_id, id).  Not in inclusion rules, invariants,
  hierarchies or tenant_isolation.
- relation C = R . t1(k1, v1) . t2(k2, v2)   composed: (u, x) when (u, y) is a pair of the base
  relation R, a t1 row has k1 = y and v1 = x (and so on through each hop); 1 to 6 hops; each hop's
  key and value are different columns (a row with NULL in either is no step), the key has the type of the previous value, and the
  value, the key or the pair (key, value) is the primary key or unique in the hop table: down to the
  rows a value names, up a foreign key to the row it refers to, e.g. from a floor to its building,
  floors(id, building_id), or through a membership table keyed by the pair, e.g. the users who share
  a building with a user, relation co_staff = staff_of . building_staff(building_id, user_id).  E.g. the
  rooms of the floors of the buildings a user works in: relation in_room = staff_of . floors(building_id, id) . rooms(floor_id, id)
- A hop t(k, c[]) over a text[] column c steps to each element of it (no unique pair needed), e.g. the
  rooms tagged with a tag a user's building lists: relation tagged = staff_of . buildings(id, room_tags[]) . rooms(tag, id).
  R(@c, _) and a negated R(@c, 'x') cannot end at such a hop.
- relation C = R . up H [. t1(k1, v1) ...]   the groups of R and every group above them in hierarchy H
  (R's value is a group id of H), then the hops: what is granted to a unit reaches the members of the
  units below it.  E.g. relation wing_access = staff_of_wing . up wings . wing_keys(wing_id, id)
- A composed relation is used as C(@c, v) in policies, goals, must_allow and tenant_isolation only:
  not in inclusion rules, invariants, hierarchies or monotone_in.

## Rules: one per line inside `rules { }`, `ID kind name on table: body requirement 'REQ'`
- R1 policy name on t: role command mode using p check p
  command select|insert|update|delete|all, mode permissive|restrictive.  Permissive policies of a
  command are OR-ed, restrictive ones AND-ed on top (PostgreSQL semantics).  insert has only check
  (new rows it may write); select and delete only using (rows it may touch); update may have both.
- R2 check name on t: p                      every stored row satisfies p (p may be UNKNOWN)
- R3 inclusion name on t: (a, b) in R on_delete restrict   (a, b) of every row is a pair of R (NULLs
  pass); the referenced pair cannot be deleted.  `on_delete cascade` instead deletes the rows that
  refer to it ("a product's variants go with it"); only on a table no relation reads, and every
  role that deletes the referenced row must be able to delete those rows itself.  `on_delete set_null`
  keeps them and sets a (nullable) first column NULL ("a delivery whose rider is deleted is
  unassigned"); the role must be able to make that edit itself.  Append `deferred` when its foreign key closes a
  cycle (R's table refers back to t, as a membership refers to its organization): it is then
  checked at commit, so both rows can be written in one transaction.  R may have a condition
  ("an organization's owner is one of its members with role 'owner'": (owner_id, id) in owners_of on_delete
  restrict deferred, owners_of = members(user_id, org_id) where role = 'owner'); then it is always
  `on_delete restrict deferred`, and demoting or removing the referenced row is refused
- R4 transition name on t: p over old.c and new.c          every update satisfies p
- R5 cardinality name on t: col -> parent max N            at most N rows per value of col (parent
  is the table col refers to).  `min N` instead (or as well): no transaction removes or changes the
  rows of a parent so that fewer than N are left, unless it deletes the parent too ("a squad always
  keeps a captain"; a new parent may start with none); `where p` counts only the rows p is TRUE of
  (p reads the row's own columns and constants), e.g. `squad_id -> squads min 1 where role = 'captain'`;
  p may also exempt the groups a set names: `squad_id -> squads max 10 where not big_squads(squad_id)`
  with `relation big_squads = squads(id) where tier = 'big'`.
- R6 column_rule name on t: role read|write c1, c2         the role may read or write only these
  columns of the table (without a column rule the role's policies cover all columns)
- R7 column_rule name on t: role write c1, c2 when p       when p holds of the row being edited (p
  as in a policy: columns, @context, relations; unlike a policy it may negate a relation, since a
  trigger checks it), an edit by the role changes only these columns; for
  users of one role who differ by row ("a rider edits only the status of a delivery assigned to
  them": ... when rider_of(@uid, rider_id)).  The role's other edits, and the server's, are not limited
  A column rule is per role, not per row: a column some users may see only on some rows (their own
  salary) is its own table, one row per parent row, with its own policies; there is no masking construct.
A role has a privilege on a table only through its policies; a command with no policy is denied.
One implicit privilege: a role whose policy uses a relation R (R(...) / in_group) can thereby read
the key and value columns of R's table (the membership lookup runs as the user), and nothing else.

## Properties: one per line inside `properties { }`, `ID template ...: ... description 'English'`
- P1 tenant_isolation t: col in R(@c) for select, insert      every row the role can touch has col in R(@c)
- P2 column_immutable t: col                                  no admitted update changes the column
- P3 monotone_in: R                                           removing a pair from R never grants access
- P4 write_subset_read t                                      whatever a role can insert or update it can also read
- P5 least_privilege: role t[select, insert]; role t2[select]  no role has more privileges than listed; at most one per spec, listing every role (a role it does not list is allowed nothing)
  (include select on the tables of the relations the role's policies will need; see the implicit
  privilege above)
- P6 invariant_preserved: R2; t: p                            every admitted change keeps the
  invariants (rule ids or table: predicate; inductive proof)
- P10 always_on_update t: p                                   every update of t by anyone, the server's
  roles that bypass the policies included, satisfies p (old.c / new.c only); only transition rules
  and checks can make it hold.  Use it for a requirement that says "whoever", "the server
  included", "nobody ever"; column_immutable and custom cover the app's roles only
- P11 changes_only t role: c1, c2 when p                    an edit by the role of a row p holds of
  (p as a column rule's when: the row being edited, @context, relations, negation allowed) changes
  only these columns ("a rider changes only the status of a delivery assigned to them"); without
  `when`, of every row.  The upper bound for a write column_rule with `when`
- P7 custom t role command old|new: p                         every row the role can <command>
  satisfies p (an upper bound on access)
- P8 role_separation t command: a | b                         no row is admitted to <command> for
  both roles (the same user under either role)
- P12 no_access r1, r2 except t1, t2[select]                the roles reach no row of any table,
  all layers together, except the listed tables (a bare table: every command) ("visitors who are
  not signed in see only the catalogue"); `except ...` is optional
- P9 must_allow t role command: p                             every valid row where p holds is
  admitted by the role's <command> (a lower bound: catches policies, transitions and column rules
  that deny too much).  The rows are assumed to satisfy the table's checks and inclusions, so p
  states what the user can do, not the integrity rules.  For update p ranges over old.c / new.c (a
  bare c is the new image); state the whole change, e.g. the status goes from open to closed and
  the other columns stay the same.  A p that no valid row can meet refutes the property.
""".strip()

GRAMMAR = """
rules      := 'rules' '{' rule* '}'          properties := 'properties' '{' property* '}'
relations  := 'relations' '{' relation* '}'
relation   := 'relation' NAME '=' TABLE '(' KEY ',' VALUE ')' ['where' pred]
            | 'relation' NAME '=' RELATION ['.' 'up' HIERARCHY] ('.' TABLE '(' KEY ',' VALUE ')')*
              (composed: 1 to 6 hops, or the way up a hierarchy and up to 6 hops)
rule       := ID KIND [NAME] 'on' TABLE ':' body ['requirement' STRING]
body       := ROLE COMMAND MODE ['using' pred] ['check' pred]      (policy)
            | pred                                                 (check, transition)
            | '(' COL ',' COL ')' 'in' RELATION 'on_delete' ('restrict' | 'cascade' | 'set_null') ['deferred']   (inclusion)
            | COL '->' TABLE ['max' INT] ['min' INT] ['where' pred]   (cardinality, max or min or both)
            | ROLE ('read' | 'write') COL (',' COL)* ['when' pred]  (column_rule; when: write only)
property   := ID TEMPLATE ... ['description' STRING]              (forms as listed above)
term       := column | old.column | new.column | @context | 'text' | 123 | true | false
atom       := term op term | term in (const, ...) | term is null | relation(key, value)
            | in_group(h, key, value) | now_between(from | -, until | -) | opaque(name) | true | false
pred       := atom | not pred | pred and pred | pred or pred   (not > and > or; parentheses group)
STRING     := '...' with '' for a quote;  # comments run to the end of the line
""".strip()

EXAMPLE_1 = """mls 0.1
comment 'Projects of organisations: members read and edit the boards of their organisations.'

identity supabase { uid: auth.uid uuid }
roles authenticated

table boards owned {
  id int not null,
  org_id int not null,
  name text,
  archived bool not null;
  primary_key (id)
}

table org_members owned {
  user_id uuid not null,
  org_id int not null;
  primary_key (user_id, org_id)
}

relation member_of = org_members(user_id, org_id)

rules {
  R1 policy member_read on boards: authenticated select permissive using member_of(@uid, org_id) requirement 'REQ-1'
  R2 policy member_insert on boards: authenticated insert permissive check member_of(@uid, org_id) and archived = false requirement 'REQ-2'
  R3 policy member_update on boards: authenticated update permissive using member_of(@uid, org_id) check member_of(@uid, org_id) requirement 'REQ-2'
  R4 transition org_immutable on boards: new.org_id = old.org_id requirement 'REQ-3'
  R5 check has_name on boards: not name is null requirement 'REQ-4'
}

properties {
  P1 tenant_isolation boards: org_id in member_of(@uid) for select, insert, update description 'a user only touches boards of organisations they belong to'
  P2 column_immutable boards: org_id description 'a board never changes organisation'
  P3 monotone_in: member_of description 'leaving an organisation never grants access'
  P4 write_subset_read boards description 'whatever a user writes, they can read back'
  P5 least_privilege: authenticated boards[select, insert, update]; authenticated org_members[select] description 'users touch boards and look up their memberships, nothing else'
  P6 must_allow boards authenticated select: member_of(@uid, org_id) description 'a member reads every board of their organisations'
  P7 must_allow boards authenticated insert: member_of(@uid, org_id) and archived = false description 'a member creates an unarchived board in their organisation'
}
"""

EXAMPLE_2 = """mls 0.1
comment 'Squads form a tree; a user sees the chores of their squads and of the squads below; a squad holds at most 100 chores.'

identity session_setting { uid: app.uid uuid }
roles app_user

table squads owned {
  id int not null,
  parent_id int,
  depth int not null;
  primary_key (id)
}

table squad_members owned {
  user_id uuid not null,
  squad_id int not null;
  primary_key (user_id, squad_id)
}

table chores owned {
  id int not null,
  squad_id int not null,
  title text;
  primary_key (id)
}

relation squad_of = squad_members(user_id, squad_id)

hierarchy squad_tree = squads id id parent parent_id depth depth max_depth 4 members squad_of

rules {
  R1 policy subtree_read on chores: app_user select permissive using in_group(squad_tree, @uid, squad_id) requirement 'REQ-1'
  R2 policy member_insert on chores: app_user insert permissive check squad_of(@uid, squad_id) requirement 'REQ-2'
  R3 cardinality chores_per_squad on chores: squad_id -> squads max 100 requirement 'REQ-3'
}

properties {
  P1 custom chores app_user select old: in_group(squad_tree, @uid, squad_id) description 'a user reads only chores of their squads and of the squads below them'
  P2 monotone_in: squad_of description 'leaving a squad never grants access'
  P3 invariant_preserved: R3 description 'a squad never holds more than 100 chores'
  P4 must_allow chores app_user insert: squad_of(@uid, squad_id) description 'a member adds a chore to their squad'
  P5 least_privilege: app_user chores[select, insert]; app_user squad_members[select]; app_user squads[select] description 'users touch chores and look up the squad tree, nothing else'
}
"""

EXAMPLE_3 = """mls 0.1
comment 'Invoices: a clerk handles their own invoices while they are open, an auditor reads every invoice in its validity window; a paid invoice is final.'

identity pg_roles { user: current_user text }
roles clerk, auditor

table invoices owned {
  id int not null,
  owner text not null,
  status text not null,
  total int not null,
  valid_from timestamp,
  valid_until timestamp;
  primary_key (id)
}

rules {
  R1 policy clerk_own on invoices: clerk all permissive using owner = @user check owner = @user requirement 'REQ-1'
  R2 policy auditor_window on invoices: auditor select permissive using now_between(valid_from, valid_until) requirement 'REQ-2'
  R3 check status_known on invoices: status in ('draft', 'sent', 'paid') requirement 'REQ-3'
  R4 check total_not_negative on invoices: total >= 0 requirement 'REQ-3'
  R5 transition paid_is_final on invoices: not old.status = 'paid' or new.status = 'paid' requirement 'REQ-4'
  R6 column_rule clerk_edits on invoices: clerk write status, total requirement 'REQ-5'
}

properties {
  P1 column_immutable invoices: owner description 'an invoice never changes owner'
  P2 custom invoices clerk select old: owner = @user description 'a clerk reads only their own invoices'
  P3 role_separation invoices update: clerk | auditor description 'nobody updates an invoice as both clerk and auditor'
  P4 invariant_preserved: R3; R4 description 'the status stays known and the total non-negative'
  P5 must_allow invoices clerk select: owner = @user description 'a clerk reads every invoice of theirs'
  P6 must_allow invoices clerk update: old.owner = @user and new.owner = @user and old.status = 'draft' and new.status = 'sent' and new.total = old.total and new.id = old.id and new.valid_from = old.valid_from and new.valid_until = old.valid_until description 'a clerk sends their draft invoice'
}
"""

EXAMPLES = (EXAMPLE_1, EXAMPLE_2, EXAMPLE_3)


def terse_output_reference() -> str:
    """The output contract of a terse pass: the grammar and the three examples."""
    return "\n\n".join(["# Output syntax (MLS terse)\n" + GRAMMAR,
                        "# Three complete examples (schema and the two sections together)"]
                       + [f"```mls\n{e.rstrip()}\n```" for e in EXAMPLES])
