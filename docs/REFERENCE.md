# MLS reference

The spec language, construct by construct, then the command-line interface.  `docs/GUIDE.md` is
the narrative introduction; `docs/SEMANTICS.md` is the formal meaning the prover, the evaluator
and the compiler agree on.  Where this reference and SEMANTICS differ, SEMANTICS wins.

Contents

1. [The spec file](#1-the-spec-file)
2. [Identifiers, types and values](#2-identifiers-types-and-values)
3. [`identity`](#3-identity)
4. [`roles`](#4-roles)
5. [`tables`](#5-tables)
6. [`relations`](#6-relations)
7. [`hierarchies`](#7-hierarchies)
8. [`opaques`](#8-opaques)
9. [Terms](#9-terms)
10. [Predicates](#10-predicates)
11. [Rules](#11-rules)
12. [Properties](#12-properties)
13. [Renderings: English and terse](#13-renderings-english-and-terse)
14. [Generated objects](#14-generated-objects)
15. [Command-line interface](#15-command-line-interface)
16. [Environment variables](#16-environment-variables)
17. [Errors](#17-errors)

## 1. The spec file

A spec is one JSON object (a `.mls.json` or `.json` file) or the same spec in the terse syntax
(a `.mls` file, §13); every command reads either, by extension, and `mls fmt` converts between
them.  The JSON is the canonical serialization: its keys, in order of appearance, are below,
and the JSON Schema is `mls schema`.

| Key | Required | Value |
|---|---|---|
| `$comment` | no | free text; an author's note, ignored by every command and never shown to the LLM |
| `mls_version` | yes | the string `"0.1"` |
| `identity` | yes | §3 |
| `roles` | yes | non-empty list of role names, §4 |
| `enums` | no | map of Postgres enum type name to its labels, in order (below) |
| `tables` | yes | map of table name to table, §5 |
| `relations` | no | map of relation name to relation, §6 |
| `hierarchies` | no | map of hierarchy name to hierarchy, §7 |
| `opaques` | no | map of opaque name to opaque block, §8 |
| `rules` | no | list of rules, §11 |
| `properties` | no | list of properties, §12 |

Unknown keys are errors everywhere (the model is strict).  There are no silent defaults in the
schema part: every column states its type and nullability, every policy its mode.  The only
defaults are `custom.which` (`"new"`), the `check` of an `update` or `all` policy (defaults to
its `using`, as in Postgres) and the optional lists.

## 2. Identifiers, types and values

**Identifiers.**  Table, column and role names are the catalog's names, exactly: they match
`[A-Za-z_][A-Za-z0-9_]*` (a role name may also have hyphens, `[A-Za-z_][A-Za-z0-9_-]*`, as in
`"my-api-a"`), at most 63 characters, and are case-sensitive, so `userId` and `userid` are two
columns.  MLS emits every one double-quoted, so a mixed-case name such as Prisma's `"userId"` or
`"TeamMember"`, or a Postgres keyword, means exactly that name; the terse syntax quotes a name
that is not a bare identifier (`roles "my-api-a"`).  A name outside the rule (a `$`, a space, a
dot, a non-ASCII letter, a hyphen in a table or column name) is refused; rename it, or leave it
out of the spec.  `mls import` leaves such a table, column or role out and says so in its notes.  MLS's own names (relation, hierarchy, opaque and context names, rule
`name`) match `[a-z_][a-z0-9_]*`: they become parts of the names of generated objects.

**Column types**

| MLS | Postgres | Comparisons | Notes |
|---|---|---|---|
| `int` | `integer` | `= <> < <= > >=` | constants −2³¹ … 2³¹−1 |
| `bigint` | `bigint` | `= <> < <= > >=` | constants −2⁶³ … 2⁶³−1; Supabase's identity key type |
| `text` | `text` | `= <>` | ordering is not in the fragment; an adopted `varchar(n)` column is `text` |
| `bool` | `boolean` | `= <>` | |
| `timestamp` | `timestamptz` | via `now_between` only | no timestamp constants in v1 |
| `date` | `date` | `= <> < <= > >=` with another `date` | no date constants |
| `time` | `time` (without time zone) | `= <> < <= > >=` with another `time` | no time constants |
| `uuid` | `uuid` | `= <> < <= > >=` (by bytes, as Postgres orders uuids) | constants are canonical UUID strings |
| `numeric` | `numeric(p, s)` | `= <> < <= > >=` with a `numeric` of the same scale, an integer or a decimal | JSON `{"type": "numeric", "precision": 10, "scale": 2}`, terse `numeric(10, 2)`; a decimal constant is a string (`{"const": "12.50"}`, terse `'12.50'`) of at most s places; an unconstrained `numeric` is not modelled; not a context value |
| `enum` | the declared enum type | `= <>`, `in` | adopted tables only; constants are the type's labels |
| `text[]` | `text[]` | `has` only | adopted tables only; an adopted `varchar[]` column is `text[]` |
| `enum[]` | an array of the declared enum type | `has` only | adopted tables only; labels are the type's |
| `citext` | `citext` (the extension's) | `= <>`, `in` with constants | adopted tables only; case-insensitive; ASCII constants |

`int` and `bigint` compare with each other, in a comparison, a membership, an inclusion and a
cardinality group: the fragment has no arithmetic, so they differ only in range.  A
context value may be declared `bigint` too (`org_id: jwt.claims.org_id bigint`), or of one of the
spec's enum types (`user_role: jwt.claims.user_role enum app_role optional`; JSON
`{"type": "enum", "enum": "app_role"}`): it compiles to the claim cast to that type, compares with
its labels and with enum columns of the same type by `=`, `<>` and `in`, and the proofs take it to be
one of the labels (Postgres raises an error on a cast of any other string; the auth service
writes the claim).  `mls import` declares a claim cast to one of the schema's enums so, optional
(a token may carry none).  On an
adopted table a `character varying(n)` column is declared `text`: Postgres compares it as text,
`mls import` reads it so, `check --dsn` and `drift` accept it; MLS creates owned tables `text`.

**Enum columns.**  A Postgres enum type the database already has is declared under `enums`,
with its labels in the type's order, and a column of an adopted table names it:

    "enums": {"MemberRole": ["OWNER", "ADMIN", "MEMBER", "VIEWER"]},
    "columns": {"role": {"type": "enum", "enum": "MemberRole", "nullable": false}}

In the terse syntax, `enum MemberRole ('OWNER', 'ADMIN', 'MEMBER', 'VIEWER')` and
`role enum MemberRole not null`.  The type name is a catalog name (case-sensitive).  An enum
column compares with constants that are labels of its type, by `=`, `<>` and `in`, and is
tested with `is_null`; a string that is not a label is an error listing them, and so is a
comparison with a column of another type, a context value or an ordering operator.  Where a
predicate compares two columns (transitions and update conditions), an enum column
compares by `=` and `<>` with another of the same type: `new.role = old.role` says the role
stays.  The proofs know that
the column holds nothing but its labels (or NULL), as Postgres guarantees: `role <> 'VIEWER'`
and `role in ('OWNER', 'ADMIN', 'MEMBER')` are the same predicate.  An enum column cannot be a
membership, inclusion, cardinality or hierarchy column, and a context value cannot be an enum.
MLS creates no types, so an owned table has no enum column: declare it `text` with a check rule
`col in ('A', 'B', ...)`.  `mls import` reads the schema's enum types and their columns;
`check --dsn` and `drift` compare the labels with the catalog's.

**Array columns.**  A column of an adopted table that holds a list of labels, such as a member's
roles in a group, is `text[]`, or `enum[]` with the enum type named as for an enum column
(`{"type": "enum[]", "enum": "app_role", "nullable": true}`; terse `roles text[]`,
`roles enum[] app_role`).  It is tested only by `has` (below): whether a constant label is among
its elements.  It compares with nothing else, it cannot be a membership, inclusion, cardinality or
hierarchy column, and a context value cannot be an array; otherwise it is a column like any other
(privileges, column rules).  MLS creates no array columns, so an owned table has none.

**Case-insensitive text.**  A `citext` column of an adopted table (the `citext` extension's type)
compares by `=`, `<>` and `in` with string constants, ignoring case as Postgres does:
`slug = 'Public'` holds for `'PUBLIC'` and `'public'`, and the proofs treat the constants of one
spelling up to case as one value.  The constants must be ASCII (Postgres folds other letters
under the database's collation, which the proofs cannot follow).  It does not compare with
another column, a context value or by an ordering operator, and it cannot be a membership,
inclusion, cardinality or hierarchy column; its keys, privileges and column rules are as for any
column.  MLS creates no `citext` column, so an owned table has none: declare it `text`.

**Fields of composite columns.**  A column of an adopted table whose type is a composite type of
the schema (as in `metadata api.metadata`, with fields `name`, `workspace`, ...) is declared by its
fields: each field of an MLS type is a column named `column.field` that names its composite type
(`{"type": "text", "nullable": true, "composite": "metadata"}`; terse `"metadata.workspace" text
composite metadata`).  Predicates read it as any column; the compiler writes `("metadata")."workspace"`.
A field is nullable (it is NULL when its composite is) and declares no default.  A `unique` key may
name fields: Postgres keys them only by a unique index on their expressions
(`create unique index ... ((("spec")."user_id"), (("spec")."workspace"))`), which the table must have;
`mls import` reads such an index (one with no `WHERE`) as a key, and `mls drift` matches the key to
it by its definition, whatever its name.  A relation's key, value and condition may be fields, so
that a relation over role assignments kept in a composite column is a relation like any other; its
lookups always go through its helper function, which reads the table without the caller's
privileges (a caller's subquery would need `SELECT` on the whole composite column, every field of
it), so it needs no visibility policy and no column grant.  Privileges and foreign keys are per
column in Postgres, so a field cannot be in a primary key, an inclusion, a hierarchy, a cardinality
group or a column rule, and a relation that reads a field cannot be an inclusion's target or a
hierarchy's members.  A role with a column rule on the table reads and writes no field.  `mls import` reads the fields of every composite
column whose type is the schema's, and leaves out (with a note) the fields of other types;
`check --dsn` looks each field up in its column's type.  MLS creates no composite type, so an owned
table has no fields.

**Defaults.**  A column of an adopted table may declare the default the database writes when an
insert leaves it out: `"default": {"const": false}`, `{"ctx": "uid"}` (a context value of the
column's type, `{"ctx": "now"}` for `now()`), or `"fresh"` for a value the database generates
(a uuid generator or a sequence).  Terse: `is_verified bool not null default false`,
`user_id uuid not null default @uid`, `id uuid not null default fresh`.  The insert proofs count on
them (§12.8); `mls import` reads them from the catalog, and `drift` reports a declared default the
database no longer has.  An owned table declares none.  `timezone('utc', now())` on a
`timestamptz` column is not read as `now()`: Postgres turns that UTC wall-clock time back into an
instant with the session's time zone, so it is `now()` only for a session in UTC; the import note
gives the fix, `set default now()`.

**Constants** (`{"const": v}`): a JSON integer, string or boolean.  An integer constant must be
within the range of the type it is compared with (`constant 2147483648 is out of range for int`,
fix: declare the column bigint).  A string compared with a
`uuid` column must be a UUID literal.  There are no NULL constants; use `is_null`.  There are no
timestamp constants.

**Context values** are always set unless declared `optional`, or unset or optional for some
roles (§3).  Column values may be NULL when
the column is nullable.

## 3. `identity`

    "identity": {
      "adapter": "supabase" | "pg_roles" | "session_setting" | "trusted_function",
      "context": { "<name>": {"source": "<source>", "type": "<column type>", "array": true?, "md5": "<hex>"?, "optional": true?,
                   "optional_for": ["<role>", ...]?, "unset_for": ["<role>", ...]?}, ... },
      "open": ["<role>", ...]?
    }

A context value is a per-session value the policies may read as `{"ctx": "<name>"}`.  The
adapter maps each source to SQL and declares the trust assumption the proof report states.

| Adapter | Source | SQL | Type | Assumption |
|---|---|---|---|---|
| `supabase` | `auth.uid` | `(select auth.uid())` | must be `uuid` | clients reach the database only through Supabase's API layer, which verifies the JWT before setting `request.jwt.claims` |
| `supabase` | `jwt.claims.<claim>` | `(select (auth.jwt() ->> '<claim>')::<type>)` | any | same |
| `supabase` | `jwt.claims.<object>.<claim>` | `(select (auth.jwt() -> '<object>' ->> '<claim>')::<type>)`: a nested claim, such as `app_metadata.role`; each step a name (letters, digits, `_`) | any | same; `mls import` declares it optional, since a token whose object lacks the claim gives NULL |
| `pg_roles` | `current_user` | `(select current_user::text)` | must be `text` | none |
| `session_setting` | `app.<name>` | `(select nullif(current_setting('app.<name>', true), '')::<type>)` | any | clients cannot execute `SET` on `app.*`; the setting is established by a trusted path (a pooler, a `SET LOCAL` inside a `SECURITY DEFINER` entry point, or the application's connection layer) that no untrusted client reaches |
| `trusted_function` | `<schema>.<function>`, with `md5` | `(select <schema>.<function>())` | any | the functions return the current user's values, established by a trusted path that no untrusted client can change |

`now` is a built-in context value in every adapter (the transaction start time, compiled as
`(select now())`) and may not be declared.  The adapter cannot be changed by `mls migrate`.
With `session_setting` a missing or empty setting is NULL: every comparison with it is UNKNOWN
and the row is denied (the English says "no context set: denied"); with `trusted_function` the
same holds when the function returns NULL.  A `trusted_function` source is a function without
arguments (graphile's `app_public.current_user_id()`, which looks the user up from a session
id), and `md5` is the md5 of its body (`md5(prosrc)` in `pg_proc`; `mls import` writes it): the
proofs trust the function as it was when the spec was written.  Terse:
`identity trusted_function { uid: app_public.current_user_id uuid md5 '<hex>' }`.  The assumption of the
adapter in use is stated by `mls prove`, `mls explain` and `mls diff`.

**Lists.**  A `session_setting` or `trusted_function` value may be a list of uuid, text, int or
bigint values: `"array": true` (terse: `program_ids: app.program_ids uuid[]`), compiled as
`(select nullif(current_setting('app.program_ids', true), '')::uuid[])`.  The trusted path sets the
programs a caller may read, and a policy reads a row whose column is among them:
`{"has": [{"ctx": "program_ids"}, {"col": "program_id"}]}`, terse `program_id = any(@program_ids)`
(§5).  A constant may take the column's place: a function returning the caller's roles is a list
(`roles: public.get_user_roles text[]`), and `'admin' = any(@roles)` holds for an admin.  A list is
tested only these ways; anywhere else it is refused.  A Supabase claim is JSON, not a
Postgres array, and cannot be a list.

**Optional values.**  A context value is always set unless it is declared `"optional": true` (terse:
`uid: app_public.current_user_id uuid md5 '<hex>' optional`): a caller may then lack it, as a
visitor who is not signed in has no current user.  The proofs cover that caller too: every
comparison with the unset value is UNKNOWN, so a policy reading it denies, and a predicate may test
it with `{"is_null": {"ctx": "uid"}}`, which is refused for a value that is always set.  "Every
signed-in user reads the users" is the lower bound `not @uid is null`; "a visitor who is not signed
in reads no user" is the upper bound `not @uid is null` on what the role reads.  A column default
`@uid` writes NULL for that caller.  `mls import` declares a `trusted_function` value optional (the
function may return NULL); a `pg_roles` value is `current_user`, always set, and cannot be optional.
When one version of a spec declares a value optional and the other does not, `mls diff` compares
the callers who have it and says so.

**Per role.**  Whether a session has a value can depend on its role: a request without a user's
token reaches the database as whichever role the API is configured to use for it, and that role's
sessions have no user.  `"unset_for": ["visitor"]` (terse: `uid: auth.uid uuid unset for visitor`)
says the value is never set (NULL) in sessions of those roles; `"optional_for": ["member"]`
(`optional for member`) says it may be unset in theirs; `optional` is the same for every role, and
a role in neither list has the value.  The proofs, the diff and the differential tests read each
role's sessions so: a policy for `visitor` that compares with `@uid` admits nothing, and a property
about `visitor` reads `@uid` as NULL (a scenario shows it `not set`).  A value with either list may
be tested with `is_null`, and `mls import` keeps `IS [NOT] NULL` of it.  The database does not record
how sessions are started, so the proof report states each declaration as an assumption.  The roles
are the spec's, each listed once and in one list; `optional` and `optional_for` do not combine; a
`pg_roles` value has neither.  When a role's sessions never have a value in one version of a spec
and always have it in the other, `mls diff` reads each version for the callers it describes.

`supabase` starts the sessions of `anon` with its anon key, which has no user and carries only its
own claims (`iss`, `ref`, `role`, `iat`, `exp`).  A spec that names `anon` says, for `@uid` and
every other claim, whether `anon`'s sessions have it (`unset for anon` or `optional for anon`); one
that does not is refused.  `mls import` declares `unset for anon`, with a note naming the
assumption.

**Roles anyone can obtain.**  `"open": ["authenticated"]` (terse: `identity supabase { ... } open
authenticated`) states that anyone can obtain a session as those roles without being granted it,
as with an open sign-up.  The database does not record it, so import never writes it.  The proof
report, `mls explain` and `mls diff` state it with the identity assumptions, and `mls roles` adds
`; anyone can obtain its sessions (stated)` to the role's line.  Nothing else reads it: no proof,
lint finding or severity changes with it.  Each role is one of the spec's, listed once.

An adapter may declare its platform's roles.  `supabase` declares `anon`, `authenticated`
and `service_role`, which Supabase's default privileges grant every new table and function in
`public`.  The deploy revokes every privilege on governed tables and MLS functions from those
the spec does not use; `service_role` is the platform's trusted role (BYPASSRLS by design: the
backend key) and is kept, named among the trusted roles of every proof report, and not compared
by `mls drift`.

`supabase` also declares two platform service roles: `authenticator`, the API's login (a member
of `service_role`, so it can become it), and `supabase_auth_admin`, the auth service (it has
`CREATEROLE`).  A spec may name them in its roles and give them rules, such as their reads of a
claims table: the rules are deployed and `must_allow` properties about them prove as for any
role.  But they can act as a trusted role, so they are trusted: every proof report says so,
`tenant_isolation`, `write_subset_read`, `column_immutable`, `monotone_in` and
`least_privilege` leave them out, a `custom`, `changes_only`, `role_separation` or `no_access` property, or a
`least_privilege` allowance, that names one is an error, and the deploy never alters them
(Supabase reserves them).

## 4. `roles`

    "roles": ["authenticated", "service"]

The Postgres roles the policies are written for.  The compiler creates a role if it does not
exist (`NOLOGIN`), and in every case removes `BYPASSRLS`, `SUPERUSER`, `CREATEDB` and
`CREATEROLE` from it and revokes `SET` on `session_replication_role`.  A role that can become,
directly or through other roles (`SET ROLE` to it; on PG 15, any membership), a role with
`BYPASSRLS` or `SUPERUSER` is refused: the deploy, and a migration for the roles it keeps, stops
with the membership and the fix, `mls check --dsn` reports it first, and `mls drift`
reports it later.  The platform's service roles (§3) are neither altered nor refused.  A role
has a privilege on a table only through its policies (§11.1) and column rules (§11.6).

The compiler also creates `mls_internal` when a hierarchy, a cardinality limit or a lookup helper
(§6) needs it (§14).
It is not a role you declare or grant to.

## 5. `tables`

    "tables": {
      "docs": {
        "columns": {
          "id":        {"type": "int",  "nullable": false},
          "owner_id":  {"type": "uuid", "nullable": true}
        },
        "primary_key": ["id"],
        "unique": [["owner_id", "slug"]],
        "mode": "owned",
        "assume": [],
        "tags": []
      }
    }

| Field | Required | Meaning |
|---|---|---|
| `columns` | yes, non-empty | name to `{type, nullable}` |
| `primary_key` | no | list of NOT NULL columns; compiled as the primary key constraint `<table>_pkey` |
| `unique` | no | list of column lists; each compiled as a UNIQUE constraint `<table>_<cols>_key` |
| `mode` | no, default `owned` | `owned`, `adopted` or `observed` (below) |
| `assume` | no | hardening the compiler cannot establish on an `adopted` table, stated as assumptions (below) |
| `tags` | no | free strings with no meaning of their own; `{"tagged": "x"}` selectors (§11) match them |

There is no way to reference a table the spec does not declare.  What the compiler does with a
declared table depends on its mode:

- **`owned`** (the default): MLS creates the table.
  The compiler emits `CREATE TABLE` with exactly these columns and constraints, revokes all
  privileges from `public` and from every declared role, then enables and forces row-level
  security.  Every object on it that the spec does not produce is drift.
- **`adopted`**: the table exists already.  `columns`, `primary_key` and `unique` describe it
  (`mls import` reads them from the catalog; `mls check --dsn` verifies them; `drift` compares
  them).  The compiler creates nothing and emits what the rules need: policies, constraints,
  triggers, indexes, privileges, and `ENABLE ROW LEVEL SECURITY`.  It does not `FORCE` row-level
  security and does not touch the owner: that hardening is either in place (drift verifies it)
  or stated under `assume`.  A constraint, trigger, index or column on the table that the spec
  does not declare is `foreign` (listed by drift, not drift); a policy or privilege the spec does
  not declare is still drift.  The spec owns the table's whole policy set: the deploy drops
  every policy already on it before creating the spec's (§14), so a hand-written permissive
  policy cannot keep granting what the proofs deny.
- **`observed`**: the table is in the schema and is mentioned so that the spec can speak about
  it; nothing governs it.  No rule, relation, hierarchy, opaque block or property may name it
  (the checker refuses with the path and the fix: set the mode to `adopted`).  Drift only checks
  that it exists.  `mls import` marks a table without row-level security as observed: a policy on
  such a table means nothing, so nothing can be assumed about it.

`assume` is a list of single-key objects, allowed only on an `adopted` table:

| Assumption | Meaning | What drift reports |
|---|---|---|
| `{"owner": "<app role>"}` | the table is owned by that app role, which could alter its policies, and the role is trusted | `assumed` instead of `hardening: owned by app role`; the owner's privileges are not compared (an owner holds them all) |
| `{"rls": "not_forced"}` | row-level security is not forced; the owner bypasses the policies and is trusted | `assumed` instead of `hardening: row level security is not forced` |
| `{"bypassrls": "<app role>"}` | the role has `BYPASSRLS`, reads and writes the table unfiltered, and is trusted | `assumed` instead of `hardening: role has BYPASSRLS` (only when every governed table assumes it) |
| `{"bypass": "view <v>"}` / `{"bypass": "function <f>(<types>)"}` | a bypass path (below) reaches the table without its policies and is trusted; what an app role reaches through it is not covered by the proofs | `assumed` instead of `hardening: <path> reaches table <t> without its policies` |
| `{"delegate": "view <v> as <owner> to <roles>"}` | a view over the table that is not `security_invoker` and whose owner, an app role, the table's policies bind: the roles named use it, and so act as the owner on the table (`to public`: every role may use it); what is proved for the owner holds for them | `assumed` while the catalog shows the same view, owner and users; a note otherwise, and a note while an existing delegation is not assumed |
| `{"trigger": "<name> after <events> for each row executes <f>() [definer] [writes <tables>]"}` | a trigger on the table that the spec does not model, as `mls import` spells it: when it fires (`before`, `after` or `instead of`, its events, `for each row` or `statement`), its function, `definer` when that runs as its owner, and the spec's tables its body inserts into, updates or deletes from.  The proofs do not model what it does; every report states it, and the lint's `membership` check reads a `definer` one that writes a relation's table | `assumed` while the live trigger has the same name, timing, events, level and function (its function's body is not compared); `differs: trigger <name> on <table> is now ... (or is gone)` otherwise |
| `{"inlined": "function <f>(<types>) md5 <hex>"}` | `mls import` read the calls of this SQL helper in the table's policies as its body (see `mls import` in section 15); the helper keeps the body whose md5 is given | `assumed` while the body is unchanged; `differs: <f> has a new body since the import` (or `is gone`) otherwise |

Every assumption is repeated in the proof report, `mls explain`, `mls diff` and the compiled
script's header (the list of trusted roles grows by it).  When the catalog no longer needs an
assumption (the owner changed, RLS was forced), drift says so in a note: the fix shows up as the
assumption going away.  Refused at `check`: `assume` on an `owned` table (its hardening is
emitted and verified, so an app-role owner is an error there, not an assumption; `mls check
--dsn` reports it as such), on an `observed` table, naming a role that is not an app role of the
spec, or an `rls` value other than `not_forced` (there is no assumption under which a policy on a
table without row-level security enabled means anything), a `bypass` value that is not
`view <name>` or `function <name>(<argument types>)`, or a `delegate` value that is not
`view <name> as <owner> to <role>, ...` with an app role as the owner.

**Bypass paths**.  On an existing database the holes in row-level security are rarely
`BYPASSRLS`; they are views and functions.  `mls drift`, `mls status --dsn` and `mls import`
report, for every governed table:

- a view over the table (directly or through other views) that is not `security_invoker`, on
  which a role holds any privilege (on the view or on one of its columns), and whose owner
  bypasses the table's policies (a superuser, a `BYPASSRLS` role, or the table's owner while
  row-level security is not forced): it runs as its owner;
- a materialized view over the table on which a role holds a privilege (its rows were read
  by its owner);
- a `SECURITY DEFINER` function a role may execute, whose owner bypasses the table's
  policies (a superuser, a `BYPASSRLS` role, or the table's owner while row-level security is
  not forced) and whose body names the table outside its comments (a text match: a name in a
  string literal counts, since the function may execute that string as SQL).

The roles asked about are every role that is not trusted with the table anyway, named in the
spec or not: not a superuser, a `BYPASSRLS` role, a member of the table's owner, a predefined
`pg_*` role or MLS's internal role.  A report names the spec's roles first, then the others
(`webuser (not roles of the spec)`), or, when the path is granted to `PUBLIC`, `every other
role (it is granted to public)`.  A role reaches a view or function only with `USAGE` on its schema: a helper in a schema
the app roles cannot use (`private`) is no path, even with the default `EXECUTE` for `PUBLIC`,
unless the body of a `SECURITY DEFINER` function they do reach names it (that call runs as the
other function's owner).  A policy calling such a helper is not a path either: the policy is
the rule.  A trigger function (`returns trigger`) is never a path, since nobody can call it
outside its trigger.

The path is spelled `view <name>` or `function <name>(<argument types>)` (the types as
Postgres prints them, `function is_team_member(bigint)`), schema-qualified outside `--schema`.
Each is `hardening` with the fix (`alter view <v> set (security_invoker = true)` or revoking
the privileges of the roles it is granted to and the spec's; for a function, `revoke execute on
function <f> from public, <roles>`); on an adopted table `{"bypass": "<path>"}` assumes it
instead.  An assumed path the catalog no longer shows is a note.

**Delegations**.  A view that is not `security_invoker` and whose owner is an app role the
table's policies bind (PostgREST's layout: an `api` schema of views owned by a role `api`, the
policies written `to api`, the callers' privileges on the views only) is not a bypass path: the
policies decide what its owner, and so each of its users, reaches.  Its users act as the owner on
the table, which the spec cannot see from the policies alone.  `mls import` writes the assumption
`{"delegate": "view <v> as <owner> to <roles>"}` on the table, and every proof report then says
that what is proved for the owner holds for them; drift compares it with the catalog and notes a
change.  A view owned by a role the policies bind that is not an app role reaches nothing the
spec grants and is neither.  The trusted platform roles (`service_role` on Supabase) are not app
roles, so their privileges on a view or function are not a bypass path.

**Foreign triggers**.  The deploy grants a role on a governed table only the privileges its rules
use: the commands of its permissive policies (narrowed to columns by column rules) and the columns
its memberships read.  A trigger the spec does not declare whose function is not `SECURITY DEFINER` runs its
statements with the privileges of the role that fired it, so a statement the spec allows fails
with `permission denied` when the trigger reads or writes a governed table the role holds no
privilege on: an `after update` trigger that copies rows into a history table, say, which the role
may only read.  The proofs never see such a trigger.  Drift reports it as `hardening`: `trigger
<name> on <t> runs <f>() as the caller, and it inserts into table <u>: <role> fires it (on update)
but has no insert privilege on <u> under the spec, ... (fix: ...)`.  There are two fixes: `alter
function <f>() security definer`, so that the trigger runs as its owner, or a policy for the role
and that command on `<u>` that admits no row (`check false`, `using false`), which keeps the
privilege without granting a row.  The body is scanned for `insert into`, `update`, `delete from`,
`from` and `join` naming a governed table; an `update` or `delete` with a `where` also reads.

## 6. `relations`

    "relations": {
      "member_of": {"table": "memberships", "key": "user_id", "value": "tenant_id"}
    }

A relation names the `(key, value)` projection of a table, for use in `member`, `inclusion`,
`tenant_isolation` and `monotone_in`.  `key` and `value` must be different columns of the table,
nullable or not: a row with NULL in either is no pair (a courier row whose `user_id` is not set
yet belongs to nobody), as the subquery `key = <the user>` never matches it.  The table must hold
each pair at most once: the pair, or one of its two columns,
is the primary key or a declared unique constraint.  A relation with a condition needs this only
among the rows the condition admits, so the columns its condition fixes to a constant count with the
pair: with `user_roles` unique on `(profile_id, salon_id, role_name)`, a user holding several roles in
one salon, `user_roles(profile_id, salon_id) where role_name = 'admin'` is a relation, and "admin or
manager" is the `or` of two of them.  Such a relation is not an inclusion target (no key of the table
lies within the pair).  The second case is the owner of a parent
row, `"owns": {"table": "projects", "key": "owner_id", "value": "id"}` with `id` the primary
key: `member(owns, key=@uid, value=project_id)` on `tasks` reads "the user owns the task's
project".  An inclusion rule into a relation is a composite foreign key, which references a key
on exactly the pair.  When the table declares none, but the pair is unique through one of its
columns, the compiler adds the constraint itself, `mls_key_<table>_<key>_<value>`: since a key of
the table lies within the pair, no data can violate it, and it changes nothing a row may do.
`mls import` recognizes it and leaves it out of the spec, since the compiler adds it again.  On an
observed table MLS adds nothing, so there the inclusion needs the table's own unique constraint.  When the key column is of an enum type, the key is one of its labels:
`"open": {"table": "sessions", "key": "status", "value": "id"}` read with key `'IN_PROGRESS'`
is the sessions in that state.

A base relation may keep only some of its table's rows: `"where": <predicate>` (terse: `relation
org_admin = organization_members(userId, workspaceId) where role in ('OWNER', 'ADMIN')`).  The
pair `(k, v)` is in it when a row with that key and value exists and the predicate is TRUE for
it; a predicate that is UNKNOWN (a NULL column) leaves the row out, as a SQL `WHERE` does.  The
predicate reads the relation table's own columns and constants (comparisons, `in`, `is null`,
`and`, `or`, `not`) and may say when, with `now_between` over the table's timestamp columns
(`relation admin_unlocked = admin_sessions(user_id) where now_between(-, expires_at)`: a grant
that lapses when its row expires); no context value, membership, group or opaque block, since a
relation does not depend on who asks.  Such a relation may be the base of a composed relation and
is used like any other in policies, goals, `must_allow`, `tenant_isolation` and `monotone_in`, and
it may be the target of an inclusion rule (section 11.3, checked by triggers at commit) unless its
predicate reads the current time, which would take a pair out with no write to refuse; for the
same reason a cardinality condition cannot read such a set.  A hop's `where` cannot use
`now_between`.  It cannot
be a hierarchy's members or appear in an invariant (an update of the row's other columns changes it).  The
membership subquery is `select value from t where key = k and (<predicate>)`.

Reading a relation in a policy has an implicit cost: because RLS is forced on the
relation's table too, the compiler emits a permissive SELECT policy `key = <context>` on it for
every role whose policies use the relation with that key, plus `GRANT SELECT (key, value)`.  For a
relation with a condition the policy is `key = <context> and (<condition>)`, a policy of its own,
and the grant adds the condition's columns.  A
restrictive policy the spec puts on the relation table must keep those rows visible; the
compiler proves this (the relation-visibility obligation) and refuses otherwise.

A membership reads its relation's tables under their SELECT policies.  When those lead back to the
table the policy is on, Postgres applies that table's policies inside themselves and refuses every
statement that reads it with "infinite recursion detected in policy" (FINDINGS; every compiled
policy contains a subquery, the context value `(select ...)`).  That is the case for a policy on a
relation's own table reading the relation (members see every membership of their teams), for a
composed relation with a hop through the table, for a composed relation whose hop visibility
policies lead back to a hop table (one that reads a table twice: the users who share a team read
`team_members` through `team_members`), and for policies on several tables that read each
other (members read their organizations through `organization_members`, and the owner manages
the members through a relation over `organizations`), for any command, `using` or `check`, one
role at a time.  The compiler compiles exactly those lookups to a call of a helper,
`v = any((select mls_lookup_<R>(<k>))::<type>[])`: a `SECURITY DEFINER` function owned by
`mls_internal` (§14) that returns the relation's values for the key, read without the caller's
policies, once per statement.  Such a lookup needs no visibility policy and no grant on the
relation's tables, and it means what any membership means: the relation's stored rows, the
proofs' reading.  In a cycle of several lookups, those on the relation's own table go through a
helper first, then, in order of table and relation name, each lookup that still closes a cycle;
the other lookups keep their subqueries.

A lookup keyed by a constant (`product_active('active', product_id)`: is this product active?)
goes through a helper too, whatever the cycles: its visibility policy would be `key = <constant>`,
granting every row with that key to whoever asks, so a signed-out shopper checking that a product
is active could list the active products of every shop.  The helper answers the question and
grants no row.

**Relations without a key** are sets: the rows of a table that meet a condition, by the table's
own key.  `"shared_collections": {"table": "collections", "value": "id", "where": {"cmp": [{"col":
"sharing"}, "<>", {"const": "private"}]}}` (terse: `relation shared_collections = collections(id)
where sharing <> 'private'`) is the collections that are not private, and a membership in it names
the value only: `{"member": {"relation": "shared_collections", "value": {"col": "collection_id"}}}`
(terse: `shared_collections(collection_id)`) on `collection_files` reads "the file's collection is
not private".  The value must be the primary key or a single-column unique column, so that each
value is one row's; NULL in it, or a condition that is UNKNOWN, leaves the row out.  Without a
condition the set is every row's key.  A set may be the base of a composed relation (the files of
the collections that are not private, `shared_collections . collection_files(collection_id,
file_id)`), whose memberships name no key either.  The value may also be a context value: with
`relation sales_managers = sales_managers(uid)` over a table of one column, `sales_managers(@uid)`
reads "the user is a sales manager".  A set has no key, so its lookup always goes through a helper,
as a constant key's does, and takes no argument: `v = any((select mls_lookup_<R>())::<type>[])`.  A visibility policy would grant every row the
condition keeps to every role that reads it, while the helper grants none.  A set cannot be the
target of an inclusion rule (a foreign key references a pair), a hierarchy's members or a
`tenant_isolation` property's relation (both are per key), and an invariant cannot read one.

**Composed relations** (SEMANTICS §3.4) follow a base relation through up to six tables:

    "relations": {
      "member_of": {"table": "team_members", "key": "user_id", "value": "team_id"},
      "in_project": {"of": "member_of", "through": [{"table": "projects", "key": "team_id", "value": "id"}]},
      "in_task": {"of": "member_of", "through": [{"table": "projects", "key": "team_id", "value": "id"},
                                                 {"table": "tasks", "key": "project_id", "value": "id"}]}
    }

`(k, v) ∈ in_task` when `(k, t) ∈ member_of`, a `projects` row has `team_id = t` and `id = p`, and a
`tasks` row has `project_id = p` and `id = v`. `of` is a base relation (not composed); at most six
hops; each hop's `key` and `value` are different columns, nullable or not (a row with NULL in
either is no step, as for a base relation; a field of a composite column is a hop column like
any other), the `key` has the type of the
previous level's value, and the `value`, the `key` or the pair is the table's primary key or
unique: down to the rows a value names (`projects(team_id, id)`), up a foreign key to the row it
refers to (`projects(id, organization_id)`: the members of a project reach its organization), or
through a membership table keyed by the pair (`team_members(team_id, user_id)`: the users who share
a team, `relation teammate = member_of . team_members(team_id, user_id)`). A hop whose pair may
occur in many rows is refused at `$.relations.R.through[i].value`; the fix is a key or unique
constraint within the pair.  A hop may keep only some of its table's rows, as a base relation may:
`"where": <predicate>` on the hop (terse: `relation live_task = member_of . projects(team_id, id)
where archived = false . tasks(project_id, id)`, the `where` after the hop it belongs to).  A row is
a step when its key and value are set and the predicate is TRUE for it; the predicate reads the hop
table's own columns and constants, as a base relation's.  The subquery at that level is `select
value from T where key = any(array(..)) and (<predicate>)`, the hop's visibility policy conjoins
it, and the grant adds its columns.  A hop may step to each element of a `text[]` column:
`"elements": true` on the hop (terse `c[]`: `relation team_role = member_of .
team_grants(team_id, roles[]) . roles(name, id)`, the roles named in a team's grant row).  Its
pair need not be unique; a NULL array has no elements and a NULL element is no step.  The level
is `select unnest(c) from T where key = any(array(..))`.  A chain may end at such a hop
(`team_role_name(@uid, 'admin')`), but `R(k, _)` and a negated constant cannot end at one: a NULL
element would count as a value, or make the test UNKNOWN.  A chain may go up a hierarchy (§7) right after its base
relation: `"up": H` (terse `relation unit_scope = org_member . up org_tree`, before any hop), from
the base relation's groups to those groups and every group above them in `H`, within its depth
bound.  `group_member . up org` holds `(u, g)` for every group `g` at or above one of `u`'s; with
hops after it (`group_member . up org . group_grants(group_id, id) where perm = 'read'`), the
grants made to any of those groups.  It may have no hops; the base relation's value has the type of
`H`'s id; such a chain is always read through its lookup helper (`mls_lookup_<R>`), which walks up
with a recursive query.  Import never declares a hierarchy, so a policy reading one stays opaque
until the spec declares it. A chain whose hop visibility policies would read their own table (a
table twice in the chain, as `teammate` reads `team_members`) is read through a lookup helper, as
in the recursion rule above. A composed relation is used with
`member` like any relation, in policies, goals, `must_allow` and `tenant_isolation`; it is refused
in an invariant, as an inclusion rule's relation, as a hierarchy's `members`, in an opaque block's
`relations` and in `monotone_in`. The implicit relation policy above applies to every hop table: a
permissive SELECT policy `mls_rel_<R>_h<i>_<role>_<n>` (the hop key in the previous level's values;
`<R>` is the shortest composed relation through the hop, so relations sharing a prefix share it),
`GRANT SELECT (key, value)`, and the relation-visibility obligation.

## 7. `hierarchies`

    "hierarchies": {
      "org": {"table": "groups", "id": "id", "parent": "parent_id", "depth": "depth",
              "max_depth": 3, "members": "group_member"}
    }

A hierarchy is a forest over `table`, for use in `in_group`.

| Field | Constraint |
|---|---|
| `table` | a declared table |
| `id` | its single-column primary key |
| `parent` | a nullable column of the same type as `id` (NULL for roots) |
| `depth` | an `int` NOT NULL column that the compiler maintains; the app never writes it |
| `max_depth` | integer 1–16: the bound the proofs unroll to |
| `members` | a relation whose `value` has the type of `id`: who is in which group |

`id`, `parent` and `depth` must be three different columns.  Compiled objects (SEMANTICS §3.1):
a foreign key from `parent` to `id`; `CHECK (0 <= depth <= max_depth)`; a `BEFORE INSERT OR
UPDATE` trigger `mls_h_<name>_depth` that sets `depth` from the parent; an implicit transition
rule `mls_h_<name>_parent_immutable` (a group is never reparented); a foreign key from the
members relation's `value` to `id`; and a `SECURITY DEFINER` function `mls_reach_<name>(key)`
returning the ids reachable downward from the key's groups, which `in_group` policies call once
per statement.  The hierarchy's table and the members table get an `mls_internal_<table>`
policy for the helper's role.

## 8. `opaques`

    "opaques": {
      "low_or_cleared": {"table": "docs", "columns": ["level"], "context": ["clearance"],
                         "relations": [], "sql": "level < 1 or {ctx:clearance} >= 3"}
    }

An opaque block is raw SQL with a declared signature, used as the predicate `{"opaque": name}`.

| Field | Meaning |
|---|---|
| `table` | the table whose rows the SQL is evaluated against; the block may be used only in predicates of that table.  Left out, the block is for each table a rule reading it is on (typically a selector rule): the same SQL, its columns that table's, which every such table must have (else an error where the rule reads it); the prover keeps one predicate per table.  Terse `opaque gate on each (team_id) ...` |
| `columns` | the columns it reads, by bare name |
| `context` | the context values it reads, written `{ctx:<name>}` in the SQL |
| `relations` | relations it reads (state-dependent); affects which changes the diff treats as relevant |
| `sql` | a boolean SQL expression; non-empty |
| `means` | optional: what the SQL computes, as a predicate (below) |

The prover models an opaque block as an uninterpreted predicate over its declared inputs.  A
proof that needs the block is reported as `conditional on opaque blocks: <names>` and the
report's assumptions list the block with its SQL.  "Needs" is checked: the proved
obligation is solved again with every occurrence of the block an independent unknown; if it
still holds, it holds whatever the block's SQL does (even if the SQL reads more than its
signature), and the block is not listed.  So a property proved by a restrictive policy, or by
the other permissive policies, is not conditional on a permissive block next to them; a property
whose goal reads the same block a policy reads is.  `mls lint` findings and `mls status` follow
the same rule (the policy-set findings).  A property that could hold only by
constraining the block is REFUTED.  Opaque blocks are excluded from the performance guarantees
and from the lint; the differential test executes their SQL.

**A declared meaning.**  `"means"` states what the block computes, as a predicate of the language
on the block's table (on each of its tables, for a block `on each`), reading only the block's own
columns, context values and base relations, without `in_group`, `now_between`, old/new references or
another block.  Terse: after the SQL, `... sql $$ is_member(team_id) $$ means member_of(@uid,
team_id)`.  The prover then uses the meaning for the block, in both truth values (the SQL's NULL
must be the meaning's UNKNOWN), so proofs and refutations about the block's tables become what
they would be with the meaning written in its place; the compiled policies still run the SQL.
The meaning is an assumption: a proof that needs it is still conditional on the block, the report
states it next to the SQL (`assumed to mean: ...`), and `mls explain` shows it.  A refutation whose
counterexample needs such a block is `conditional`, not `opaque`.  `mls test --meanings --dsn DSN`
compares the meaning with the SQL where the SQL's functions exist (below).

## 9. Terms

| Term | Meaning | Allowed in |
|---|---|---|
| `{"col": "c"}` | column `c` of the row | every predicate kind except transitions |
| `{"ctx": "n"}` | context value `n` | policies, goals, `must_allow` conditions |
| `{"const": v}` | a constant (§2) | everywhere |
| `{"old": "c"}` | column `c` of the row before an update | transitions, `must_allow` conditions for update |
| `{"new": "c"}` | column `c` of the row after an update | transitions, `must_allow` conditions for update |
| `{"char_length": t}` | the number of characters of `t`, a text column term (`col`, `old`, `new`); NULL when `t` is NULL (terse `char_length(c)`) | where `t` is; in a policy, on the left of a comparison |
| `{"lower": t}` | `t`, a text column term, in lower case; NULL when `t` is NULL (terse `lower(c)`); compared by `=`, `<>` or `in` with lower-case ASCII constants only (`lower(role) in ('admin', 'super admin')`) | where `t` is; in a policy, on the left of a comparison |

In a `must_allow` condition for `update`, a bare `{"col": "c"}` means `{"new": "c"}`.

## 10. Predicates

A predicate is a single-key JSON object.  Every predicate has a value in {TRUE, FALSE, UNKNOWN}
with SQL semantics; the SMT encoding is a pair of booleans and the compiled targets are
normalized so that a row is admitted exactly when the predicate is TRUE (SEMANTICS §1, §4).

### 10.1 Forms

**`{"cmp": [term, op, term]}`**, `op` in `= <> < <= > >=`.  UNKNOWN if either operand is NULL.
The left operand is a column (or an old/new image column, or the `char_length` of one); the right is a
context value or a constant, or in transitions and update conditions another image column.  Outside
policies (checks, invariants, relation conditions) both operands may be columns of the row:
`user1_id < user2_id`.  The operand types
must agree and the operator must be allowed on the type (§2).  Two constants are rejected.

**`{"in": [term, [const, ...]]}`**: `term` equals one of the constants.  Sugar: the checker
expands it to `{"or": [{"cmp": [term, "=", c1]}, ...]}` (a single constant becomes the bare
comparison) before anything else reads the spec, so it is allowed exactly where a `=`
comparison of `term` with each constant is, has that disjunction's meaning (UNKNOWN if `term`
is NULL) and renders as it in `explain` and `--terse`.  The list must be non-empty.  Compiled as
`term in (c1, c2, ...)`, one index condition; a hand-written `or` of the same shape
compiles the same way.

**`{"member": {"relation": R, "key": k, "value": v}}`**: `(k, v)` is a stored pair of relation
`R`.  `k` is a context value (or, in invariants and goals, a column); `v` is a column of the
relation's value type, nullable or not.  UNKNOWN if `v` is NULL, so a policy denies the row and
a CHECK passes it: a row with no tenant is nobody's.  Compiled as `v = any(array(select value from <table> where key = <k>))`; over a
composed relation, one nested `= any(array(select ...))` per hop, innermost the base relation.
When `k` is a context value or a constant, `v` may be a constant: a fact about the caller alone,
the same for every row (`role_grants(@user_role, 'channels.delete')`: the caller's role holds that
permission).  An enum key or value column takes a label, or a context value of its enum type.

**`{"member": {"relation": R, "key": k}}`**, terse `R(k, _)`: the key has some value in `R`, at
least one stored pair `(k, v)`.  A fact about the caller alone, the same for every row: `k` is a
context value or a constant, and the atom is refused in invariants.  TRUE or FALSE, never UNKNOWN
(a NULL key has no pair).  The relation's last value column must be NOT NULL.  Compiled as
`cardinality(array(select value from <table> where key = <k>)) > 0`, over a composed relation the
same nesting as above; through a lookup helper, `cardinality((select mls_lookup_<R>(<k>))::t[]) > 0`.
`reads_endpoints(@uid, _)` reads "the current user has some reads_endpoints".

**`{"in_group": {"hierarchy": H, "key": k, "value": v}}`**: the group `v` is one of the key's
groups in `H` or lies below one, within `max_depth`.  `k` is a context value, `v` a column of
the hierarchy's id type.  UNKNOWN if `v` is NULL.  Compiled as
`v = any((select mls_reach_H(<k>))::<type>[])`.

**`{"now_between": {"from": t | null, "until": t | null}}`**: `from <= now < until`.  Both
bounds are timestamp columns; a missing bound is open; a NULL bound is open.  Two-valued.  At
least one bound must be given.

**`{"is_null": term}`**: two-valued; applies to a column or to an optional context value (§3).

**`{"has": [array column, {"const": label}]}`**, terse `'owner' = any(roles)`: the array has an
element equal to the label, SQL `'owner' = any(roles)`.  TRUE when an element is the label;
UNKNOWN when the array is NULL, or has a NULL element and none is the label; FALSE otherwise (an
empty array too).  The column may be `col`, `old.col` or `new.col`, so it works in policies,
checks, a relation's `where` (`relation owner_of = members(user_id, group_id) where 'owner' =
any(roles)`) and transitions.  The label is a text constant, one of the type's labels for an
`enum[]` column.  `not ('owner' = any(roles))` is SQL's `'owner' <> all(roles)`, UNKNOWN in the
same cases.

**`{"has": [{"ctx": list}, column]}`**, terse `program_id = any(@program_ids)`: the column's value is
one of the elements of a list context value (§3), SQL `program_id = any(<list>)`.  TRUE when an
element equals it; FALSE when the list is empty, or the value is set and no element equals it and
none is NULL; UNKNOWN when the list is unset, the value is NULL and the list is not empty, or an
element is NULL and none equals it.  The column has the list's element type (`int` and `bigint` mix)
and may be `col`, `old.col` or `new.col`, in policies and column guards (a check reads no context).
A constant of the element type may take the column's place, `{"has": [{"ctx": "roles"}, {"const":
"admin"}]}`, terse `'admin' = any(@roles)`, with the same meaning (a constant is never NULL).  An
overlap with a list of constants (`roles && array['operator', 'admin']`) is the `or` of one test per
constant.

**`{"and": [p, ...]}`, `{"or": [p, ...]}`, `{"not": p}`**: SQL three-valued connectives.  Lists
are non-empty.

**`{"lit": true | false}`**: a constant predicate.

**`{"opaque": name}`**: the named opaque block (§8); only in predicates of the block's table.

### 10.2 Where each form is allowed

The checker enforces a scope per predicate kind.  "ctx" is a context term anywhere in the
predicate; "col key" means the membership key may be a column instead of a context value.

| Predicate kind | `col` | `ctx` | `old`/`new` | `member` | col key | `in_group` | `now_between` | `opaque` | opaque with context |
|---|---|---|---|---|---|---|---|---|---|
| policy `using` / `check` | yes | yes | no | yes¹ | `check` only² | yes¹ | yes | yes | yes |
| `check` rule | yes | no | no | no | – | no | no | yes | no |
| `transition` rule | no | no | yes | no | – | no | no | no | no |
| `column_rule.when` | yes | yes | no | yes | no | yes | yes | no | no |
| `always_on_update` predicate | no | no | yes | no | – | no | no | no | no |
| `changes_only.when` | yes | yes | no | yes | no | yes | yes | no | no |
| invariant (`invariant_preserved` inline) | yes | no | no | yes | yes | no | no | no | no |
| `custom.goal` | yes | yes | no | yes | yes | yes | yes | yes | yes |
| `must_allow.when` | yes | yes | update only | yes | yes | yes | yes | yes | yes |

¹ Not under a `not` in `using` when its value is a column (a negated membership of a column is an
anti-join the planner cannot drive from an index); use an opaque block if you need one.  A `check`
tests the one row written, so it may negate one: `check user_id = @uid and not authored(@uid,
post_id)` (anyone reports a post but their own).  A negated membership that reads no column of the
row is allowed anywhere: `not suspended(@uid, _)` (the caller has no value) or `not
restricted(@uid, 'comments')` (the caller does not have that one).  A negated constant's or
column's relation value column must be NOT NULL.

² A `using` drives the scan of a read, update or delete, so its membership keys are context values
or constants (an index on the relation's key serves the subquery once per statement).  A `check`
tests the one row written, so it may key a membership by one of its columns:
`check collab_id is null or collab_assignment(collab_id, assignment_id)` (a pilot names a
collaboration of its own project).  Any key may come up, so such a lookup goes through the
relation's definer helper, `mls_lookup_<R>(collab_id)`, as a constant key's does, and grants the
caller no row of the relation.  A hierarchy's `in_group` keeps a context or constant key in both.

A `check` rule cannot mention membership; that is what `inclusion` is for (and it compiles to
a foreign key, which a CHECK cannot express soundly).

## 11. Rules

Every rule has `id` (unique across rules), `kind`, `name` (an identifier, unique per table; it
names the compiled object), `table` or `applies_to` (below), and optionally `requirement`
(free text).

**Selectors**.  `"applies_to"` in place of `"table"` makes one rule apply to every
governed table a selector matches:

    {"id": "R1", "kind": "policy", "name": "member_read",
     "applies_to": {"has_column": ["tenant_id", "int"]},
     "role": "authenticated", "command": "select", "mode": "permissive", "using": ...}

| Selector | Matches a table that |
|---|---|
| `{"has_column": ["c"]}` / `["c", "type"]` | has column `c` (of that type) |
| `{"named": ["t", ...]}` | is one of the names |
| `{"tagged": "tag"}` | lists the tag under `tags` (§5) |
| `{"all": true}` | is any governed table |
| `{"and": [...]}`, `{"or": [...]}` | matches all / any of the selectors |

`mls check` expands the rule, before anything else, into one rule per matching `owned` or
`adopted` table in declaration order, with id `<id>.<table>` (`R1.docs`, `R1.files`), the same
`name` (where it says `{table}`, that table's name: `{table}_team_read` gives each table its own
policy name, `docs_team_read`), `"table"` set and `"from": "R1"`; an `invariant_preserved` reference to `R1` becomes
one reference per expansion.  Everything downstream, the solver, the compiler, `diff`,
`migrate`, `drift`, the English and terse renderings, sees only the concrete rules, so a
selector rule and its hand-written expansion (the same ids, with `from`) are the same spec:
`mls explain --terse` prints them byte-identically and `mls diff` reports changes per concrete
rule.  A selector that matches no governed table is an error at `check`, `rule 'R1' applies to
no table (has column tenant_id)`, at `$.rules[i].applies_to` (a silent empty expansion is how
a renamed column disables a tenant policy); the message names an `observed` table that would
have matched.  Late binding: a table added to the spec (by hand or by re-running `mls import`)
with the selected column is covered the next time `check` runs.  Errors inside an expanded rule
report under the selector rule's path.

### 11.1 `policy`

    {"id": "R1", "kind": "policy", "name": "member_read", "table": "docs",
     "role": "authenticated", "command": "select", "mode": "permissive",
     "using": p, "check": p}

| Field | Values |
|---|---|
| `role` | a declared role |
| `command` | `select`, `insert`, `update`, `delete`, `all` |
| `mode` | `permissive` or `restrictive` |
| `using` | rows the command may touch (existing rows); required for select, update, delete, all; not allowed for insert |
| `check` | rows the command may write (new rows); required for insert; not allowed for select and delete; for update and all defaults to `using` |

Meaning (SEMANTICS §5): for a table, role and command, a row is admitted iff some permissive
policy is TRUE on it and every restrictive policy is TRUE on it.  No permissive policy for a
command means the command is denied (and not granted).  An update targets rows where its
`using` is TRUE and, when the statement reads columns, the select `using` too; it errors unless
its `check` is TRUE on the new row (and the select `using`, when the statement reads columns).

Compiles to `CREATE POLICY <name> ON <table> AS <mode> FOR <command> TO <role> USING (...)
[WITH CHECK (...)]`, a `GRANT <command>` on the table for each permissive policy (`all` grants
all four), the implicit relation policies and grants of §6, and the indexes of §14.

### 11.2 `check`

    {"id": "R6", "kind": "check", "name": "level_range", "table": "docs", "predicate": p}

Every stored row satisfies `p`, where UNKNOWN does *not* satisfy: compiled as
`ALTER TABLE ... ADD CONSTRAINT <name> CHECK ((p) IS TRUE)`.  The constraint is created
validated; the proofs assume every stored row satisfies every check.

### 11.3 `inclusion`

    {"id": "R7", "kind": "inclusion", "name": "owner_in_tenant", "table": "docs",
     "columns": ["owner_id", "tenant_id"], "relation": "member_of", "on_delete": "restrict"}

Every row whose two columns are both non-NULL has `(columns[0], columns[1])` as a stored pair
of the relation (predicate `is_null(c1) ∨ is_null(c2) ∨ member(R, c1, c2)`), and such a pair
cannot be changed while a row refers to it.  The two columns must differ and match the
relation's key and value types.  `on_delete` says what deleting a referenced pair does:
`restrict` refuses it while a row refers to it; `cascade` deletes the rows that refer to it in
the same statement; `set_null` sets the first column of the rows that refer to it to NULL and
keeps them (a delivery whose rider is deleted stays, with no rider, in its shop), so that column
must be nullable.  Compiles to a composite foreign key `MATCH SIMPLE ON UPDATE RESTRICT ON
DELETE RESTRICT` (or `CASCADE`, or `SET NULL (<first column>)`) and an index on the two columns.

A cascade deletes the referring rows as the table's owner, past their own policies, so the
compiler proves that it deletes nothing the deleter could not delete directly: for every role
that can delete a row of the relation's table, every row that refers to it must pass that
role's delete policies on the inclusion's table.  If not, compiling fails with `inclusion '<name>'
deletes the rows of '<table>' that refer to a deleted '<parent>' row, but role '<role>' can
delete …`; the fix is a delete policy covering those rows, a narrower delete on the parent, or
`restrict`.  `set_null` is an update of the referring rows, also as the owner: no policy or
column rule applies, but the checks and transition rules do.  The compiler proves that they
allow it (`… a check or transition rule on '<table>' refuses that change, so such a delete would
fail`), and that every role that can delete the referenced row could make that edit itself, with
its update policies, column privileges and column rules (`… is one it could not make that change
to itself …`).  The proofs see these rows only as gone or nulled, so the checker refuses
`cascade` and `set_null` on a table that a relation reads, that a hierarchy is on, or that a
cardinality rule counts or is grouped by (`on_delete cascade deletes rows of '<table>' along with
the referenced row, and relation '<R>' reads it, …`).

On an existing database, `mls check --dsn` and `mls preflight` refuse an inclusion next to one
of the table's own foreign keys, on columns among the inclusion's and onto the same table, whose
delete action clashes with it: `restrict` beside `CASCADE`, `SET NULL` or `SET DEFAULT`,
`cascade` beside `RESTRICT`, `SET NULL` or `SET DEFAULT`, and `set_null` beside `RESTRICT`,
`CASCADE` or `SET DEFAULT` (`NO ACTION` is checked at the end of the statement, so it never
clashes).  A delete of a parent row fires both keys, and whether it is
refused or deletes the referring rows would depend on which fires first.  The fix names the
`on_delete` that keeps the existing key's behaviour, or the key to change or drop.

`"deferred": true` (terse: `... on_delete restrict deferred`) compiles the foreign key
`DEFERRABLE INITIALLY DEFERRED`: a row may be written before the pair it refers to, within one
transaction, and the key is checked when the transaction commits.  Removing a referenced pair
is still refused, or its referring rows deleted, at once (Postgres never defers `RESTRICT` or
`CASCADE`).  The proofs do not assume a
deferred inclusion: a policy, check or trigger runs while the pair may still be missing.

An inclusion that closes a cycle of foreign keys checked after each statement is refused: for
example `orgs(owner_id, id)` into the members relation while `members.org_id` refers to
`orgs.id`.  A row of either table would need the other's row to exist already, so two inserts
fail in either order.  The error names the tables and keys of the cycle; the fix is to mark the
inclusion deferred.  `mls check` sees the cycles among the spec's own inclusions and the
hierarchy and cardinality keys; `mls check --dsn` and `mls preflight` also see the database's
own foreign keys between the spec's tables (a key declared `DEFERRABLE` does not count).  A key
onto its own table is not a cycle.

The relation may have a condition: "an organization's owner is one of its members with role
`owner`" is `orgs(owner_id, id)` into `owners_of = members(user_id, org_id) where role = 'owner'`.  A
foreign key references every row of its table, so this inclusion compiles to two constraint
triggers instead, both `DEFERRABLE INITIALLY DEFERRED` and run as `mls_internal`.  It must be
`"on_delete": "restrict"` and `"deferred": true` (terse: `on_delete restrict deferred`); the
checker says so otherwise.  As for a foreign key, the pair must be unique in the relation's
table, and that table cannot be observed (the second trigger is on it).

- On the inclusion's table, after an insert or an update of the two columns, a row with both
  columns set needs a row of the relation's table with that pair on which the condition is TRUE.
  That row is read `FOR SHARE`, the lock a foreign key takes, so a transaction that is changing it
  makes this one wait and then read what it committed.
- On the relation's table, after an update or a delete, a row that held the pair with its
  condition TRUE and no longer does (deleted, its pair changed, its condition FALSE or UNKNOWN) is
  refused while a row of the inclusion's table names the pair.  Demoting the owner is refused.

Both checks run when the transaction commits and read the rows as they are then: a project and
its lead's row may be written in either order, a role changed and changed back passes, and a row
written and deleted again in the transaction is not checked.  A violation raises
`foreign_key_violation`.  The triggers never read the rows already there when they are created,
so `mls preflight` counts the rows that break a new or changed inclusion of this kind.  The
proofs do not assume it, as for any deferred inclusion, and it is refused in an invariant.

### 11.4 `transition`

    {"id": "R9", "kind": "transition", "name": "tenant_immutable", "table": "docs",
     "predicate": {"cmp": [{"new": "tenant_id"}, "=", {"old": "tenant_id"}]}}

Every update of a row satisfies `p` over the old and new images (TRUE required).  Compiles to
a `BEFORE UPDATE ... FOR EACH ROW` trigger `<name>` calling `mls_tr_<table>_<name>()`, which
raises `check_violation` with the message `MLS transition <name> on <table> violated` unless
`(p) IS TRUE`.  A transition guards every update, by every role, including the owner's.

### 11.5 `cardinality`

    {"id": "R5", "kind": "cardinality", "name": "files_per_tenant", "table": "files",
     "group": "tenant_id", "parent": "tenants", "max": 5}

At most `max` rows of `table` share each non-NULL value of `group`.  `parent` is a different
table with a single-column primary key of `group`'s type; `group` gets a foreign key to it.
Compiles to a `BEFORE INSERT OR UPDATE OF <group>` trigger `<name>` calling the `SECURITY
DEFINER` function `mls_card_<table>_<name>()` owned by `mls_internal`: it returns at once for a
NULL group or an update that keeps the group, otherwise locks the parent row `FOR UPDATE`,
counts, and raises `check_violation` if the count would exceed `max`.  Correct under READ
COMMITTED (stated in the proof report); the parent table gets an `mls_internal_<parent>` policy
`FOR ALL`.

    R5 cardinality files_per_tenant on files: tenant_id -> tenants max 5
    C1 cardinality keep_an_owner on org_members: org_id -> orgs min 1 where role = 'owner'

`max` and `min` are each optional, and a rule has at least one (`min` at most `max`).  `where`
counts only the rows it is TRUE of; it reads the row's own columns and constants, and the group
among a set (a relation without a key, §6), which exempts the groups the set names:

    relation pro_users = profiles(id) where plan = 'pro'
    Q1 cardinality group_quota on groups: organizer_id -> profiles max 1
      where status in ('draft', 'active') and not pro_users(organizer_id)

A user on the free plan organizes at most one draft or active group; a 'pro' user is not limited.
The set is read when a row is written, so the limit holds for the writes that add a row to a
count; a later change of the set's tables (a user leaving the 'pro' plan) can leave more.  Such a
rule is therefore no invariant: `invariant_preserved` refuses it, and the proofs do not use it.
With `where`, the `max` trigger fires on every update, since a changed column can bring a row into
the count.

`min` keeps at least that many counted rows per parent row, against the transactions that remove
or change them: a transaction that deletes a counted row, moves it to another group or makes
`where` no longer TRUE of it fails if its parent row is left with fewer than `min`, unless the
transaction deletes that parent row too.  A new parent row may start with fewer, until rows are
added and then removed.  So deleting a shop is one transaction that deletes its memberships and
the shop.  Compiles to a constraint trigger `<name>_min`, `AFTER DELETE OR UPDATE ... DEFERRABLE
INITIALLY DEFERRED`, calling the `SECURITY DEFINER` function `mls_card_<table>_<name>_min()`:
at commit it locks the parent row `FOR UPDATE` and raises `check_violation` (`MLS cardinality
<name> on <table>: fewer than <min> rows for <group> = …`) when fewer remain.  Since a new parent
may start below it, a minimum is no invariant: `invariant_preserved` refuses a rule with only a
`min`, and for a rule with both it proves the `max`.  The proofs do not use a minimum, and
`must_allow` does not see counts either way: a statement it promises can still be refused by a
count.

### 11.6 `column_rule`

    {"id": "C1", "kind": "column_rule", "table": "docs", "role": "authenticated",
     "columns": ["id", "tenant_id", "level"], "access": "read"}

The role may `read` (SELECT) or `write` (INSERT and UPDATE) only the listed columns of the
table.  At most one rule per role, table and access.  Without a read rule the role's select
policies cover every column; without a write rule, its insert and update policies do.
Compiles to column-list grants (`GRANT SELECT (cols)`, `GRANT INSERT (cols)`, `GRANT UPDATE
(cols)`) in place of the table-level grant.  `name` is optional for this kind.

Column rules are per role, not per row.  A column whose visibility depends on the row is
modelled as its own table with its own policies.

**A write rule with a condition** limits edits row by row instead, for users of one role who
differ by row (a rider of this delivery, and the staff, are all `authenticated`):

    {"id": "C2", "kind": "column_rule", "name": "rider_edits", "table": "deliveries",
     "role": "authenticated", "access": "write", "columns": ["status", "proof_media_id"],
     "when": {"member": {"relation": "rider_of", "key": {"ctx": "uid"}, "value": {"col": "rider_id"}}}}

Terse: `C2 column_rule rider_edits on deliveries: authenticated write status, proof_media_id when
rider_of(@uid, rider_id)`.  When the condition is TRUE of the row being edited (its old image), an
update by the role changes no column outside the list; an UNKNOWN or FALSE condition limits
nothing.  The condition is in policy scope without the index shape (§10.2): columns, context
values, memberships, and a membership may be negated (`not staff_of(@uid, org_id)`).  It is a guard, not a grant: the role keeps the columns its policies and its
other column rules give it, and the role needs `name`.  Compiles to a `BEFORE UPDATE ... FOR EACH
ROW WHEN (current_user = '<role>')` trigger `0_mls_cg_<name>` calling `mls_cg_<table>_<name>()`, which
raises `insufficient_privilege` (`MLS column rule <name> on <table> violated`) when the condition
is true and the row, as jsonb without the listed columns (and a hierarchy's depth), changed; so a
column the spec does not declare is held too.  The trigger reads memberships as the caller, under
the relation table's policies, as a policy does (the relation-visibility check applies).  The
trusted roles that bypass the policies are not limited.

Postgres fires a table's `BEFORE` row triggers in byte order of their names, and the `0` makes
the guard fire before any trigger whose name starts with a letter or `_`.  That matters for a
trigger of the table's own that rewrites the row, such as one that stamps `updated_at`: firing
after the guard, it changes the row once the caller's edit has been checked; firing before, the
guard would see a column the caller did not change and refuse the edit.  `mls check --dsn` and
`mls preflight` refuse a guard when one of its table's own `BEFORE UPDATE` row triggers still
sorts before it (`column rule '<name>' is checked by trigger '0_mls_cg_<name>' on '<table>', and
the table's own trigger '<trigger>' fires before it …`; fix: rename that trigger or drop it).

## 12. Properties

Every property has `id` (unique across properties) and an optional `description`, the
plain-English sentence a reviewer approves.  `mls prove` expands each property into named
obligations and reports each as PROVED, REFUTED (with a counterexample scenario) or UNKNOWN
(solver timeout).  A property's verdict is REFUTED if any obligation is, else UNKNOWN if any
is, else PROVED; a PROVED property whose proof depends on an opaque block is marked
`conditional on`.  `"baseline": true` (terse: `baseline` before `description`) marks a property
recorded from the rules as they stood, which `mls suggest` writes: it is proved like any other and
refutes a later change, but it is true by construction, so the report counts it apart (`3 proved (2
of them baselines, ...)`, `### S1 (no_access, baseline): PROVED`), the English begins *(Baseline,
recorded from today's rules.)*, and `mls status` does not count it as a proof about a table.

Each REFUTED obligation has a level, as the lint's findings do: `unconditional` when every case it
speaks of is a counterexample (`select on docs as anon` where a policy is `using true`; a refuted
grant or a property no row can meet is unconditional too), `opaque` when it is proved once no opaque
block may return true, so its counterexample needs a block to admit what its SQL may well refuse,
and `conditional` otherwise (some rows, by their own data).  The report lists a property's refuted
obligations first, by level, labelled when there are several (`- REFUTED (unconditional): ...`),
with a line counting them per level; by default it shows every unconditional one (up to fifty) and up
to five in all, then `- and 1194 more refuted (2 conditional, 1192 opaque; mls prove --all lists
them)`.  A table assumption several tables share is one line, its tables a count and the first five,
and a kind of assumption with more than five lines shows five and counts the rest; the adopted and
observed tables are a count and the first five (`--all` names every one).  The opaque blocks relied
on are named among the assumptions, and their SQL is a section after the properties, so the
properties come first on a large spec.

When verdicts rest on opaque blocks, the report opens with `## What depends on opaque blocks`: one
line per helper function the blocks' SQL calls (a block that calls none is its own line; the calls
the identity adapter compiles a context value to, such as `auth.uid()`, are no helper), with the
tables of those blocks, the refutations of level `opaque` that need them to return true, and the
proved properties conditional on them, most refutations first (five lines; `--all` lists every
one): `- helper is_member(), called by opaque blocks on 300 tables, a, b, c, d, e and 295 more: 1194
refutations need it to return true`.  The JSON report has the same as `opaque_costs`, a list of
`{helpers, blocks, tables, refuted, properties}`.

Assumptions shared by every obligation: stored rows satisfy every check, inclusion (except a
deferred one) and hierarchy invariant; context values are not NULL; the identity adapter's assumption.

### 12.1 `tenant_isolation`

    {"id": "P1", "template": "tenant_isolation", "table": "docs", "column": "tenant_id",
     "relation": "member_of", "key": {"ctx": "uid"}, "commands": ["select", "insert", "update"]}

For each listed command: every row the role can `<command>` (the new image for insert and
update) has `(key, column)` in the relation.  One obligation per command and role.

`tenant_isolation` and `column_immutable` (§12.2) may take `"applies_to"` (a selector, as a rule's)
in place of `"table"`: the property then holds of every governed table the selector matches, and
`mls check` makes it one property per table, with id `<id>.<table>` (`P1.docs`) and `"from"`
naming it, each proved or refuted on its own:

    {"id": "P1", "template": "tenant_isolation", "applies_to": {"has_column": ["tenant_id"]},
     "column": "tenant_id", "relation": "member_of", "key": {"ctx": "uid"}, "commands": ["select"]}

Terse: `P1 tenant_isolation applies_to has_column(tenant_id): tenant_id in member_of(@uid) for
select`.  A selector that matches no table is an error at `$.properties[i].applies_to`; an error in
one table's property (a matched table without the column) is reported at the selector property's
path.  `mls explain` states the selector and its tables once, then the property as on the first
table.

### 12.2 `column_immutable`

    {"id": "P2", "template": "column_immutable", "table": "docs", "column": "tenant_id"}

No admitted update changes the column: for every role with an update policy,
`new.column = old.column` (NULL-aware: NULL stays NULL).  A role that may not write the column
(a column rule that leaves it out) cannot change it.  Trusted roles are not covered; for a column
nobody may change, `always_on_update` with `new.column = old.column` (§12.10; for a nullable column
`(old.column is null and new.column is null) or new.column = old.column`).

### 12.3 `monotone_in`

    {"id": "P3", "template": "monotone_in", "relation": "member_of"}

Removing a pair from the relation never admits a row that was not admitted: for every policy
predicate that reads the relation, admitted with fewer facts implies admitted with more.  One
obligation per policy predicate (using and check separately).

### 12.4 `write_subset_read`

    {"id": "P5", "template": "write_subset_read", "table": "docs"}

For every role: every row it can insert, and the new image of every row it can update, is a
row it can select.

### 12.5 `least_privilege`

    {"id": "P6", "template": "least_privilege",
     "allowed": {"authenticated": {"docs": ["select", "insert", "update"], "memberships": ["select"]}}}

The privileges the compiler derives (from policies, column rules and the implicit relation
grants of §6) are within the declared allowance.  Not a solver obligation: a comparison of
grant sets.  A role or table absent from `allowed` is allowed nothing, so a spec has at most
one `least_privilege` property, listing every role; the checker refuses a second one.

### 12.6 `invariant_preserved`

    {"id": "P4", "template": "invariant_preserved",
     "invariants": [{"rule": "R6"}, {"rule": "R7"}, {"table": "salaries", "predicate": p}]}

Inductive: for every table the invariants mention (including the tables of referenced
relations) and every statement kind on it, if the invariants hold before the statement and the
statement is admitted by the *integrity* guards (checks, foreign keys, transitions; policies
are not trusted because trusted roles bypass them), the invariants hold after.  An invariant is
a `check` or `inclusion` rule by id, or an inline `{table, predicate}` in invariant scope
(§10.2).  Deletes and updates on a relation's table are modelled with the RESTRICT guard of the
foreign key.

### 12.7 `custom`

    {"id": "P1", "template": "custom", "table": "files", "role": "authenticated",
     "command": "select", "which": "new", "goal": p}

An upper bound: every row the role can `<command>` satisfies `goal` (TRUE).  `which` selects the
image for update: `old` (the rows the update may target, its `using`) or `new` (the rows it may
write, its `check`); the default is `new`.  Goal scope is §10.2.

### 12.8 `must_allow`

    {"id": "P7", "template": "must_allow", "table": "docs", "role": "authenticated",
     "command": "select", "when": p}

A lower bound: every row that satisfies `when` and is valid (satisfies the table's checks
and inclusions) is admitted by the role's `<command>`, where "admitted" means the effective
policies and, for update, the transition rules and the column privileges too.  Two obligations:
a witness (`some row meets the condition`, reported with an example; a condition no valid row
meets refutes the property) and the bound (`every row meeting the condition is admitted`).  For
update, `when` ranges over `old` and `new` and should state the whole change.  The written row
is assumed valid, so `when` states what the user can do, not the integrity rules.  For insert,
a write column rule that leaves out a column of the table means the row takes that column's
default: the condition then ranges over the rows the declared defaults give (`user_id uuid not
null default @uid`: a user who writes only `email` still adds their own address), and a column
left out with no declared default refutes the bound, since what Postgres writes there is not known.  A guard (a column rule with `when`) applies to updates only and
leaves inserts alone.

### 12.9 `role_separation`

    {"id": "S1", "template": "role_separation", "table": "approvals",
     "roles": ["requester", "approver"], "command": "update"}

No row is admitted to `<command>` for both roles: the English form of the `custom`
property it already was.  One obligation, `<command>: no row is admitted to both a and b`:
the stored-row constraints and both roles' effective policies (for update, the targeted and the
written row, with the transition rules) are unsatisfiable together.  Both roles are evaluated
with the same context values, so it states that no user acting under either role reaches the
same row.  A counterexample is a row (and user) both roles may touch.  Two different declared
roles are required.

### 12.10 `always_on_update`

    {"id": "P8", "template": "always_on_update", "table": "sessions",
     "predicate": {"or": [{"cmp": [{"old": "status"}, "<>", {"const": "completed"}]},
                          {"cmp": [{"new": "status"}, "=", {"const": "completed"}]}]}}

Terse: `P8 always_on_update sessions: old.status <> 'completed' or new.status = 'completed'`.
Every update of a row of the table, by any writer, satisfies the predicate (TRUE): the app's
roles and the trusted roles that bypass the policies alike.  The predicate is in transition
scope (§10.2).  One obligation: the checks and inclusions on the old and the new row and the
transition rules imply it; the policies and column privileges are not assumed, since trusted
roles bypass them.  It is the two-state counterpart of `invariant_preserved`, and the property
for a requirement that says "whoever", "the server included" or "ever": a refutation means no
transition rule or check enforces it.  `column_immutable` is the same promise for the
policy-bound roles only.

### 12.11 `changes_only`

    {"id": "P9", "template": "changes_only", "table": "deliveries", "role": "authenticated",
     "columns": ["status", "delivered_at"],
     "when": {"member": {"relation": "rider_of", "key": {"ctx": "uid"}, "value": {"col": "rider_id"}}}}

Terse: `P9 changes_only deliveries authenticated: status, delivered_at when rider_of(@uid, rider_id)`.
An update by the role of a row whose condition is TRUE (of the row being edited) changes no
column outside the list; without `when`, of every row.  The condition has the scope of a write
column rule's `when` (§11.6, §10.2): columns of the row being edited, context values and
memberships, which may be negated.  One obligation: everything that binds the role's update (its
policies, the checks and inclusions on both rows, the transition rules, its column privileges
and its column guards) implies that every other column keeps its value (NULL stays NULL).  A
hierarchy's depth column counts as listed, since its own trigger recomputes it.  It is the upper
bound a column guard enforces: "a rider changes only the status of a delivery assigned to them".

### 12.12 `no_access`

    {"id": "N1", "template": "no_access", "roles": ["anon"],
     "except": {"products": ["select"], "events": ["insert"]}}

Terse: `N1 no_access anon except products[select], events[insert]` (a table without a list: every
command).  The roles reach no row of any governed table, all layers together (the policies, and
for a write the constraints on the written row, the transition rules and the column privileges,
as in `must_allow`), except the commands `except` lists per table.  Each role is evaluated with
its own context availability, so a role whose sessions never have `@uid` is not admitted by a
policy that reads it.  One obligation per role, table and command not excepted on which the role
has a permissive policy, `<command> on <table> as <role>: no row is admitted`, whose
counterexample is a row (and session) the role reaches; the table commands no permissive policy
opens are counted in one obligation that needs no solver.  `least_privilege` bounds the grants;
this bounds the rows, so a default grant with a `true` policy breaks this one.  The roles must
be declared and not a platform's service roles, and a role a table assumes bypasses its
policies (an `owner` or `bypassrls` assumption) must have that table excepted for every command.
`mls suggest` writes one for each role whose sessions never have a context value, excepting what
it reaches today, as a baseline (§12).

## 13. Renderings: English and terse

`mls explain` prints every rule, property and (in reports) scenario as an English sentence
(`src/mls/english.py`).  This is the approval artifact: it is what a product owner reads.
A selector rule (§11) is printed once, *applies to every governed table that has column
tenant_id: docs, files*, with its expansion as an indented list of concrete rules.  A composed
relation (§6) gets a sentence of its own under *Relations read through other tables*: *a user's
in_task are the id of every tasks row whose project_id is the id of a projects row whose team_id
is among that user's member_of*.  A relation the spec never looks up by the current user (only
by a constant or a column) reads by its key instead: *products (status → id): for each status,
product_in_state are the id of every products row with that status*.  A context value reads as *the current user* when the adapter
names it as the user (`auth.uid`, `current_user`, or on `session_setting` and `trusted_function`
the one context value the policies use as a membership key, or the only context value), and as
*the user's <name>* otherwise.

The terse syntax is the second concrete syntax of
the same model: `mls explain --terse` prints the whole spec in it (`src/mls/terse.py:render`),
the `before`/`after` lines of `mls diff` and the `spec_terse` field of LLM transcripts use its
predicate and rule forms, and the parser (`src/mls/spec/syntax.py`) reads `.mls` files back,
with a source span per node (the JSON stays the canonical serialization).  The round trip
`parse(render(spec)) == spec` holds for every example and every eval case and is tested; a
one-element `and`/`or` is the one shape it cannot keep (it reads back as its element).  The
grammar:

    spec       := 'mls' VERSION [comment] identity roles enum* table* relation* hierarchy* opaque*
                  'rules' '{' rule* '}' 'properties' '{' property* '}'
    comment    := 'comment' STRING                               (the spec's $comment)
    identity   := 'identity' ADAPTER '{' [ctx (';' ctx)*] '}' ['open' NAME (',' NAME)*]    ctx := NAME ':' SOURCE TYPE ['[]'] [ENUM] ['md5' STRING] ['optional' ['for' NAME (',' NAME)*]] ['unset' 'for' NAME (',' NAME)*]
    roles      := 'roles' NAME (',' NAME)*
    table      := 'table' NAME MODE '{' [column (',' column)* [';']] [option (';' option)*] '}'
    enum       := 'enum' NAME '(' STRING (',' STRING)* ')'        (a Postgres enum type and its labels, in order)
    column     := NAME TYPE ['(' precision ',' scale ')'] ['composite' NAME] ['not null'] ['default' (term | 'fresh')]  (a bare column is nullable; TYPE 'enum' NAME
                                                                   for an enum, 'text[]' or 'enum[]' NAME for an array; a field of a
                                                                   composite column is named "c.f" and names its composite type)
    option     := 'primary_key' '(' names ')' | 'unique' '(' names ')' | 'tags' '(' names ')'
                | 'assume' '(' STRING (',' STRING)* ')'           ('owner r' | 'bypassrls r' | 'rls not_forced' | 'bypass view v' | 'bypass function f(t)' | 'inlined function f(t) md5 h'
                                                                   | 'delegate view v as r to r1, r2')
    relation   := 'relation' NAME '=' TABLE '(' KEY ',' VALUE ')' ['where' pred]
                | 'relation' NAME '=' BASE ('.' TABLE '(' KEY ',' VALUE ')')+   (composed)
    hierarchy  := 'hierarchy' NAME '=' TABLE 'id' COL 'parent' COL 'depth' COL 'max_depth' INT 'members' REL
    opaque     := 'opaque' NAME 'on' (TABLE | 'each') '(' [input (',' input)*] ')' 'relations' '(' [names] ')' 'sql' DOLLAR
    input      := COL | '@' CTX                                   DOLLAR := $$ sql $$ | $tag$ sql $tag$
    rule       := ID KIND [NAME] ('on' TABLE | 'applies_to' selector) ['from' ID] ':' body ['requirement' STRING]
    selector   := has_column(COL [TYPE]) | named(T, ...) | tagged(TAG) | all | and(sel, ...) | or(sel, ...)
    property   := ID TEMPLATE [table role command which]: ... ['description' STRING]
    term       := column | old.column | new.column | char_length(column) | lower(column) | @context | 'text' | 123 | true | false
    atom       := term op term | term in (const, ...) | term is null | relation(key, value) | relation(key, _) | relation(value)
                | 'label' = any(column) | column = any(@context) | 'label' = any(@context)
                | in_group(h, key, value) | now_between(from | -, until | -) | opaque(name) | true | false
    pred       := atom | not pred | pred and pred | pred or pred   (not > and > or; a nested same-
                                                                   connective group keeps its parens)
    least_privilege body := grant (';' grant)* | '[]'   grant := ROLE TABLE '[' [commands] ']' | ROLE '[]'

`# comments` run to the end of the line.  Keywords are reserved (the section, clause, kind,
template, command, mode and predicate words; `terse.RESERVED`): a name spelled like one, or
that is not an identifier, is written `"quoted"`; `'strings'` double their quotes; the SQL of
an opaque block is dollar-quoted as in Postgres, with a tag (`$mls$`) when it contains `$$`.
Every item is one line, except a table, whose columns and options are one per line, so a diff
shows one changed rule or column as one changed line.  A nested group of the same connective
keeps its parentheses (`a and (b and c)`), so the text reads back as the tree it was.  The
parser accepts the sections in any order (`identity`, `roles`, `rules` and `properties` at
most once each) and any whitespace; the formatter writes them in the order above.  A rule's
`applies_to` is shown on the selector rule (or property); after `mls check` expands it, each expansion shows its table and `from`.  An
`in` list is shown as written before `check` and as its expansion (`level = 2 or level = 3`)
after.

    mls 0.1
    comment 'Tenant-scoped documents'

    identity supabase { uid: auth.uid uuid; clearance: jwt.claims.clearance int }
    roles authenticated

    table docs adopted {
      id int not null,
      tenant_id int not null,
      owner_id uuid;
      primary_key (id);
      unique (tenant_id, owner_id);
      tags (tenant);
      assume ('rls not_forced')
    }

    relation member_of = memberships(user_id, tenant_id)
    hierarchy org = groups id id parent parent_id depth depth max_depth 3 members group_member
    opaque gate on docs (level, @clearance) relations () sql $$ level < 1 or {ctx:clearance} >= 3 $$

    rules {
      R1 policy member_read on docs: authenticated select permissive using member_of(@uid, tenant_id) and level <= @clearance requirement 'REQ-1'
      R2 policy tenant_read applies_to has_column(tenant_id int): authenticated select permissive using member_of(@uid, tenant_id)
      R7 inclusion owner_in_tenant on docs: (owner_id, tenant_id) in member_of on_delete restrict
      R9 transition tenant_immutable on docs: new.tenant_id = old.tenant_id
      R5 cardinality files_per_tenant on files: tenant_id -> tenants max 5
      C1 column_rule on employees: hr write title, grade
    }

    properties {
      P1 tenant_isolation docs: tenant_id in member_of(@uid) for select, insert, update description 'members only'
      P6 least_privilege: authenticated docs[select, insert, update]; authenticated memberships[select]
      P7 must_allow docs authenticated select: member_of(@uid, tenant_id) and not archived is null
      S1 role_separation approvals update: requester | approver
      N1 no_access anon except products[select]
    }

A scenario (a counterexample or an example) lists the context, the row or rows, and the
relation facts, in the proof report as

    - context: uid = uuid#3, clearance = 0
    - r (docs): tenant_id = 2, owner_id = None, level = 0, archived = 2
    - member_of = {(uuid#3, 0), (uuid#3, 2)}

plus, when a composed relation is read, the hop rows the scenario depends on (`- projects(team_id,
id) = {(0, 4)}`).

and in English in the diff (`the current user is uuid#2; the existing row of docs with ...`).
`uuid#n` are distinct symbolic UUIDs.

## 14. Generated objects

All names are deterministic functions of the spec, so `mls drift` can match them.

| Object | Name |
|---|---|
| primary key | `<table>_pkey` |
| unique constraint | `<table>_<col>[_<col>...]_key` (on an adopted table, the database's own name: drift matches a declared key there by its columns) |
| unique constraint an inclusion needs, added by MLS | `mls_key_<table>_<key>_<value>` |
| check constraint, foreign key, policy, trigger | the rule's `name` |
| transition trigger function | `mls_tr_<table>_<name>()` |
| inclusion into a relation with a condition: trigger functions | `mls_incl_<table>_<name>()` (trigger `<name>` on the table), `mls_incl_<table>_<name>_target()` (trigger `<name>_target` on the relation's table) |
| column guard trigger function | `mls_cg_<table>_<name>()` (trigger `0_mls_cg_<name>`) |
| implicit relation policy | `mls_rel_<relation>_<role>_<n>` |
| hop visibility policy of a composed relation | `mls_rel_<relation>_h<i>_<role>_<n>` on the i-th hop table |
| internal-role policy | `mls_internal_<table>` |
| hierarchy depth check and parent foreign key | `mls_h_<hierarchy>_depth_max`, `mls_h_<hierarchy>_parent` |
| hierarchy depth trigger and function | `mls_h_<hierarchy>_depth` |
| hierarchy parent-immutable trigger | `mls_h_<hierarchy>_parent_immutable` (function `mls_tr_<table>_mls_h_<hierarchy>_parent_immutable`) |
| hierarchy reachability function | `mls_reach_<hierarchy>(key)` |
| lookup helper (a membership whose subquery would recurse, is keyed by a constant, or names a relation without a key) | `mls_lookup_<relation>(key)`, or `mls_lookup_<relation>()` without a key |
| cardinality trigger function | `mls_card_<table>_<name>()` |
| cardinality minimum trigger and function | `<name>_min`, `mls_card_<table>_<name>_min()` |
| index | `mls_ix_<table>_<col>[_<col>...]` |
| migration: replacement constraint before the swap | `<name>_mls_new` |
| adopted-table constraint comparison (dropped in the same block) | `mls_probe` |
| internal role | `mls_internal` (NOLOGIN, NOBYPASSRLS, NOINHERIT; owns the helpers) |

A generated name longer than Postgres's 63 bytes keeps its first 54 bytes, then `_` and the first
8 hex digits of the whole name's sha1 (`mls_incl_<table>_<name>_target` on a long table name), so
two long names that start alike stay two objects; a rule's own `name` is at most 63 characters and
is used as written.

Policy-set replacement, on every `adopted` table, first in the policies section: a `do`
block that drops every policy on the table, by name read from `pg_policy` when the script runs,
and raises the notice `MLS drops policy <name> on <table>: the spec does not declare it` for
each one the spec does not declare; the spec's policies are created after it.  The policies the
notices name are exactly the `unexpected` policies `mls drift` reports before the deploy.
Dropping the spec's own names too is what lets the script run again on a deployed database.
Owned tables need no replacement (MLS created them), and `mls migrate` emits none (it starts from
a deployment, which has no foreign policy).

Constraints on an adopted table: the table may already have a constraint under the name
of a check or inclusion rule (`mls import` names its rules after the constraints it read), so
each is a `do` block instead of a bare `add constraint`.  When no constraint has the name, it
is added.  When one has, the spec's definition is added `NOT VALID` as `mls_probe` (no scan),
its `pg_get_constraintdef` is compared with the existing one's, and the probe is dropped; equal
definitions keep the existing constraint as it is, any difference (a `NOT VALID` one included)
drops it and adds the spec's, which validates the rows, with the notice `MLS replaces
constraint <name> on <table>: <existing> (the spec: <definition>)`.  Rows that violate the
spec's constraint fail the deploy.  Before the deploy, `mls drift` reports each such
constraint as `differs`.

On an adopted table the indexes are `create index if not exists`, so the script runs again
after a rollback that left them in place (a policy-set rollback by deploying the previous spec,
GUIDE §3); drift reports a same-named index whose definition differs.

Indexes: one composite index per conjunctive group of a permissive policy (membership
columns first, then comparison columns), one on each foreign key's referencing columns, and a
key-leading one on each relation table (its primary key or unique constraint usually supplies
it), and a `(key, value)` one on each hop table of a composed relation.  A key that is a prefix of another wanted key is covered by it, whatever order the rules
name them in, so the index set does not depend on rule order.

Hardening, on every deployment: the preamble refuses to run as an app role; app roles
lose `BYPASSRLS`, `SUPERUSER`, `CREATEDB`, `CREATEROLE` and `SET` on `session_replication_role`
(one `ALTER ROLE` per attribute the role has, so a role that has none is not altered: Supabase
refuses any `ALTER ROLE` on its API roles; its service roles are not touched at all), and an app
role that can become a role with `BYPASSRLS` or `SUPERUSER` stops the deploy; the helpers' ownership moves to `mls_internal`
with `CREATE` on the schema granted for the transfer only (a non-superuser deployer needs it on
PG 15+); the platform's untrusted roles lose their default privileges (§3);
every owned table gets `ENABLE` and `FORCE ROW LEVEL SECURITY` (an adopted table only `ENABLE`,
§5); all privileges are revoked from `public`; `TRUNCATE` is never granted.  With the `session_setting` adapter, `mls drift` also
reports (kind `hardening`) an app role that may execute a function whose body sets `app.*`
(`set_config('app....` or `SET app....`, in any schema) and an app role with an
`ALTER ROLE ... SET app.*` default; nothing is emitted for these, since the fix is to
revoke or reset something MLS did not create.  With the `trusted_function` adapter, `mls drift`
reports (kind `hardening`) a function whose body no longer has the spec's md5, that no longer
returns the declared type, that is `VOLATILE`, or that an app role owns (it could replace it), and
stops with an error when the function is gone.

## 15. Command-line interface

    mls <command> [options]

Every command reads a spec in either syntax, by extension (`.mls` is terse, anything else is
JSON; §1, §13).  Commands that load a spec exit 1 with the checker's errors if it does not
check (a syntax error is `syntax at <path>: <file>:<line>:<col>: expected ..., found ...`
followed by the offending line).  A file that cannot be read or written is one line on stderr,
`mls: missing.mls: no such file` (or `is a directory`, `permission denied`), and exit 1.  Commands
that need a database take `--dsn`; `mls test` can
start Docker containers instead.  `mls --version` prints the installed version.  A command that
needs an optional dependency that is not installed (`docker` for `mls test` without `--dsn`,
`llm` for `generate` and `eval --llm`; GUIDE §2) exits 1 and names the extra to install.

### `mls check SPEC [--dsn DSN [--schema NAME]] [--json]`

Schema, types, fragment and the compiler's soundness obligations.  Prints `SPEC: OK` or the
errors (§17).  `--json`: `{"ok": true}` or `{"ok": false, "errors": [...]}`.  Exit 0 or 1.
With `--dsn`, the spec's tables are also verified against the catalog: an `adopted` or
`observed` table must exist; an `adopted` table must have every column the spec declares, with
the declared type (a missing column is an error here and drift otherwise); an `owned` table
that exists must not be owned by an app role (the fix names the `adopted` mode and the
assumption to add); no app role may be able to become a role with `BYPASSRLS` or `SUPERUSER`;
and no inclusion may close a cycle with the database's own foreign keys
(§11.3).

### `mls prove SPEC [--format md|json] [--out FILE] [--timeout SECONDS] [--all] [--fail-on refuted[:LEVEL]]... [--pack NAME|FILE]... [--param NAME=VALUE]...`

The proof report (§12).  `--timeout` is per obligation, default 20; a timed-out obligation is
UNKNOWN.  `--all` lists every refuted obligation and every table an assumption names.  A content
pack (see `mls lint`) adds its property templates, filled by `--param`, to the spec's properties
for this run (the spec file is not changed; the report says which properties came from the pack),
and its `ranking.properties` lists the refuted properties of those templates first; otherwise the
properties come in the spec's order.  JSON shape:
`{"pack", "pack_properties": [id], "assumptions": [str], "summary": {"PROVED", "REFUTED", "UNKNOWN", "CONDITIONAL"}, "properties":
[{"id", "template", "description", "verdict", "conditional_on", "obligations": [{"name", "verdict",
"level", "message", "scenario", "opaque_deps"}]}]}`, obligations in the report's order (`level` on
refuted ones only; the JSON lists every obligation).  Exit 2 if any property is REFUTED or UNKNOWN,
else 0.  With `--fail-on refuted:unconditional` (or `refuted:conditional`, `refuted:opaque`,
`refuted`; repeatable), exit 2 only when a refutation at that level or above is found or a verdict
is UNKNOWN, with a count on stderr, else 0: a CI gate that ignores refutations resting on opaque
blocks.

### `mls compile SPEC [--out FILE] [--schema NAME]`

The deployment script (§14), with the assumptions as a header comment and the originating rule
as a trailing comment on every statement.  The script names tables unqualified; `--schema`
(default `public`) makes it begin with `set search_path to <schema>, public`, so it runs in that
schema, and MLS's functions keep that search path.  Exit 1 on a check or compile error.

### `mls test SPEC [--dsn DSN | --versions V,V] [--dbname NAME] [--seed N] [--rows N] [--contexts N] [--ops N] [--explain] [--scale N] [--meanings]`

Differential test of the compiled script against the semantics.  Without `--dsn`, one Docker
container per version (default `15,16,17,18`).  With `--dsn`, a superuser connection; the
scratch database `--dbname` (default `mls_difftest`) is dropped and recreated.  `--rows`
(default 25) rows per table, `--contexts` (default 12) random users, `--ops` (default 20)
statements per user, `--seed` (default 0).  Prints `[label] differential: <n> statements,
outcomes <counts>, <n> rows visible, <n> mismatches` and the first ten mismatches.  `--explain`
additionally loads `--scale` rows (default 1,000,000) and checks, from `EXPLAIN (FORMAT
JSON)`, that every membership and comparison atom of every select policy is an index condition
and the table is not sequentially scanned: `[label] explain <table> as <role>: ok | FAIL ...`.
Exit 1 on any mismatch or failed plan check.

`mls test SPEC --meanings --dsn DSN` instead compares each opaque block's declared meaning (§8)
with its SQL, in the database `DSN` names, which must have the functions the SQL calls: a
schema-only copy of yours (`pg_dump --schema-only`), not the live database.  Inside one
transaction that is always rolled back, it writes `--rows` random rows (default 25; a row the
schema's own constraints refuse is skipped) into each block's tables and the tables of the
relations it reads, then, as the connecting user, evaluates the SQL and the meaning (its lookups
plain subqueries) on every row of those tables in `--contexts` sessions (default 12: one with no
context value, the others drawn per role; `--seed` as above).  Per block and table it prints
`opaque block gate on docs: the SQL and the meaning agree on 16 rows in 12 sessions (the SQL is true
on 23 of the 192 pairs)`, or `MISMATCH opaque block gate on docs: its SQL and its meaning differ on
<n> of <m> (row, session) pairs` and the first three: the row's key, the session's context values,
and what each returns (true, false or null).  The context is set through settings, so the identity
adapters `session_setting` and `supabase` only.  Exit 1 on a mismatch, without `--dsn`, or when the
SQL or the meaning fails to run.

### `mls explain SPEC [--terse] [--grouped] [--all]`

Rules and properties in English, or one terse line each (§13).  `--grouped` first folds the rules
that are the same on several tables, as `import --fold` does.  A rule with `applies_to` is its
selector and the tables it matched (`applies to the tables it names: ...` for `named`), then one
line per table; with `--grouped`, the rule once, as said of its first table.  A list of more than
five tables is a count and the first five, in a property's English too (a `no_access`'s exceptions
are listed per set of commands; a `least_privilege` is a heading and one line per role, `anon: read
on 304 tables (a, b, c, d, e and 299 more); no access to f`); a table assumption shared by several
tables is one line,
and a kind of assumption with more than five lines (functions read as their imported bodies,
trusted paths, ...) shows five and counts the rest.  `--all` names every table and every
assumption.

### `mls lint SPEC [--dsn DSN [--schema NAME]] [--shared N] [--all] [--pack NAME|FILE]... [--fail-on KIND[:LEVEL]]... [--timeout SECONDS] [--json]`

Hygiene, never safety: nothing here enters a proof verdict or the eval grading, and the exit code
only when `--fail-on` asks for it.
Two parts.  The leakproof lint: for each column of a protected table, the operators of
its type that are not leakproof and therefore cannot use an index before the row policy; with
`--dsn` the list comes from the server's catalog.  Printed as `warning: ...`.  The policy-set
lint (`src/mls/props/lint.py`), printed as `<kind>: ...` in the order the content pack gives (see
*Content packs* below; the `default` pack's order is the table's).  What each kind states is the
engine's; the hints, checklists and fix lines named below are the `default` pack's, and `--pack
none` leaves them out:

| Kind | Finding |
|---|---|
| `exposure` | a role whose sessions never have any of the spec's context values (each is `unset for` it: a visitor with no current user) is admitted rows of a governed table, all layers together (policies, column privileges, transition rules), asked with every context value NULL.  One line per table and set of commands with the same answer, naming the policies that admit: *every row* (each side of the command's effective predicate holds on every row that satisfies the table's constraints), *rows by their own data alone* (the policies read only columns, constants and relations keyed by columns), or *may be able to … depends on opaque block x … not checked* (admitted only if the block admits: MLS cannot tell).  When the name of an admitting policy mentions another of the spec's roles but not its own, the `default` pack adds `the name of policy R7 says authenticated, but the policy applies to anon`.  A platform's service roles are not asked.  Facts: `role`, `commands`, `misnamed` (items `policy`, `other`, `role`) |
| `bypass` | with `--dsn` only: a view or function that reaches the rows of a governed table without its policies (§5) and that the table does not assume (the `default` pack adds `mls drift prints the fix`).  When a relation reads that table, the line adds that the path can change whom the policies admit, or, for a function whose body inserts into, updates or deletes from the table, that its callers get the relation's access if its own checks let them; a role among the path's users whose sessions never have a current user is named.  For a function, the line states what its statements on the table compare the table's columns with, read from its body without comments: `docs_of(integer) filters docs by tenant_id = parameter p_tenant; it reads no session value` (a parameter, a session value such as `@uid`, another table's column, a variable, a constant), what an insert writes (`inserts into memberships user_id = @uid, tenant_id = parameter t`), a statement that reaches the table with no condition on its columns, and how many statements it could not read.  Facts: `path`, `kind`, `roles`, `writes`, `function`, `visitor_callers` (callers whose sessions never have a context value), `open_callers` (callers `identity.open` names), and for a function `parameter_compares`, `session_compares`, `parameter_filter`, `reads_session`, `unread` |
| `membership` | a role can insert or update a row of a relation's table that puts its own context value (on the side the policies key with one: `member_of(@uid, team_id)` puts `@uid` on the key) into the relation as a pair it did not hold, with the relation's condition TRUE: a user can grant themselves what the relation grants on every table whose policies read it.  Asked with the solver, all layers together, under the role's context availability.  When the other side of the pair is a key of the table on its own (`owns = docs(owner_id, id)`), an insert makes a new row and is no finding, and an update counts only if it keeps that row and puts the caller on it (taking over someone's row).  Admitted only through an opaque block reads *may be able to … not checked*.  A table's `trigger` assumption whose function runs as its owner (`definer`) and writes a relation's table is a finding too, at level `opaque`: `trigger add_owner on crews runs add_crew_owner() as its owner and writes crew_members, which relation crew_members reads: authenticated may insert rows of crews and so fire it; what it writes is not modelled, and the policies of 1 table (crew_notes) read it` |
| `claim` | policies that rest on a claim the user influences, as the identity adapter classes the sources, read from the context values they name and the SQL of their opaque blocks: one the user sets directly (Supabase: `user_metadata`; level `unconditional`), with what it unlocks; then one sound only under the identity service's settings (Supabase: `email`, `phone`, `auth.email()`; level `conditional`).  The settings that decide it are a fact (`settings`): email confirmation required, every external provider verifying addresses, secure email change, no server code confirming addresses it has not checked.  The `default` pack adds the fix for the first (a claim only the server sets, or a table) and, for the second, `verify:` with those settings and that MLS does not read them.  `app_metadata` and the other adapters' values are vouched for.  Facts: `source`, `client`, `settings` |
| `definer` | with `--dsn` only: a SECURITY DEFINER function of the schema (not an extension's, not MLS's) that does not pin `search_path`: a caller who can create objects in a schema on the path they bring can make it run their code as its owner.  With the spec's roles that may call it, or for a trigger function, that it fires for whoever writes the table.  The `default` pack puts the callable ones first and adds the fix, `pin it: alter function f(..) set search_path = ..`.  Facts: `function`, `owner`, `trigger`, `callers` |
| `opaque` | the same opaque SQL (the table's own name read as a placeholder) on `--shared` or more tables (default 20): one line with the count, the SQL, and the helpers it calls, rather than an `opaque` status on each table (the `default` pack adds that once import reads the helper inline the proofs need no block).  Facts: `calls`, `one_call`, `calls_many` |
| `contradiction` | a policy whose `using` (or `check`) cannot be TRUE on any row that satisfies the table's constraints: it never admits a row |
| `subsumption` | two permissive policies on the same table and role, the commands of one within the other's, where every row the first admits the second admits too (`T(p2) → T(p1)` valid under the constraints, on the three-valued encoding); two policies that admit the same rows are reported once as a pair |
| `redundancy` | a policy whose removal leaves the effective predicate the same for every command and side it takes part in, on its table and on the tables of the relations it reads; a policy already reported as contradictory, subsumed or equivalent is not reported again |
| `coverage` | a column rule whose role has no permissive policy for the access it limits (the grant is dead); a governed table on which no role has a permissive policy (nobody can do anything); an `observed` table a selector (§11) would match, or that has the column a `tenant_isolation` property names (the `default` pack adds what to do, or asks whether it is tenant-scoped too).  Facts: `observed_selector`, `observed_tenant` |

A finding whose question relied on an opaque block ends with `(conditional on opaque block x)`.
The warnings come after the findings.  The `exposure`, `membership` and `claim` lines have a level,
which says how the finding was established: `unconditional` (every row, a membership a user can
surely grant themselves, a claim the user sets), `conditional` (rows by their own data, a claim
sound under the identity service's settings) or `opaque` (it depends on an opaque block, so it is
not checked).  The pack orders the kinds and, within a kind, may order by level and by a fact;
without a pack the kinds come by name and each in the order found.  Without `--all` a kind shows
five lines (with the `default` pack every unconditional line first, up to fifty), then `<kind>: ...
and N more (4 unconditional, 326 opaque; mls lint --all lists them)`, counting the hidden lines per
level; more than five warnings become one line counting the columns per type.  The last line is `N
warning(s), M finding(s)`.  `--json` prints every one, `{"pack", "warnings": [{"table", "column",
"type", "operators", "message"}], "findings": [{"kind", "table", "message", "rules",
"conditional_on", "level", "facts", "annotations", "source"}]}`: `message` and `facts` are the
engine's, `annotations` the pack's, and `source` is `engine` or `pack <name>` for a finding a pack
derived (`level` where the kind has one).  Exit 0 whatever is found, unless
`--fail-on` (or, without it, the pack's `fail_on`) names a kind, or a kind and a level
(`exposure:unconditional`; a level matches it and the levels above), and a finding matches: then
exit 2, with the count on stderr, so CI can gate on it.  Exit 1 if the spec does not check or a pack
does not load.  The LLM loop quotes the findings, with the `default` pack, as hints in its repair
prompt (GUIDE §12).

#### Content packs

MLS's own output states facts and proof levels.  What to look at first, what a finding suggests
doing and what CI should fail on are judgments, and they live in content packs: named TOML files a
user, or an LLM acting for one, brings to the tool.  `--pack NAME` loads a built-in pack
(`src/mls/packs/<name>.toml`: `default`, and `tenant_isolation` and `api_functions`, below), `--pack FILE.toml` a file;
repeatable, merged in order; without `--pack`, `default`; `--pack none`, none.  A pack:

```toml
name = "my-pack"
goals = "what the pack is for, in a sentence or two (for the people and LLMs choosing it)"
extends = "default"               # another pack, loaded first
fail_on = ["exposure:unconditional"]   # the gates when --fail-on is not given

[ranking]
kinds = ["exposure", "bypass"]    # these kinds first, in this order; the others after, by name
levels = true                     # within a kind: unconditional, conditional, opaque
show_first = "unconditional"      # these lines are never hidden behind the five-line cap
by_fact = { definer = "trigger" } # within a kind, findings whose fact is false first
first_if = { membership = "open" } # within a kind, findings whose fact is true first

[[annotations]]
kind = "definer"                  # the finding kind it is attached to
when = "trigger"                  # only when this fact is true (optional); `unless`: only when false
each = "misnamed"                 # once per item of this list fact, its keys as fields (optional)
sep = "; "                        # what joins it to the finding's text (default "; ")
text = "pin it: alter function {function} set search_path = pg_catalog, public"
```

A `{name}` in a text is a fact of the finding: `table`, `level`, `rules`, `conditional_on` and the
facts the kind's row above lists (a list is written joined by `; `).

A pack can also carry properties, used by `mls suggest` and `mls prove`:

```toml
[suggest]
generators = ["no_access", "least_privilege", "tenant_isolation"]   # what mls suggest proposes
exception_note = "tighten the rules, or keep the exception if it is meant"

[params]                          # filled by --param NAME=VALUE; the text says what to give
tenant_column = "the column that partitions rows among tenants"
membership = "the relation from a user to the tenants they belong to"

[[properties]]                    # one terse property line (section 13), with {param} placeholders
text = "TI tenant_isolation applies_to has_column({tenant_column}): {tenant_column} in {membership}(@uid) for select"

[ranking]
properties = ["tenant_isolation"] # the report lists refuted properties of these templates first
properties_first_if = "open"      # and among them those whose fact is true first

[[annotations]]
kind = "refuted"                  # a note on a refuted property in the proof report
template = "tenant_isolation"     # only on properties of this template (optional)
text = "scope the admitting policy by {membership}"
```

A `refuted` annotation reads the property's facts: `id`, `template`, `table`, `roles` (the roles
of its refuted obligations), `open_roles` (those of them the spec's `identity.open` names, §3) and
`open`; the report prints it under the property's heading as `> <pack>: <text>`, and the JSON as
the property's `annotations` (each refuted obligation also carries its `role`).  Any annotation may
read the `--param` values too.  `exposure` and `membership` findings have the facts `role` and
`open` (their role is one anyone can obtain).

The built-in `tenant_isolation` pack extends `default` for multi-tenant applications.  Its goal: a
user reaches only rows of the tenants they belong to.  It needs `--param tenant_column=<c>` and
`--param membership=<relation>` (it does not guess them: an LLM reading the schema can propose the
column most membership predicates read).  It adds `TENANT tenant_isolation applies_to
has_column(<c>): <c> in <relation>(@uid)` for all four commands, without exceptions; lists a
refuted one first, those refuted for a role anyone can obtain (an open sign-up) before the rest; adds
how to read the counterexample and a suggested fix to it, and the open sign-up when the spec states
one; and in the lint, puts a membership finding for such a role first, saying any visitor can grant
themselves the access.

A pack can also name findings of its own, derived from the engine's:

```toml
[[findings]]
kind = "caller-supplied identity"   # a new name (lower case, digits, spaces, - and _)
from = "bypass"                     # the engine kind it reads
when = ["parameter_filter", "visitor_callers"]   # facts that must all be true
unless = ["reads_session"]          # facts that must all be false
level = "unconditional"             # optional; else the engine finding's
text = "{function} picks the rows of {table} by what its caller passes ({parameter_compares})"
```

Each engine finding of kind `from` whose facts match gives one, printed as `<kind>: <text>`, with
the engine finding's table, rules and facts; the pack's ranking, annotations and `fail_on` may name
its kind.  The built-in `api_functions` pack extends `default` for applications whose API exposes
database functions (Supabase RPC, PostgREST, PostGraphile).  From the `bypass` facts of `mls lint
--dsn` it derives `caller-supplied identity` (a function that picks a table's rows by a parameter
and reads no session value: unconditional when a role whose sessions have no user can call it,
conditional otherwise) and `callable writer` (a function that writes a table and that such a role
can call), lists them first, and adds a suggested fix to each.

A parameter's value is a name (letters, digits, `_`), so a filled template is never other syntax
than the template's; a template whose parameter is not given is an error naming it with its
description.  A later pack adds its annotations, parameters and properties after the earlier ones
and replaces what it sets of `fail_on`, `ranking` and `suggest`.  An unknown key, kind, level,
generator, template or fact is an error naming it.

### `mls diff OLD NEW [--format md|json] [--out FILE] [--timeout SECONDS]`

Semantic diff (SEMANTICS §7): per table, role and command, new grants and new denials with a
scenario each; per table, rows and changes newly rejected or newly accepted (as committed data:
a deferred inclusion counts, though no access question assumes it); privilege changes;
notes (new and removed tables and roles; a table observed in either version, which is not
compared: what roles can do on it is not modelled); undecided questions (solver timeout).  `before` and
`after` are the effective predicates in terse notation.  The proofs do not compare counts, so a
cardinality rule that only one version has (compared by what it says, not by its name) is listed
under integrity changes as stated, not proved: `a count on <table> is added (stated, not compared
row by row): <id>: <sentence>`, and counted in the summary.  JSON keys: `notes`, `summary` (with
the count of undecided questions), `access`, `integrity`, `grants`, `counts`.  Exit 2 if anything
changed, else 0.

### `mls migrate OLD NEW [--format sql|json] [--out FILE] [--allow-destructive] [--schema NAME]`

Phased migration script: 1 schema, 2 constraints as NOT VALID and
triggers, 3 indexes concurrently, 4 validate, 5 swap, 6 cleanup, 7 destructive (only with
`--allow-destructive`).  Every statement is annotated with its lock mode (`LOCKS` in `compile/migrate.py`, observed in
`pg_locks` on Postgres 15–18 by `tests/templates/test_locks.py`).  Refuses column type
changes, primary key changes and identity adapter changes, with the JSON path.  `--format
json` gives the phases as data.  `--schema` sets the search path as for `mls compile`.  Exit 1
if refused.

Every command that reads a database (`check --dsn`, `preflight`, `drift`, `status --dsn`,
`generate --dsn`) stops with exit 1 when none of the spec's adopted or observed tables is in its
`--schema` (default `public`): the error names the schema they are in.

### `mls preflight NEW --dsn DSN [--old OLD] [--schema NAME] [--samples N] [--json]`

Counts existing rows that would violate the new (or, with `--old`, the new and changed)
constraints, with up to `--samples` (default 5) sample rows each, in a READ ONLY transaction on
`--schema` (default `public`).  Prints each violation as `<rule> on <table>: <n> row(s) <what>`
with samples, then `pre-flight: OK ...` or the count of violation groups and errors.  An error
is an inclusion that closes a cycle with the database's own foreign keys (§11.3), or a function or
trigger the deploy (with `--old`, the migration) creates under a name the database already holds: a
function of the same signature, or on the table a trigger, or a constraint for a constraint
trigger (an inclusion into a relation with a condition; Postgres keeps constraint triggers among
the constraints, so its name cannot be that of the CHECK it replaces), printed with its path and
fix.  The notes include each foreign trigger that would fail for want of a privilege (§5,
"Foreign triggers"), and each privilege the deploy revokes from a role that no permissive policy
admits today on a table with row-level security enabled: a statement of that role's that matches
no row there (a read returning nothing, an `insert ... select` inserting nothing) fails with
`permission denied` afterwards, which an application may treat differently, though no row
becomes reachable or unreachable, so the diff shows nothing.  JSON: `{"ok", "notes", "errors": [...], "violations": [{"rule", "table",
"what", "count", "samples", "sql"}]}`.  Exit 1 if any.

### `mls drift SPEC --dsn DSN [--schema NAME] [--json]`

Shadow-deploys the spec in a transaction it rolls back, then compares catalogs.  The shadow
schema comes first on the search path and the live schema (`--schema`) after it, so an opaque
block's unqualified call of one of the schema's functions resolves.  A role the spec needs and the
server lacks (before the first deploy, the helpers' owner `mls_internal`) is reported `missing`;
the shadow creates it inside the rolled-back transaction, which needs CREATEROLE, and without it
drift stops with an error naming the role.  Once deployed, the shadow hands its helpers to
`mls_internal` as the deploy does, so a connection that may not act as that role (the tables'
owner, say) stops with an error too: run drift as the role that runs the deploy.  Items are
`<kind>: <object> (expected ..., found ...)` with kinds `missing`, `unexpected`, `differs`,
`hardening` (drift; the bypass paths and foreign triggers of §5 among them), `assumed` (hardening the spec's `assume` accounts for, §5) and `foreign`
(an object on an adopted table that the spec does not declare and that cannot grant access: a
constraint, trigger, index or column).  An imported CHECK written without `IS TRUE` is
`differs` until a deploy rewrites it to the check template's form (the notes of `mls import`
say so).  Prints `drift: none, the live schema matches the spec`
or the count of drift items, followed by the counts of assumed and foreign items in parentheses.
Exit 1 if any drift item; `assumed` and `foreign` items are the expected state of an adopted
table and do not fail.

### `mls status SPEC [--dsn DSN [--schema NAME]] [--timeout SECONDS] [--json]`

The governance status of every table, as data (`src/mls/status.py`): the red, yellow and
green of a schema overlay.  Runs the proofs (`mls prove`) and prints one line per table of the
spec, in declaration order, `<table>: <status> (<detail>)`:

| Status | Meaning | Detail |
|---|---|---|
| `ungoverned` | no row-level security from the spec: an `observed` table; with `--dsn` also a governed table that is missing or has RLS disabled, and a table of the schema the spec does not mention | the reason |
| `refuted` | a property that mentions the table is not proved | the property ids |
| `opaque` | every proof about the table holds, but one is conditional on an opaque block, or a rule on the table reads one | the block names |
| `unproved` | governed, and no property mentions it | |
| `baseline` | every property that mentions the table is proved, but each is a baseline (§12): it records what the table allows today, not that it is right | `only baseline properties: S1, S2`, and `; anon excepted: it reaches this table today` when a baseline `no_access` excepts a role on it |
| `proved` | every property that mentions the table is proved unconditionally | the property ids |

A property *mentions* the tables it names (`table`, an invariant's rules); `least_privilege`
mentions every governed table and `monotone_in` every table an obligation of it ranges over.
With `--dsn` a governed table's bypass paths (§5) follow its line: `; bypassed by <path>, ...`
for the ones the table does not assume, `; trusted path <path>, ...` for the assumed ones.
The last line is a count per status, then `; <n> bypassed (see mls drift)` when a table
has an unassumed path.  `--json` prints `{"ok", "tables": [{"table", "status", "detail",
"opaques", "properties", "bypass", "trusted"}]}`.  Exit 2 when a table is `refuted` or, with
`--dsn`, a governed table is missing, has RLS disabled or has an unassumed bypass path;
`opaque`, `unproved`, `baseline` and observed or unmentioned tables are information, exit 0.

### `mls roles SPEC [--role R] [--dsn DSN [--schema S]] [--json]`

What each role reaches, read off the rules (`src/mls/roles.py`): no proofs and no database, so it
answers at once on a spec of a thousand tables.  One line per app role:
`<role>: reads <n> tables, writes <m> tables` (a write is an insert, update or delete), then
`; every row of <k> tables` (a permissive policy whose every side is `true`, with no restrictive
policy for the role), `; <k> tables only through an opaque block` (every policy that admits it
reads one), `; bypasses row level security on <k> tables (assumed, trusted)` (an `owner` or
`bypassrls` assumption, §5), `; anyone can obtain its sessions (stated)` (`identity.open`, §3),
`; its sessions never have @uid` (every context value is `unset for`
it) and `; a service role of the platform (trusted)`.  A policy one of whose sides is `false`
admits nothing; the compiler's visibility policies on relation tables count.  With `--role R`,
first one line per table that role reaches, each command with how:
`docs: select every row, update some rows, insert through opaque block gate`.  `--json` prints
`{"roles": [{"role", "reads", "writes", "every_row", "opaque_only", "bypasses", "contextless",
"service", "tables": {"<table>": {"<command>": {"how", "policies", "opaques"}}}}]}` (`how` is
`every row`, `some rows` or `opaque`).  This is a reading, not a proof: the lint's `exposure`
finding asks the solver what a role without a current user reaches, and properties decide the
rest.

With `--dsn`, it also reads the database's functions that run as an owner who bypasses a table's
policies (the bypass paths of `mls drift`, functions only): each role's line adds `; can call <k>
functions that reach <n> tables without the policies`, and with `--role` each such function is a
line: `function docs_of(integer): runs as its owner, reads docs without the policies; docs_of(integer)
filters docs by tenant_id = parameter p_tenant; it reads no session value`, with `(assumed trusted
on <tables>)` when a table assumes the path.  What a function's filters read is the reading
described under the lint's `bypass` finding.  The proofs do not model these functions; this is a
reading of the catalog.  `--json` adds `"functions": [{"path", "tables": {"<table>": <writes>},
"assumed", "facts"}]` per role.  Exit 0; 1 if the spec does not check or `--role` names no role of
the spec.

### `mls depends SPEC --column C [--role R] [--command X] [--all] [--dsn DSN [--schema S]] [--timeout SECONDS] [--json]`

Whether each role's access depends on column `C`, for every governed table that has it.  For each
role (`--role`, repeatable; by default every role the policies bind) and command (`--command`,
repeatable; by default all four), the solver is asked whether two rows that agree on every column
but `C` (on both images of an update) can be one admitted and the other not, in the same session
and database, with all layers together (policies, constraints on a written row, transition rules,
column privileges, guards).  The answer is one of:

- `no access`: the role is admitted no row for the command;
- `independent`: changing `C` alone never changes whether a row is admitted (a policy `using
  true`, or one that keys on the user alone);
- `dependent`: it can (a policy that reads `C` through a membership);
- `opaque`: it can only through an opaque block that reads `C`: once no block may return true it
  cannot, so the answer rests on SQL MLS cannot read; the blocks are named;
- `unknown`: the solver timed out.

`dependent` is not "every row is scoped by `C`": a policy `team_id = 5 or owner_id = @uid` is
dependent, though a user's own rows are admitted whatever their team; `tenant_isolation` (with
`applies_to`, §12.1) is the question of whether every admitted row is in the user's tenants.
Tables with the same answers are one group, its tables a count and the first five (`--all` names
every one), then a line per role:

```text
Whether access depends on column tenant_id: 3 tables, memberships, admins, docs
- memberships, admins:
  - authenticated: independent for select; no access for insert, update, delete
- docs:
  - authenticated: dependent for select, insert, update; no access for delete
```

A last line names the opaque blocks the answers rest on, if any.  `--json` prints `{"column",
"answers": [{"table", "role", "command", "answer", "opaque_blocks"?}]}`.  The output states facts
only.

The answers are about the rules; a function that runs as an owner who bypasses the policies is
outside them.  With `--dsn`, a last section lists those functions (the bypass paths of `mls
drift`) that reach a table with the column, and whether their filters on it compare the column:
`- function docs_of(integer) reaches docs without its policies (callable by authenticated): its
filter compares tenant_id = parameter p_tenant`, or `its filters do not compare tenant_id`, or
`its filters were not read`.  With `--role`, only the functions those roles may call.  `--json`
adds `"functions": [{"table", "path", "roles", "compares", "unread", "reached"}]`.  Exit 0; 1 if the spec does not check, no governed table has the column, or `--role` names
no role of the spec.

### `mls suggest SPEC [--out FILE] [--strict] [--timeout SECONDS] [--pack NAME|FILE]... [--param NAME=VALUE]... [--json]`

Starter properties for a spec (`src/mls/suggest.py`), printed as terse property lines, or with
`--out` written with the spec (the extension picks the syntax), or with `--json` as
`{"properties": [...], "notes": [...]}`.  Ids are `S1`, `S2`, ... (skipping ones the spec uses).

| Suggested | When | Holds today? |
|---|---|---|
| `no_access` | for each role whose sessions never have any context value, unless a `no_access` names it; `except` lists exactly the table commands the lint's `exposure` question finds it reaches; a baseline | yes: a later change that opens another table to the role refutes it |
| `least_privilege` | unless the spec has one; `allowed` is the grants the spec derives for every role but the service roles; a baseline | yes: a widened grant refutes it |
| `tenant_isolation` | for select on each table, without one already, whose permissive select policies read a membership of a context value by a column of the table (`member_of(@uid, team_id)`): the first such | not always: a refutation is a row some role reads outside its tenant, which is what to review |

Every exception a baseline `no_access` makes is a `note:` on stderr, every-row ones first, naming
the rules that force it: `S1 excepts anon on docs (select): it reaches every row through R7;
tighten the rules, or keep the exception if it is meant` (the advice after the `;` is the pack's
`exception_note`).  Which of the three kinds are proposed is the content pack's choice (`[suggest]
generators`: the `default` pack proposes all three, `--pack none` nothing); a pack's property
templates, filled by `--param`, are proposed after them, under their own ids.  `--strict` writes `no_access` without
exceptions and not as a baseline, so it is refuted, with a counterexample, wherever the role reaches
rows today; on a spec that has a baseline `no_access` with exceptions for the role, the strict form
replaces it under its id (a baseline is generated, so nothing written by hand is lost), and `--out`
says `N suggested properties appended, 1 replaced (S1)`.  A suggestion the spec already makes is a
`note:` naming the property that makes it (`no no_access suggested for anon: S1 already states it`).  Each suggestion is checked together with the spec; one the checker refuses is left
out, with a `note:` on stderr saying why.  Review them like any property: the description is a draft, and
the `no_access` exceptions are today's access, which you may want narrower.  Exit 0; 1 if the
spec does not check.

### `mls import --dsn DSN [--schema NAME] [--role R]... [--policies keep|discard] [--observe T1,T2]... [--fold] [--suggest-properties] [--out FILE] [--json]`

Writes a spec from a live schema: a starting point the human or the loop edits; from then
on the spec is the source of truth and `mls drift` says whether the database still agrees.
Every table with row-level security enabled is `adopted` (columns of MLS types, columns of the
schema's enum types with the types' labels, arrays of text or of those types, primary key and
unique constraints read from the
catalog; other columns are left out and noted), every other
table `observed`.  The hardening state is recorded as assumptions (an app-role owner, RLS not
forced, an app role with `BYPASSRLS`).  The app roles are the roles the policies and grants
name, minus owners, superusers and `mls_internal` (`--role` overrides).  The identity adapter
is guessed from the policy expressions (`auth.uid()`/`auth.jwt()` → `supabase`,
`current_setting('app.*')` → `session_setting`, `current_user` → `pg_roles`, a call of a
function without arguments that is not `VOLATILE` and returns a uuid, integer, bigint or text →
`trusted_function`, with the md5 of its body) with the context
values they read, and reported when ambiguous.  A relation is proposed for every `(key, value)`
pair an inclusion-shaped foreign key targets and for every two-column key a policy's SQL
reads.  Every policy becomes a rule, one per role it applies to, whose `using` and `check` the
lifter reads (below); what it cannot read is an opaque block with the policy's catalog
signature: the columns it depends on or names, the context values whose source it reads, the
relations on the tables it names.  A foreign key of the inclusion shape (two columns onto a key
pair, `MATCH SIMPLE`, `ON UPDATE RESTRICT`, `ON DELETE RESTRICT`, `CASCADE` or `SET NULL` of its first, nullable column (an inclusion with that `on_delete`), not deferrable or `DEFERRABLE INITIALLY
DEFERRED`, the latter a deferred inclusion) becomes an inclusion rule, except one per cycle of
such keys checked after each statement, which is listed as foreign with a note; column-level
grants become column rules, without the columns the import left out (a deploy revokes those;
when a grant names no other column, the role's policies for that command are left out too, so
the spec denies the command rather than grant every column); a CHECK the lifter reads becomes a check rule (a CHECK over nullable columns written without `IS TRUE`
passes where it is UNKNOWN, so its rule states those cases: `kind in ('a', 'b')` on a nullable `kind` becomes
`kind is null or kind in ('a', 'b')`, each comparison guarded by its own nullable columns; comparing two `IS NULL` tests,
`(a is null) = (b is null)`, is read as both or neither); a trigger of the
transition template MLS itself emits becomes a transition rule, and one of its column guard
template (`0_mls_cg_<name>`) a column rule with its role, its columns and its condition; the
triggers of an inclusion into a relation with a condition become that inclusion, with the
relation its condition names.  The compiler's own relation
policies (`mls_rel_<relation>_<role>_<n>`, which give the relation its name back) and relation
grants are recognized and not imported as rules.  Listed in the notes and not imported: other
triggers, other foreign keys, a CHECK the lifter cannot read or that is `NOT VALID`, a CHECK
over nullable columns that may be UNKNOWN for another reason (a label test on an array, which is UNKNOWN on a NULL
element; on a `NOT NULL` boolean column `b IS TRUE` / `b IS FALSE` is read as `b = true` / `b = false`),
grants with no permissive policy, permissive policies for a command the role cannot run on the table (the spec grants what its policies allow, so a policy keeps only the commands the role holds a privilege for, its own, a role's it inherits or PUBLIC's: `for all` with only `select` granted is imported as a select policy, with two commands as one rule per command), policies for no app role, tables, columns and roles whose names a spec cannot hold (§2; a
policy that reads such a table is kept opaque), policies whose names are not
identifiers (the rule gets the identifier; a deploy renames the policy).  Notes prefixed
`lint:` name hand-written shapes a deploy improves on (a bare `auth.uid()` evaluated per row,
a correlated `EXISTS`).  The spec goes to stdout or `--out` (terse when the file name ends in
`.mls`, else JSON), the notes to stderr; `--json`
prints `{"ok", "spec", "notes"}`.  `--suggest-properties` appends the properties `mls suggest`
would print (an imported spec has none, so `mls status` would call every table unproved), and
its notes go with the import's.  `--fold` writes a rule that is the same on several tables once,
with `applies_to`.  The same means the same kind, role, command, mode and predicates, a name that
differs only by the table's name in it (written with `{table}`, so each table keeps its policy
name), and opaque blocks with the same columns, context, relations and SQL (written as one block
`on each` table).  The selector is `has_column [c, type]` when the rule reads `c` and the governed
tables with that column of that type are exactly those tables, else `named [..]`, and then a note
names the tables that have the column but another rule: the deviations to look at.  The rule keeps
the first table's rule id, and the checker expands it back into the same rules, ids `<id>.<table>`;
the fold is checked by comparing the expansions, opaque blocks by content.  A note says what each
fold stands for.  Blocks with the same content on several tables become one block `on each` table
first, in every rule reading them, whatever their names (a policy for several roles or commands is
several rules reading one block), unless a rule on another table reads one.  Not folded: rules a
property names by id, and rules reading a block that stays a single table's.  `mls diff` ties opaque blocks by name, so diff a folded spec against a folded one.  Exit 1 with the errors when no app role is found, the
schema has no tables, `--observe` names a table the schema does not have, or `--observe` is
given without `--policies discard`.

`--policies discard` writes a skeleton for a takeover (keep the tables, replace the
policies) instead: identity, roles, tables, relations, inclusion rules and readable CHECKs, and
no policy, column rule or opaque block.  Every table is `adopted`, with row-level security
enabled today or not (the deploy enables it; the notes name the tables where it is off today);
`--observe` leaves tables out.  Each discarded policy is a note with its text (`policy <name>
on <table> discarded (--policies discard; the deploy drops it): permissive for select to
authenticated using (...)`), and the grants are not imported (the deploy grants what the rules
need).  With no policy to read memberships from, relations are proposed from the schema: a
table whose two-column primary or unique key has a single-column foreign key on each column is
a membership table, keyed by the column that refers to the user table (`auth.users`, or on
`trusted_function` the table its function's result refers to when the body is
`select <column> from <table> ...` and the column has a foreign key, a table
whose primary key refers to `auth.users` such as `profiles`, or failing those the column of the
identity's `uid` type); when neither or both columns qualify, a note says which test failed and
what each column refers to, and no relation is proposed.  The identity is still read from the discarded policies' text; without any, a
foreign key to `auth.users` means `supabase` with `uid` from `auth.uid`.  The platform's
trusted roles (`service_role`) are not taken as app roles.  `mls generate --skeleton`
takes the result as it is.

In either mode the bypass paths of the adopted tables (§5) are notes, `bypass path: <path>
reaches table <t> without its policies: ... (fix: ...)`.  The import never assumes one: drift
reports each as `hardening` until it is fixed or the spec assumes it.  A delegation (§5) is
assumed, with a note: `table <t>: view <v> runs as its owner <owner>, whom the policies bind, so
<roles> act as <owner> through it`.  A trigger that is listed, not imported, and whose function is
not `SECURITY DEFINER` has a second note naming the privileges its body needs on the imported
tables (§5, "Foreign triggers"); preflight and drift name the roles that would lack them.

**The lifter** (`pg/lift.py`) parses the deparsed text of an expression and reads:

| Shape in the catalog | Lifted to |
|---|---|
| `col op (select <ctx>)`, `col op const`, `(select <ctx>) op const` | `cmp` (the column on the left; `<` and `>` flip) |
| `col = any (array[c1, ...])`, `col in (c1, ...)`, `col <> all (array[...])` | `in` (negated: `not` of `in`) |
| `col = any (array(select value from rel where key = <ctx>))` | `member` |
| `col in (select value from rel where key = <ctx>)` | `member` (noted as lifted; the compiler writes the array shape) |
| `exists (select 1 from rel where rel.key = <ctx> and rel.value = t.col)` | `member` (noted as the slow per-row shape of FINDINGS) |
| `exists (select 1 from A join B on B.k = A.v ... where A.key = <ctx> and Z.v = t.col)`, inner joins in any order, a table joined with itself under two aliases included (`from m a join m b on b.org = a.org`: the users who share an organization) | `member` over a composed relation, when the joins form one chain of hops from the table the key filters to the table the row correlates with; otherwise opaque |
| any of the membership shapes above with more conditions on the relation table (`... and rel.role = any (array[...])`) | `member` over a relation with that condition (one relation per table, pair and condition, named `<table>_by_<columns>` unless the compiler's visibility policy names it); a condition the relation fragment cannot hold keeps the whole membership opaque |
| `col = (select value from rel where key = <ctx>)`, a scalar subquery whose key column alone is unique in `rel` (casts to text of a varchar column ignored) | `member`, in a policy and outside a `not`: the subquery has at most one row, and with none it is UNKNOWN where the membership is FALSE, which a policy treats alike; under a `not`, in a CHECK, or on a key that is not unique (Postgres raises an error on two rows) it stays opaque |
| `col in (A union [all] B ...)`, `col = any (array(A union B ...))`, `exists (A union B ...)`, each arm `A`, `B` a membership subquery of the same shape above | `or` of the arms' memberships: a value is in a union when it is in one arm; one arm the lifter cannot read keeps the whole union one opaque block |
| `rel.key = 'const'` in a membership subquery with no context value | the membership's key (`member(r, key='const', ...)`); with two such constants and no context value the membership stays opaque |
| `col = any ((select mls_reach_<h>(<ctx>))::t[])` | `in_group`, when the spec declares hierarchy `h` |
| `col = any ((select mls_lookup_<r>(<ctx>))::t[])`, a lookup helper the compiler created | `member`, read from the helper's body as the subquery it holds; the relation keeps the helper's name (a helper without an argument is a relation without a key) |
| `col in (select id from t where <condition>)`, its `= any (array(...))` and correlated `exists` twins, with `id` a key of `t` on its own and no key filter | a relation without a key, `t(id) where <condition>`, and a membership naming the value only |
| `col = any (array(select v from T where k = any (array(select ... from rel where key = <ctx>))))`, or the same nesting of `in (select ...)`, up to six levels | `member` over a composed relation: an identical chain in the spec is reused, else one is proposed (named `<base>_<last table>`) with a note; when a hop's pair is not unique the policy stays opaque; a nested level's other conditions are the hop's `where` |
| `cardinality(array(<any membership subquery above>)) > 0`, and its lookup-helper twin `cardinality((select mls_lookup_<r>(<ctx>))) > 0` | `member` without a value: the key has some value |
| `'x' = any (col)` and `'x' <> all (col)` over an array column (`'x'::text`, `'x'::"T"` for an enum array) | `has` (negated: `not` of `has`); `col @> array['x']`, `<@` and `&&` stay opaque: they read a NULL element as no match, FALSE where `= any` is UNKNOWN |
| `col is [not] null`, `and`, `or`, `not`, `true`, `false` | the same |
| `(f is null or f <= (select now())) and (u is null or (select now()) < u)` | `now_between` |
| a bare boolean column `b` | `b = true` |
| `(p) is true` at the top of a CHECK | `p` |
| the adapter's identity expression, with or without the `(select ...)` wrapper | `ctx` (without the wrapper a `lint:` note names the index-friendly form) |

A `(key, value)` membership proposes the relation when the pair is unique in a governed table
(the pair or one of its columns is a primary key or unique constraint), else the lookup stays
opaque with the reason.  The lifter
works at the boolean connectives: a conjunct, disjunct or negand it cannot read becomes an
opaque block of its own text (an expression it cannot parse at all is one block), so a lifted
spec always checks.  A call of a Postgres built-in (`length`, `char_length`, `position`, and the
SQL-standard forms `TRIM(BOTH FROM x)`, `POSITION(a IN b)`, `SUBSTRING(x FROM i FOR n)`,
`EXTRACT(f FROM x)`) is outside the fragment, and its note names it as a built-in.  A call to a SQL helper of the schema is read as the helper's body when the
helper is one `select` statement returning a boolean and its
arguments are the row's columns or constants (`has_org_role(org_id, array['owner', 'admin'])`
reads as the membership its `exists` holds).  A helper that is one `select` statement returning a
set of uuid, integer, bigint or text values is read the same way where a policy selects from it,
`x in (select f(..))` or `x = any(array(select f(..)))`: the subquery becomes the helper's
`select`, so `id in (select current_user_member_organization_ids())` reads as the membership its
body selects.  Its body may be a `union` of such selects, read as the `or` of their memberships.  A plpgsql helper returning a boolean is read the same way when its body is guards
and one `return`: `begin if c then return false; end if; ... return e; end` reads as
`(c) is not true and ... and (e)`, and a guard returning `true` as `(c) is true or ...`.  `(c) is
not true` is in the fragment only where `c` is never UNKNOWN (an `is null` test, or a constant once
the arguments are in place: `user_uuid is null` with `auth.uid()` passed).  A `declare` section
and assignments `v := e;` to its variables are read too: each variable is NULL or its default until
assigned, and its value is put in place wherever the body reads it afterwards, so `v_uid := (select
auth.uid());` and a later `m.user_id = v_uid` read as the membership of `@uid`.  `select e into v;`
(or `select into strict v e;`) with no `from` returns one row, so it reads as the assignment `v :=
e`: `select exists (select 1 from members m where ..) into v; return v;` is that `exists`.  A guard `if c then
raise exception '..'; end if;` reads as returning `false` where `c` holds, and a note says so: the
compiled policy admits no row there, where the old one failed the whole statement.  `raise notice`
(and the other levels below `exception`), a `select .. into` with a `from` (it keeps the first of
several rows), a loop or any other statement keeps the
call opaque, and then one note per helper names the tables whose policies it keeps opaque and the
statement reading stopped at.  When a helper's body holds a part the lifter cannot read, the note on
the call quotes that part.  A call that leaves out arguments takes their
declared defaults, and `VARIADIC <array>` passes the array as the variadic parameter itself.  Once the arguments are in place, what they leave constant is folded:
`'owner' is null` is false and `null is null` true, and an `and` or `or` drops or is decided by its
constant parts.  So is a test of a context value: the identity adapter takes it as always set, so
`(select auth.uid()) is not null` reads as true and `is null` as false, with a `lint:` note saying
so.  A helper whose role filter is `(role = r or r is null)` reads as the owners among
the members when called with `'owner'` and as every membership when called without a role.  A
parameter the body writes qualified by the function's name (`has_role.team_id`) is the parameter,
and the body's own table alias may be anything.  A call compared with `true` (`has_role(team_id) =
true`) is the call.  A helper that declares no volatility is `volatile`, which Postgres runs with
a fresh snapshot per call, so it can see changes the statement made before the call.  It is read
as its body all the same, and the import says so in a note: once the policies are compiled they
read the statement's snapshot, as a `stable` helper does.  A `security definer` helper qualifies only when its
owner bypasses the policies of every table its body names, so that it reads every row as a
relation does.  The table then assumes the helper with the md5 of its body
(`{"inlined": "function has_org_role(uuid, text[]) md5 ..."}`), and `mls drift` reports a changed
body; a part of a policy that stays opaque keeps the call as written.  A membership subquery
written in the policy, or in an invoker helper, runs as the caller, under the policies of the
table it reads; the import reads it as the relation only when those policies show the caller every
row the relation would hold for them (the relation-visibility check the proofs run, against the
table's own policies).  When they can hide some, the subquery is an opaque block, with a note
naming the policy and the table, because the relation would claim rows the policy never sees.
Through a `security definer` helper the subquery reads every row and lifts.  Never read: a call to any
other function that is not an identity source or a compiler helper,
`like` (an opaque block over the column, which the leakproof lint reports), a negated
membership of a column (an anti-join), `unnest` anywhere but a nested level's selected array column, a membership subquery that joins tables other than as a chain of
key lookups inside an `exists` (nested subqueries are composed relations too), an outer join, `IS TRUE` inside an expression (the fragment is three-valued), `CASE`,
arithmetic, a `union` anywhere but the whole subquery of an `in`, an `= any (array(...))` or an `exists`, `intersect`, `except`.  The notes say which part of which policy stayed opaque and why.

### `mls fmt SPEC [--to json|terse] [--out FILE]`

Converts a spec between the two syntaxes: to the other one by default, so `mls fmt
spec.mls.json` prints the terse form and `mls fmt spec.mls` the JSON; `--to terse` on a `.mls`
file is the formatter (the renderer: its output is idempotent).  The JSON written is the
model's canonical serialization (aliases, no nulls, the defaults spelled out).  Exit 1 with
the errors when the input does not parse or validate; the fragment is not checked (`mls
check` is).

### `mls schema`

The JSON Schema of the spec language (draft 2020-12, from the pydantic model).

### `mls generate REQUIREMENTS --skeleton SKELETON [--dsn DSN [--schema S]] [--out FILE] [--syntax json|terse] [--model M] [--effort E] [--max-repairs N] [--transcript FILE] [--json]`

The LLM loop (GUIDE §12).  `REQUIREMENTS` is a text file or `-` for stdin; `SKELETON` is a
spec or a spec without rules and properties (either syntax, by extension: the `.mls` that
`mls import --policies discard --out skeleton.mls` writes is taken as it is).  Three passes: the
*relations* pass adds the relations the requirements need that the skeleton lacks (a
`relations { relation ... }` section of the spec's own `relation` lines, `relations { }` for none;
JSON `{"relations": {name: relation}}`); a relation that takes a skeleton relation's name with
another definition is an error at `$.relations.<name>` (a verbatim restatement is dropped), and the
skeleton with the new relations must check, its errors going back to the relations pass within the
repair budget (status `invalid` when they remain).  The *properties* and *rules* passes are then
shown the skeleton with those relations, and neither sees the other's answer.  The skeleton's own
rules (an import's check and inclusion rules) are *fixed*: the properties and rules passes are shown them,
with the first free id `R<n>`; the result is the model's rules followed by the fixed ones (a
verbatim restatement is not duplicated); a model rule that takes a fixed rule's id, or its name
on the same table, is an error at the answer's path (`rule id 'R1' is taken by a rule the spec
already has`, fix: number from `R<n>`), repaired like any other.  `--out` writes the spec as
written (an `in` list stays one), not as the checker expands it.  With `--dsn`, every spec that
passes the checker is also checked against the database's own foreign keys and triggers, as
`mls check --dsn` checks them: an inclusion that closes a cycle with the database's keys, a delete
action that clashes with one of them, a column guard that would fire after a trigger of the table.
What that finds goes back to the rules pass within the repair budget.  The database is read once,
at the start.  Defaults: model
`claude-opus-5-5`, effort `high`, 3 repairs, syntax `terse`.  With `terse`
the passes answer with `relations { ... }` / `properties { ... }` / `rules { ... }` sections: the prompt carries the
grammar and three examples instead of the JSON Schema, the skeleton is shown in terse, and
the checker's feedback names the line and column in the model's own text; `--syntax json`
gives the passes the JSON Schema and has them answer in JSON.  Prints the status,
the stages, the relations the model added (`# Relations added to the schema (for approval)`, one
sentence each), the properties with their verdicts for approval, any errors, any escalations, and
the model's notes.  `--out` writes the spec (terse when the file name ends in `.mls`, else
JSON), the added relations after the skeleton's.  Exit 0 when the status is `proved`, 1 otherwise.  Needs `ANTHROPIC_API_KEY` unless
`MLS_LLM_SCRIPT` is set.

### `mls eval CASES... [--llm [--repair] [--syntax json|terse]] [--mutate DIR] [--model M] [--effort E] [--max-repairs N] [--transcripts DIR] [--json]`

Over the eval corpus (`evals/cases`, case files or directories).  Without flags: proves every
case's reference spec and checks the expected verdicts (`ok: <id> — <n> properties as
expected`).  `--llm`: runs the loop on every generation case and grades the result against the
reference (metrics in `docs/design/LLM.md`; the summary also says the syntax and totals the API
calls and tokens); `--repair` starts from each synthetic case's mutated rules; `--syntax` as
for `generate`.  `--mutate DIR`: writes solver-graded mutants of the cases to `DIR` and prints
the mutation score.  Exit 1 if any case fails.

## 16. Environment variables

| Variable | Read by | Meaning |
|---|---|---|
| `ANTHROPIC_API_KEY` | `mls generate`, `mls eval --llm` | the API key; never commit it |
| `MLS_LLM_SCRIPT` | the same | path to a JSON list of answers that replaces the model (tests and offline runs; no network call) |
| `MLS_PG_VERSIONS` | `pytest -m pg` | comma-separated Postgres majors to test (default all four) |
| `MLS_PG_DSN` | `pytest -m pg` | an existing superuser server instead of Docker |
| `MLS_SKIP_PG` | `pytest` | skip every test that needs Postgres |

## 17. Errors

Checker and compiler errors are written for a program to act on (an LLM in the generation
loop): what is wrong, where, and the allowed alternative.

    error at $.rules[0].using.and[1].cmp[0]: unknown column 'nope' of table 'docs'
      fix: one of: id, tenant_id, owner_id, level, archived

The path is a JSONPath into the spec file.  When the input was terse (a `.mls` file, §13) the
same error also says where in the text, `file:line:col` at the node the path names (the atom
of a predicate, the rule, the column, ...) and the offending line; the path and the message
are the ones the JSON form of the spec gives:

    error at $.rules[0].using.and[1].cmp[0] (docs.mls:32:103): unknown column 'nope' of table 'docs'
        R1 policy member_read on docs: authenticated select permissive using member_of(@uid, tenant_id) and nope <= @clearance
      fix: one of: id, tenant_id, owner_id, level, archived

A syntax error (the text does not parse) names the position, what was expected and what was
found, with the path of the item being read; exit code 1, as for a shape error on JSON:

    syntax at $.rules[0] (docs.mls:4:52): expected a term (column, old.column, new.column, @context, 'text', a number, true, false), found '='
        R1 policy p on t: a select permissive using id = = 1
      fix: see the grammar (REFERENCE §13)

With `--json` every error carries `span` (`null` for JSON input):

    {"ok": false, "errors": [{"code": "error", "path": "$.rules[0].using.and[1].cmp[0]",
                              "message": "unknown column 'nope' of table 'docs'",
                              "fix": "one of: id, tenant_id, owner_id, level, archived",
                              "span": {"file": "docs.mls", "line": 32, "col": 103,
                                       "text": "  R1 policy member_read on docs: ..."}}]}

Classes of error, with the typical message:

- **shape**: unknown key, missing key, wrong JSON type (from the pydantic model, with the path);
- **names**: unknown table, column, role, relation, hierarchy, opaque block, rule or context
  value; invalid identifier; duplicate rule id, rule name per table or property id;
- **selectors**: `rule 'R1' applies to no table (has column tenant_id)`; `a rule needs
  "table" (one table) or "applies_to" (a selector)`; `"table" and "applies_to" are exclusive`;
  `a selector is exactly one of {has_column}, {named}, {tagged}, {all}, {and}, {or}`;
- **modes**: `table 't' is observed; a rule cannot name it`; `table 't' is owned: ...
  nothing is assumed`; `'r' is not an app role of this spec`; `'disabled' is not an assumption
  the proofs can state`; with `--dsn`: `adopted table 't' has no column 'c'`; `column 't.c' is
  bigint in the catalog, declared int`; `owned table 't' is owned by app role 'r'`;
- **types**: `type mismatch: int = text`; `operator < is not allowed on text values`;
  `constant 2147483648 is out of range for int (...)`; a uuid
  constant that is not a UUID; `timestamp constants are not supported in v1`; `'in' needs at
  least one constant`;
- **fragment**: `context values are not allowed in a check predicate`; `membership is not
  allowed in a check predicate`; `negated membership of a column in a policy's using is an
  anti-join and cannot be ...`; `a membership keyed by a column in a policy's using is a per-row
  correlated subquery and cannot be index-driven`; `in_group is not allowed in a transition predicate`; `comparisons in policies must be
  column op (context | constant)`; `old/new references are only allowed in transition
  predicates and in the ...`;
- **structure**: `a select policy needs 'using'`; `an insert policy has no 'using' (no existing
  row)`; `(key, value) is not unique in 't' ...`; `'parent' must be nullable (roots have no parent)`; `'parent' needs a single-column
  primary key that 'group' ...`; `a second read column rule for role 'r' on 't'`;
  `inclusion i closes a cycle of foreign keys checked after each statement (a -> b -> a, with
  ...)` (fix: mark the inclusion deferred, or remove it);
- **compiler** (soundness obligations): a restrictive policy on a relation table that hides
  rows a membership atom needs, with the policy's path and a fix; for a composed
  relation, the same on each hop table (`... can hide rows whose <key> the previous level
  reaches ...`).
- **composed relations**: `'R' is itself composed; compose from a base relation`; `N hops;
  a composed relation has at most 3`; `'T.v' is not the
  primary key or a unique column of 'T'` (fix: a membership table, or the denormalized column
  with an inclusion rule); `type of T.k (...) does not match the previous level's value`;
  `'R' is a composed relation; an invariant cannot read one ...` (likewise for an inclusion
  rule, a hierarchy's members, an opaque block's relations and `monotone_in`).

`mls migrate` refusals, `mls preflight` notes and `mls import` errors use the same path convention.
