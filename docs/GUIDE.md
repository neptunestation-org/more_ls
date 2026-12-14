# MLS user guide

Row-level security is one of PostgreSQL's best features, and one of the easiest to get
subtly wrong.  A policy that looks right can leak rows through a second policy nobody
re-read, hide rows because a column was NULL, or turn a sub-millisecond query into a scan of
every row.  MLS lets you state who may see and change which rows once, *proves* the
guarantees you care about before anything is deployed, and compiles the rules to ordinary
Postgres objects that have been tested against the real server.

Most projects that come to MLS already have a database: tables, data, and policies written by
hand.  The guide starts there (section 3): keep the schema, replace the policies with rules
that are proved, and see exactly what changes for whom before you switch.  If you are starting
from nothing, the tour (section 4) builds a small spec one requirement at a time and lets the
prover catch two real mistakes along the way; it is also the quickest way to learn the
language.  Then come a complete worked example, recipes for common requirements stated in terms
of the schema you have, what to do when a proof fails, and the work that comes after:
deploying, changing a live spec, and having an LLM write specs for you.

You should know PostgreSQL and have met RLS.  Everything else is introduced as it comes up.
`docs/REFERENCE.md` is the construct-by-construct reference; this guide links to it rather
than repeating it.

MLS is alpha software (version 0.2; specs declare `mls 0.1`).  The spec language and the CLI may change before 1.0, but
the semantics in `docs/SEMANTICS.md` and the decisions in `docs/design/DECISIONS.md` are settled.

Contents

1. [Why MLS](#1-why-mls)
2. [Install](#2-install)
3. [Taking over the schema you have](#3-taking-over-the-schema-you-have)
4. [Starting from nothing: a ten-minute tour](#4-starting-from-nothing-a-ten-minute-tour)
5. [How a spec is put together](#5-how-a-spec-is-put-together)
6. [A complete example: tenant-scoped documents](#6-a-complete-example-tenant-scoped-documents)
7. [Recipes](#7-recipes)
8. [When a proof fails](#8-when-a-proof-fails)
9. [Identity: who the current user is](#9-identity-who-the-current-user-is)
10. [Deploying the DDL](#10-deploying-the-ddl)
11. [Changing a deployed spec: diff, migrate, preflight, drift](#11-changing-a-deployed-spec-diff-migrate-preflight-drift)
12. [Writing specs with an LLM](#12-writing-specs-with-an-llm)
13. [Performance](#13-performance)
14. [Testing your own specs in CI](#14-testing-your-own-specs-in-ci)
15. [Limits and things MLS refuses to do](#15-limits-and-things-mls-refuses-to-do)
16. [Where to read more](#16-where-to-read-more)

## 1. Why MLS

### Three ways hand-written RLS goes wrong

**A second policy opens a second door.**  Members read their team's notes.  Months later
someone adds "admins read their team's notes" as a second permissive policy.  Postgres ORs
permissive policies, so the old guarantee, *a user only sees the notes of their own teams*,
now depends on whether every admin is also a member: a fact stored in another table, enforced
by nothing, and written down nowhere.  Nobody re-reads the first policy when they add the
second.

**NULL is not false.**  `USING (NOT archived)` hides a row whose `archived` is NULL, because
`NOT NULL` is NULL and a policy admits a row only when its expression is TRUE.  A
`CHECK (NOT archived)` on the same column lets that row *in*, because a CHECK rejects a row
only when its expression is FALSE.  The same expression means two different things in two
places, and neither of them is what the person who wrote it was thinking about.

**The policy is right and slow.**  A membership check can be written several ways that all
return the same rows.  Depending on which one you pick, Postgres evaluates `auth.uid()` once
per statement or once per row, and uses the index on `tenant_id` or does not.  On a
million-row table the difference is three orders of magnitude (`docs/design/FINDINGS.md`), and
nothing in the policy text tells you which kind you wrote.

Each of these is easy to see once someone points at it, and hard to see in a review of forty
policies.  MLS takes them in turn: the prover finds the first, the three-valued semantics and
the compiler's normalization rule out the second, and the compiler emits only the policy shape
that stays on the index, which takes care of the third.

### What MLS does

An MLS spec is a file that says, for a set of tables, who may see and change which rows and
which invariants the stored data must satisfy.  It is written in a terse syntax (`.mls`, one
line per rule) or in the equivalent JSON (`.mls.json`).  The `mls` tool does three things with
it:

- **checks** it: JSON shape, column types, and that every predicate stays inside the fragment the
  prover and the compiler support;
- **proves** properties about it with an SMT solver (Z3, cross-checked with cvc5 in CI): tenant
  isolation, immutable columns, monotonicity in membership, write ⊆ read, least privilege,
  inductive invariants, role separation, custom upper bounds and `must_allow` lower bounds;
- **compiles** it to plain Postgres objects: RLS policies, `CHECK` constraints, composite foreign
  keys, trigger functions from fixed templates, column privileges, indexes, grants and hardening.

Every compiler template is differential-tested against Postgres 15, 16, 17 and 18, and every
template has a mutation test that shows the differential test would catch a wrong template.  The
proofs are about the model; the tests tie the model to Postgres.

The pieces fit together like this:

        business requirements
                 │   written by you, or by an LLM with `mls generate`
                 ▼
               spec ─── mls check   is it well-formed, and inside what can be proved?
                 │  ─── mls prove   do the properties hold?  If not: a concrete counterexample
                 │  ─── mls lint    is a rule dead, redundant, or slow?
                 ▼
            mls compile ──► SQL script ──► Postgres ◄── mls drift   does it still match?

### What MLS is not

- **Not a query language or an ORM.**  It never touches your application's SQL.  The compiled
  objects are ordinary Postgres objects that apply to every connection as the app role.
- **Not a wrapper around hand-written RLS.**  You never write a policy expression; you write
  predicates in a small language with SQL's three-valued meaning, and the compiler emits the one
  policy shape it can prove and index.  Raw SQL is allowed only in an explicit `opaque` block,
  and every proof that depends on one says so.
- **Not only greenfield.**  MLS adopts the tables you have: `mls import` reads the live tables,
  keys and constraints into a spec, and either drops the old policies and has an LLM write the rules from your
  requirements (section 3) or lifts them into the verified fragment, keeping what it cannot read as opaque
  blocks (section 10.1).  It can also create and own the tables of a new schema.

The intended workflow is that an LLM writes the spec from business requirements and a
human approves the *properties* and the *scenarios* in plain English.  Nobody has to read MLS
JSON or DDL to approve a change, though both are there to be read.

## 2. Install

MLS is a command-line tool, `mls`, for Python 3.12 or later.  It is not on PyPI yet; each
[release](https://github.com/neptunestation-org/more_ls/releases) is a tag of the repository,
and you install from the tag.  With [`uv`](https://docs.astral.sh/uv/getting-started/installation/)
(it fetches a suitable Python if you have none):

```bash
uv tool install 'mls[docker,llm] @ git+https://github.com/neptunestation-org/more_ls@v0.4.4-alpha'
mls --version
```

```text
mls 0.4.4
```

or with `pipx`:

    pipx install 'mls[docker,llm] @ git+https://github.com/neptunestation-org/more_ls@v0.4.4-alpha'

Either puts `mls` on your `PATH` in an environment of its own.  To move to a later release, run
the same command with its tag and `--force`; `uv tool uninstall mls` (or `pipx uninstall mls`)
removes it.

The two extras are optional:

- `docker` lets `mls test` start `postgres:15` through `postgres:18` in Docker.  Without it,
  or without Docker, give `mls test` the `--dsn` of a server you provide.  The differential test
  needs a superuser on that server, because it creates roles and installs the compiled objects in
  a scratch database.
- `llm` is the Anthropic SDK for `mls generate` and `mls eval --llm`, which also need
  `ANTHROPIC_API_KEY` in the environment.  Nothing else in the toolchain makes a network call.

A command whose extra is missing stops and says which one to install.  `check`, `prove`,
`compile`, `explain`, `lint`, `diff` and `fmt` need neither, nor a database; `preflight`, `drift`,
`status --dsn`, `import` and `lint --dsn` connect to the database you name.

Check that it works, without Postgres, on one of the repository's example specs (the tour in §4
uses `team_notes.mls`; clone the repository for all of them):

```bash
curl -O https://raw.githubusercontent.com/neptunestation-org/more_ls/v0.4.4-alpha/examples/team_notes.mls
mls check team_notes.mls
mls prove team_notes.mls
```

```text
team_notes.mls: OK
...
**2 proved, 0 refuted, 0 unknown**
```

To work on MLS itself, clone the repository, run `uv sync --all-extras` (it adds the test
tools: pytest, hypothesis, cvc5) and activate the environment (`source .venv/bin/activate`):
`mls` then runs your checkout and `pytest -m "not pg"` is the fast suite.

## 3. Taking over the schema you have

You have a Postgres database in production: tables, data, an application, and row-level security
policies written by hand over the years.  You want to keep the tables and the data, replace the
policies with rules that are proved, and know exactly what changes for whom on the day you
switch.  This section walks through it, step by step, on a real example.

The example is Supabase's team-and-projects starter (`tests/brownfield/starter_schema.sql`, with the
data of `tests/brownfield/starter_data.sql`): users in `auth.users`, `profiles`, `teams`, a
`team_members` membership table, `projects` of a team, `tasks` of a project, a `project_overview`
view and an `is_team_member` helper function. Only `profiles` has policies today; `teams`,
`projects` and `tasks` have row-level security enabled and no policy, so app roles read nothing
there; `team_members` has row-level security off, so every app role with a grant reads every row.
`tests/platform/test_guide_takeover.py` replays this section on the `supabase/postgres` image: every
command below runs and prints the lines shown (`...` marks an elision), and the test then runs the
differential test against the deployed database.

`$DATABASE_URL` is a connection string for the role that owns the tables, `postgres` on
Supabase.  Nothing here needs a superuser.

The starter's tables are in `public`, the default.  If yours are in another schema, give every
command that reads the database the same `--schema` (`mls import`, `generate --dsn`, `check
--dsn`, `drift`, `preflight`, `status`), and give it to `mls compile` and `mls migrate` too: the
script then begins by putting that schema first on the search path, so it runs there.  A command
that finds none of the spec's tables in its schema stops and names the schema they are in.

The steps:

1. [Back up](#step-1-back-up)
2. [Record what the old policies allow](#step-2-record-what-the-old-policies-allow)
3. [Import the skeleton](#step-3-import-the-skeleton)
4. [Review the notes, and close the bypass paths](#step-4-review-the-notes-and-close-the-bypass-paths)
5. [Write the requirements](#step-5-write-the-requirements)
6. [Let the LLM write the spec](#step-6-let-the-llm-write-the-spec)
7. [Prove](#step-7-prove)
8. [Compare with what the old policies allowed](#step-8-compare-with-what-the-old-policies-allowed)
9. [See what the deploy will drop](#step-9-see-what-the-deploy-will-drop)
10. [Check the existing data](#step-10-check-the-existing-data)
11. [Deploy](#step-11-deploy)
12. [Confirm: drift clean, every table proved](#step-12-confirm-that-drift-is-clean-and-every-table-proved)
13. [Rollback](#step-13-rollback)

### Step 1: back up

```bash
pg_dump --format=custom --file=backup.dump "$DATABASE_URL"
```

The deploy runs in one transaction and every step after it can be undone with MLS itself (step
13), but take the dump anyway: it is the rollback of last resort, `pg_restore --clean` of the
policies and grants it holds.

### Step 2: record what the old policies allow

Import the schema as it is, policies included, before you change anything:

```bash
mls import --dsn "$DATABASE_URL" --out before.mls
```

```text
...
before.mls: imported 5 table(s), 50 note(s)
```

`before.mls` is a spec of today's behaviour: the hand-written policies are lifted into rules
where MLS can read them and kept as `opaque` blocks where it cannot (here it reads them all).
`team_members` is `observed` in it, because a table without row-level security has no policies
to describe.  You will use it twice: to compare (step 8) and to roll back (step 13).  Commit it.

### Step 3: import the skeleton

Now import again, keeping the tables and discarding the policies:

```bash
mls import --dsn "$DATABASE_URL" --policies discard --out skeleton.mls
```

```text
...
skeleton.mls: imported 5 table(s), 29 note(s)
```

`skeleton.mls` is the starting point of the new spec.  Keep it as it is: every run of
`mls generate` (step 6) starts from it and writes the spec to another file.  Every table is `adopted`: MLS did not create
it, describes its columns and keys as the catalog has them, and will add rules to it.  The
identity adapter is `supabase` (`@uid` is `auth.uid()`, declared never set in `anon`'s sessions:
`uid: auth.uid uuid unset for anon`), the app roles are `anon` and `authenticated` (`service_role` bypasses row-level security on Supabase and is a trusted role,
which every proof report says), the membership table is a relation, and the two readable CHECKs
are rules:

    relation team_members = team_members(user_id, team_id)
    rules {
      R1 check tasks_status_check on tasks: status in ('todo', 'doing', 'done')
      R2 check team_members_role_check on team_members: role in ('owner', 'member')
    }

### Step 4: review the notes, and close the bypass paths

The import prints its notes on stderr; read every one.  They say what the skeleton leaves out
and what the deploy will change:

    note: roles not taken as app roles: postgres, service_role (owners, superusers, public, MLS's internal role, or the platform's trusted roles)
    note: identity: Supabase starts anon's sessions with its anon key, which has no user, so auth.uid() is NULL there: declared uid never set in sessions of anon (`unset for anon`).  This assumes anon is the role the API serves requests without a user's token as; if it serves them as another role, declare that role instead
    note: column projects.settings has type jsonb, not an MLS type: left out of the spec (drift lists it as foreign)
    note: table team_members has row level security disabled today: the deploy enables it, and until then every app role with a grant reads every row
    note: relation team_members proposed: (user_id, team_id) of team_members (membership table: (user_id, team_id) is a key, user_id refers to auth.users, team_id to teams)
    note: policy Public profiles are viewable by everyone. on profiles discarded (--policies discard; the deploy drops it): permissive for select to public using (true)
    note: policy Users can update own profile. on profiles discarded (--policies discard; the deploy drops it): permissive for update to public using ((( SELECT auth.uid() AS uid) = id))
    note: bypass path: view project_overview reaches table projects without its policies
    note: bypass path: function is_team_member(bigint) reaches table team_members without its policies

- **Signed-out callers**: Postgres has no notion of a signed-out caller.  A request without a
  user's token reaches the database as whichever role the API is configured to use for it
  (Supabase's is `anon`), and in that role's sessions `auth.uid()` is NULL.  The skeleton says so
  (`unset for anon`), every proof report states it as an assumption, and the proofs about `anon`
  read `@uid` as NULL.  If your API serves those requests as another role, move the declaration
  to that role.
- **Discarded policies** are what the old rules said.  Each is quoted with its SQL, so the
  requirements you write in step 5 can say what should stay.
- **Assumptions**: none of the tables forces row-level security, so their owner bypasses every
  policy.  The skeleton records that as `assume ('rls not_forced')` on each table, and every proof
  report repeats it.  `alter table ... force row level security` and removing the assumption
  takes the owner out of the trusted roles.
- **Foreign objects**: the foreign keys onto `auth.users` and between the tables, the `jsonb`
  column and the indexes stay as they are; MLS lists them as `foreign` and never touches them.
- **Bypass paths** are ways into a table that do not go through its policies.  The view runs as
  its owner (it is not `security_invoker`), and the function is `SECURITY DEFINER`, owned by
  `postgres`; both are callable by `anon` and `authenticated`.  Whatever the new policies say,
  `select * from project_overview` would still show every project and task to anyone.

Each bypass note ends with its fix.  Apply them:

```bash
psql "$DATABASE_URL" -c "alter view project_overview set (security_invoker = true)"
psql "$DATABASE_URL" -c "revoke execute on function is_team_member(bigint) from public, anon, authenticated"
```

The view now runs with the caller's rights and sees what the caller's policies admit; the helper
is no longer callable by app roles (nothing in the new rules needs it: membership is the relation).
When a path is meant to be there, a reporting view only the dashboard reads, assume it on the
table instead (`assume ('bypass view project_overview')` in its block): every proof report then says what it
does not cover.

### Step 5: write the requirements

The requirements are the part only you can write: they say what the business wants, and every
later step checks the spec against them.  Start from what the old policies allow, in English:

```bash
mls explain before.mls
```

```text
# What the rules say

- **R1**: anon may read every row of profiles.
- **R2**: authenticated may read every row of profiles.
- **R3**: anon may update rows of profiles where the row's id is the current user, provided the new row satisfies: the new row's id is the current user.
- **R4**: authenticated may update rows of profiles where the row's id is the current user, provided the new row satisfies: the new row's id is the current user.
- **R5**: Every row of tasks satisfies: the row's status is 'todo' or the row's status is 'doing' or the row's status is 'done'.
...
```

Keep what is right, fix what is wrong, add what is missing.  Here the two reads of `profiles`
stay.  R3 is the old update policy, written `to public` so it also named `anon`; `@uid` is
never set in `anon`'s sessions, so it goes.  The rest is new: today `teams`, `projects` and `tasks` are
closed to app roles, and `team_members` is open to all.  Write one sentence per grant, each
saying who, which rows and what they may do, in `requirements.txt`:

    Anyone, signed in or not, can read every profile.
    A signed-in user creates their own profile and edits only their own profile.
    A user sees the teams they belong to, and their own memberships.
    A member of a team reads the team's projects and creates projects in the team.
    A member reads, creates and edits the tasks of their team's projects.

### Step 6: let the LLM write the spec

With `ANTHROPIC_API_KEY` set (section 12):

```bash
mls generate requirements.txt --skeleton skeleton.mls --dsn "$DATABASE_URL" --out spec.mls
```

```text
status: proved after 0 repair round(s)
...
# Relations added to the schema (for approval)
- in_project: team_members, then projects (team_id → id): a user's in_project are the id of every projects row whose team_id is among that user's team_members.

# Properties (for approval)
- P1 (PROVED): Any row of projects a user can read or insert has a team_id among the current user's team_members.
- P2 (PROVED): Any row of tasks a user can read, insert or update has a project_id among the current user's in_project.
- P3 (PROVED): authenticated can read every row of projects where the row's team_id is among the current user's team_members.
- P4 (PROVED): authenticated can read every row of tasks where the row's project_id is among the current user's in_project.
- P5 (PROVED): anon can read every row of profiles.
- P6 (PROVED): Whenever authenticated can update a row of profiles, the row's id is the current user.
- P7 (PROVED): Any row of teams a user can read has an id among the current user's team_members.
- P8 (PROVED): Any row of team_members a user can read has a team_id among the current user's team_members.
- P9 (PROVED): Whatever a user can insert into or update in tasks, that user can also read.
```

The model first completed the schema: a task has no `team_id`, it reaches its team through its
project, so the requirement about tasks needs a relation the import could not read from the
database, `in_project`, which follows `team_members` to `projects` through its key `id`.  Then it
wrote the properties from the requirements and, separately, rules that satisfy them, and MLS
proved them.  The two lists are what you approve.  Each sentence is rendered from the relation or
property itself, not from the model's own description of it, so it says exactly what was proved.  Read it
against the requirements: an upper bound per table (what a user can never see), a lower bound per
grant (what a member must be able to do).  If a sentence is wrong or missing, the requirement was
ambiguous: fix the sentence in `requirements.txt` and run the same `mls generate` again, rather
than editing the spec.  `--dsn` checks every rule the model writes against the database's own
foreign keys and triggers as well, which the skeleton does not list (an inclusion that would close
a cycle with one of them, so that neither row could be inserted first), and has the model repair
what it finds.  It starts from `skeleton.mls` again: a skeleton holding the previous
run's rules would hand them to the model as rules the spec already has, which it must keep, so a
sharper requirement could not take a wrong grant back.  The two imported CHECKs are kept as they are: the model numbers its own rules
from R3, and `spec.mls` ends with R1 and R2 after them.

Your run will word and number things its own way; what is shown here is one answer, which the
test suite replays.  You do not need to read the rules it wrote: step 7 proves them and step 8
shows what they change for whom.

**Doing it by hand.**  To write the spec yourself, or to see what the model wrote for this
example: the relation, under the one the import wrote,

    relation in_project = team_members . projects(team_id, id)

then the rules, after the two imported CHECKs:

    R3 policy profiles_public on profiles: anon select permissive using true
    R4 policy profiles_signed_in on profiles: authenticated select permissive using true
    R5 policy profile_create_own on profiles: authenticated insert permissive check id = @uid
    R6 policy profile_edit_own on profiles: authenticated update permissive using id = @uid
    R7 policy teams_of_member on teams: authenticated select permissive using team_members(@uid, id)
    R8 policy own_memberships on team_members: authenticated select permissive using user_id = @uid
    R9 policy projects_of_team on projects: authenticated select permissive using team_members(@uid, team_id)
    R10 policy project_create on projects: authenticated insert permissive check team_members(@uid, team_id)
    R11 policy tasks_of_team on tasks: authenticated select permissive using in_project(@uid, project_id)
    R12 policy task_create on tasks: authenticated insert permissive check in_project(@uid, project_id)
    R13 policy task_edit on tasks: authenticated update permissive using in_project(@uid, project_id)

`R8` is the user's own rows.  A policy on `team_members` may also read `team_members(@uid,
team_id)` (a member sees their teammates): its plain subquery would make Postgres apply the
table's policies inside its own policy ("infinite recursion detected in policy"), so the
compiler reads that membership through a helper function instead.

And the properties, one upper bound per table and a lower bound per grant (`must_allow`):

    P1 tenant_isolation projects: team_id in team_members(@uid) for select, insert description 'a user only reads and creates projects of their own teams'
    P2 tenant_isolation tasks: project_id in in_project(@uid) for select, insert, update description 'a user only reads, creates and edits tasks of their own teams'' projects'
    P3 must_allow projects authenticated select: team_members(@uid, team_id) description 'a member reads every project of their teams'
    P4 must_allow tasks authenticated select: in_project(@uid, project_id) description 'a member reads every task of their teams'' projects'
    P5 must_allow profiles anon select: true description 'anyone, signed in or not, reads every profile'
    P6 custom profiles authenticated update old: id = @uid description 'a user only edits their own profile'
    P7 tenant_isolation teams: id in team_members(@uid) for select description 'a user only reads the teams they belong to'
    P8 tenant_isolation team_members: team_id in team_members(@uid) for select description 'a user only sees memberships of their own teams'
    P9 write_subset_read tasks description 'a member can read back every task they create or edit'

`examples/starter_takeover.mls` is `spec.mls` with these lines added.  Section 4 builds a spec by
hand one requirement at a time.

### Step 7: prove

```bash
mls prove spec.mls
```

```text
# MLS proof report
**9 proved, 0 refuted, 0 unknown**
...
- assumed: row level security is not forced on adopted tables `profiles`, `projects`, `tasks`, `team_members`, `teams`; their owners bypass every policy and are trusted
...
### P2 (tenant_isolation): PROVED — a user only reads, creates and edits tasks of their own teams' projects
```

A REFUTED property comes with a counterexample (section 8); fix the rule or the
requirement, never the property, until everything is proved.  Read the assumptions: they are
the conditions under which the proofs say anything.

### Step 8: compare with what the old policies allowed

```bash
mls diff before.mls spec.mls
```

```text
# MLS access diff
**8 access change(s), 0 integrity change(s), 8 privilege change(s), 0 undecided**
...
- table 'team_members' is observed in the old version: what roles can do there is not modelled (row level security is off, or the table is not governed), so its access, integrity and privileges are not compared
...
- authenticated can now read rows of tasks that were not allowed before
  - before: `false`
  - after: `in_project(@uid, project_id)`
```

Every change in effect, with an example.  Go through them with whoever owns the requirements;
each one should be a sentence of step 5 or a mistake.  Here they are what was intended: the
new grants.  The old update policy on `profiles` was `to public`, so it also named `anon`, and
the new rules give `anon` no update; that is no change, since `@uid` is never set in `anon`'s
sessions (the skeleton's `unset for anon`) and the old policy admitted nothing for it.  The exit code is 2 when
anything changed, so a CI job can require a reviewed diff.

`team_members` is not compared: today it has no row-level security, so every app role with a
grant reads all of it, and after the deploy a user reads only their own memberships.  That is
the one change the diff cannot show.

### Step 9: see what the deploy will drop

```bash
mls drift spec.mls --dsn "$DATABASE_URL"
```

```text
...
unexpected: policy Public profiles are viewable by everyone. on profiles
unexpected: policy Users can update own profile. on profiles
...
drift: 90 item(s) (5 assumed, 9 foreign)
```

Before the deploy, drift is the list of what the deploy changes: the policies it drops
(`unexpected`), the ones it creates (`missing`), the grants it takes back, the CHECKs it rewrites
to MLS's `IS TRUE` form (`differs`).  It exits 1.  Had you skipped the fixes of step 4, it would
also list the bypass paths as `hardening`.

### Step 10: check the existing data

```bash
mls preflight spec.mls --dsn "$DATABASE_URL"
```

```text
pre-flight: OK, no existing row violates the new constraints
```

A row that violates a CHECK the deploy creates would make the deploy fail; preflight finds
those rows first, by key.

### Step 11: deploy

```bash
mls compile spec.mls --out deploy.sql
psql "$DATABASE_URL" --single-transaction -v ON_ERROR_STOP=1 -f deploy.sql
```

```text
NOTICE:  MLS drops policy Public profiles are viewable by everyone. on profiles: the spec does not declare it
NOTICE:  MLS drops policy Users can update own profile. on profiles: the spec does not declare it
...
```

One transaction: the old policies are dropped and the new ones created together, so there is
no moment when a table is open or closed by accident.  On an adopted table the script replaces
the whole policy set, says which policies it drops, and replaces a CHECK of the same name whose
definition differs, with a notice that quotes both.  On Supabase, run it as `postgres` (the SQL
editor, or a migration).

### Step 12: confirm that drift is clean and every table proved

```bash
mls drift spec.mls --dsn "$DATABASE_URL"
```

```text
...
foreign: constraint tasks_project_id_fkey on tasks
assumed: table tasks: row level security is not forced; the owner postgres bypasses the policies and is trusted
...
drift: none, the live schema matches the spec (5 assumed, 9 foreign)
```

```bash
mls status spec.mls --dsn "$DATABASE_URL"
```

```text
profiles: proved (P5, P6)
projects: proved (P1, P3)
tasks: proved (P2, P4, P9)
team_members: proved (P8)
teams: proved (P7)
status: 5 proved
```

Drift lists what the spec assumes and what it leaves alone, and exits 0.  Run it from CI against
production from now on: a policy someone adds by hand, a view created without `security_invoker`,
a grant, all show up.  From here on the spec is the source of truth, and changes go through
`mls diff` and `mls migrate` (section 11).

### Step 13: rollback

The old behaviour is `before.mls`.  Deploying it restores the old policies (under the names MLS
gives them, with the same effect) and drops the new ones:

```bash
mls compile before.mls --out rollback.sql
psql "$DATABASE_URL" --single-transaction -v ON_ERROR_STOP=1 -f rollback.sql
```

```text
...
NOTICE:  MLS drops policy tasks_of_team on tasks: the spec does not declare it
...
```

`team_members` was not governed before, so `rollback.sql` leaves it alone: put it back as it was.

```bash
psql "$DATABASE_URL" -c "drop policy own_memberships on team_members; drop policy mls_rel_team_members_authenticated_1 on team_members; alter table team_members disable row level security"
mls drift before.mls --dsn "$DATABASE_URL"
```

```text
...
drift: none, the live schema matches the spec (4 assumed, 9 foreign)
```

The fixes of step 4 stay: they close holes the old setup had.  To deploy again, fix what made you
roll back and start from step 7; the script is safe to rerun on the adopted tables.  If the
database is in a state none of this describes, restore the policies and grants from the dump of
step 1.

The spec the starter ends with is `examples/starter_takeover.mls`.  Section 10.1 has the details
of the import: what each mode means, the `keep` import that lifts the old policies, the
assumptions the proofs carry, and the bypass paths.

## 4. Starting from nothing: a ten-minute tour

This section builds a spec from nothing for a small team-notes app, one requirement
at a time: the tables are MLS's own (`owned`), so the spec declares them and the compiled script
creates them.  You need no database: everything here runs on your machine in seconds.  Every output shown is
what `mls` actually prints, trimmed only where marked.  The finished spec is
`examples/team_notes.mls`, and the test suite replays this tour on it, so the outputs stay
current.

### Step 1: one rule, one guarantee

The requirement: *members of a team can read the team's notes.*  Save this as `notes.mls`:

    mls 0.1

    identity session_setting { uid: app.uid uuid }
    roles authenticated

    table members owned {
      user_id uuid not null,
      team_id int not null;
      primary_key (user_id, team_id)
    }

    table notes owned {
      id int not null,
      team_id int not null,
      author_id uuid not null,
      body text not null;
      primary_key (id)
    }

    relation member_of = members(user_id, team_id)

    rules {
      R1 policy member_read on notes: authenticated select permissive using member_of(@uid, team_id)
    }

    properties {
      P1 tenant_isolation notes: team_id in member_of(@uid) for select description 'a user only reads the notes of their own teams'
    }

Reading it from the top: the current user's id is the session setting `app.uid`, which your
application sets on each connection, and is called `@uid` (section 9 has the other ways to say who
the user is).  There are two tables.  `relation member_of` says that the `members` table, read
as (user, team) pairs, is a membership relation, so `member_of(@uid, team_id)` means "the
current user is a member of this row's team".  `R1` is a rule, the thing that gets enforced.
`P1` is a property, the thing that gets *proved*: whatever the rules end up being, a user only
ever reads notes of teams they belong to.

```bash
mls check notes.mls
```

```text
notes.mls: OK
```

```bash
mls prove notes.mls
```

```text
# MLS proof report

**1 proved, 0 refuted, 0 unknown**

## Assumptions
...
### P1 (tenant_isolation): PROVED — a user only reads the notes of their own teams

- PROVED: select as authenticated: r.team_id ∈ member_of[key]
```

With one rule that is unsurprising.  The value comes when the rules grow.

### Step 2: a second policy, and the first mistake

The next requirement: *team admins can read every note of their team.*  Add an `admins` table
and a relation for it next to the others:

    table admins owned {
      user_id uuid not null,
      team_id int not null;
      primary_key (user_id, team_id)
    }

    relation admin_of = admins(user_id, team_id)

and a second policy under `R1`:

      R2 policy admin_read on notes: authenticated select permissive using admin_of(@uid, team_id)

This is exactly what you would write by hand, and it looks harmless.  Prove again:

```bash
mls prove notes.mls
```

```text
**0 proved, 1 refuted, 0 unknown**
...
### P1 (tenant_isolation): REFUTED — a user only reads the notes of their own teams

- REFUTED: select as authenticated: r.team_id ∈ member_of[key]
  counterexample:
  - context: uid = uuid#0
  - r (notes): team_id = 1
  - admin_of = {(uuid#0, 1)}
  - member_of = {∅}
```

The counterexample is a complete, concrete situation: a user `uuid#0` (a stand-in for some
UUID) is an admin of team 1 but a member of no team (`{∅}` is an empty relation), and can read
a note of team 1.  Nothing in the spec says admins are members, so R2 lets an outsider in.
This is the first story of section 1, caught before it shipped.  `mls prove` exits with code 2
whenever something is refuted, so in CI this fails the build.

### Step 3: fix it, and let the lint have a say

There are two honest fixes, and choosing between them is a business decision, not a technical
one.  Either admins must be members, or P1 was the wrong promise.  Here, admins are members,
so say so with an *inclusion* rule, which compiles to a foreign key from `admins` to
`members`:

```
  R3 inclusion admin_is_member on admins: (user_id, team_id) in member_of on_delete restrict
```

```bash
mls prove notes.mls
```

```text
**1 proved, 0 refuted, 0 unknown**
...
### P1 (tenant_isolation): PROVED — a user only reads the notes of their own teams
```

The prover now uses the foreign key as a fact about every stored row, and P1 holds.  Now ask
the linter:

```bash
mls lint notes.mls
```

```text
subsumption: policy R2 (admin_read) is subsumed by policy R1 (member_read) on notes: every row it admits to authenticated, the other admits too
warning: notes.body (text): queries filtering on ~~ (LIKE), ~~* (ILIKE), ~ (regex), ~* (regex, case-insensitive), <, <=, >, >= cannot use an index before the row policy (operator is not leakproof); equality is leakproof
1 warning(s), 1 finding(s)
```

The finding is worth a second look.  Once every admin is a member, `admin_read` admits nothing
that `member_read` does not already admit: the requirement "admins read their team's notes"
was met before you wrote R2.  You can delete R2, or keep it as documentation; either way you
now *know*, rather than suspect.  (The warning is about performance, not safety: a
`LIKE` search on `body` cannot run ahead of the row policy.  Section 6.7 explains.)

### Step 4: a NULL, and the second mistake

The next requirement: *archived notes are hidden from everyone.*  Add a nullable column to
`notes`:

      body text not null,
      archived int;

and a *restrictive* policy, which Postgres ANDs on top of the permissive ones:

      R4 policy hide_archived on notes: authenticated all restrictive using not archived = 1

So far the properties only say what users must *not* see.  A spec that denies everything
satisfies all of those, so add the other direction too, a lower bound: *a member reads every
note of their team that is not archived*.  Notes that were never archived have `archived`
NULL or 0:

```
  P2 must_allow notes authenticated select: member_of(@uid, team_id) and (archived is null or archived = 0) description 'a member reads every note of their team that is not archived'
```

```bash
mls prove notes.mls
```

```text
**1 proved, 1 refuted, 0 unknown**
...
### P2 (must_allow): REFUTED — a member reads every note of their team that is not archived

- PROVED: select as authenticated: some row meets the condition
  ...
- REFUTED: select as authenticated: every row meeting the condition is admitted
  counterexample:
  - context: uid = uuid#2
  - r (notes): team_id = 3, archived = None
  - admin_of = {∅}
  - member_of = {(uuid#2, 3)}
```

A member of team 3 cannot read a note of team 3 whose `archived` is NULL (`None` in the
report).  `not archived = 1` is `not NULL`, which is NULL, and a policy denies on anything
but TRUE.  This is the second story of section 1.  Every note created without an explicit
`archived` value would have silently disappeared.

The fix is to say what NULL means:

```
  R4 policy hide_archived on notes: authenticated all restrictive using archived is null or archived <> 1
```

```bash
mls prove notes.mls
```

```text
**2 proved, 0 refuted, 0 unknown**
```

(Declaring the column `not null` would have been the other fix.)

### Step 5: compile

```bash
mls compile notes.mls
```

prints one SQL script.  The policies on `notes`:

    create policy "member_read" on "notes" as permissive for select to "authenticated"
      using (("team_id" = any (array(select "team_id" from "members" where "user_id" = (select nullif(current_setting('app.uid', true), '')::uuid)))));  -- R1
    create policy "admin_read" on "notes" as permissive for select to "authenticated"
      using (("team_id" = any (array(select "team_id" from "admins" where "user_id" = (select nullif(current_setting('app.uid', true), '')::uuid)))));  -- R2
    create policy "hide_archived" on "notes" as restrictive for all to "authenticated"
      using ((("archived" is null) or ("archived" <> 1)))
      with check ((("archived" is null) or ("archived" <> 1)));  -- R4

Each statement ends with the rule it came from.  The membership test has the one shape that
Postgres runs once per statement and drives from an index (the third story of section 1), and
the script adds that index.  It also adds the foreign key from R3, a policy that lets each
user see their own `members` and `admins` rows (the membership lookups need to read them), the
grants, and the hardening: row-level security forced on every table, so the owner obeys the
policies too.

### Step 6: read it back in English

The person who approves a change should not have to read either of the files above:

```bash
mls explain notes.mls
```

```text
# What the rules say

- **R1**: authenticated may read rows of notes where the row's team_id is among the current user's member_of.
- **R2**: authenticated may read rows of notes where the row's team_id is among the current user's admin_of.
- **R3**: Every row of admins with both user_id and team_id set has (user_id, team_id) listed in member_of (table members); such a member_of entry cannot be removed or changed while a row of admins refers to it.
- **R4**: authenticated may read and change rows of notes only where the row's archived is empty or the row's archived is not 1.

# What is guaranteed (properties)

- **P1**: Any row of notes a user can read has a team_id among the current user's member_of.
- **P2**: authenticated can read every row of notes where the row's team_id is among the current user's member_of and (the row's archived is empty or the row's archived is 0).
```

The second list is what gets approved.  Each sentence is a promise the solver has checked
against every possible database, not just the rows you happened to test with.

### What you just did

In six steps you wrote four rules and two properties, and the toolchain caught a privilege
leak and a NULL that hid rows, each with a concrete example small enough to read aloud in a
meeting.  You did not write SQL, and the SQL you got is the shape that stays fast.  The rest of
this guide is the same loop at a larger scale: section 5 names the parts you just used,
section 6 walks through a complete spec, section 7 has a recipe for most common requirements,
and section 8 is what to do the next time a proof comes back REFUTED.

## 5. How a spec is put together

The tour used most of the parts of a spec without naming them.  Here they are by name.  A
spec has a fixed skeleton and two lists:

    {
      "mls_version": "0.1",
      "identity":   { "adapter": "supabase", "context": { ... } },
      "roles":      ["authenticated"],
      "tables":     { ... },
      "relations":  { ... },       // membership relations: (key, value) projections of tables, or paths through keys
      "hierarchies": { ... },      // optional: trees of groups
      "opaques":    { ... },       // optional: named raw-SQL predicates
      "rules":      [ ... ],       // what is enforced
      "properties": [ ... ]        // what is proved about the rules
    }

The skeleton (identity, roles, tables, relations, hierarchies, opaques) mirrors the schema:
`mls import` reads it from a live database, or a developer writes it.  The rules, the properties
and any relation the schema lacks are the part an LLM can write from requirements (section 12).

**Rules** are of six kinds.  Each one compiles to exactly one Postgres mechanism:

| Kind | Says | Becomes |
|---|---|---|
| `policy` | which rows a role may select / insert / update / delete | `CREATE POLICY` |
| `check` | every stored row satisfies a predicate | `CHECK ((p) IS TRUE)` |
| `inclusion` | a pair of columns is a pair of a relation | composite foreign key, `ON DELETE RESTRICT` |
| `transition` | every update satisfies a predicate over old and new | `BEFORE UPDATE` trigger |
| `cardinality` | at most N rows per group value | trigger that locks the parent row and counts |
| `column_rule` | a role may read or write only these columns | column-level `GRANT` |

A rule that should hold on several tables carries `"applies_to"` instead of `"table"`: a
selector such as `{"has_column": ["tenant_id", "int"]}`, `{"tagged": "tenant"}` or `{"named":
["docs", "files"]}`.  `mls check` expands it into one concrete rule per matching table
(`R1.docs`, `R1.files`) before anything else looks at the spec, so proofs, DDL, diffs and
reports are always about concrete rules; `mls explain` prints the selector once with the tables
it matched.  A selector that matches nothing is an error, not an empty rule: that is how a
renamed column would otherwise switch a tenant policy off.  Add a table with the column later
and the rule covers it the next time `check` runs.  A rule's name may say `{table}`
(`{table}_team_read`), replaced by each table's name, and an opaque block may be declared `on each`
table rather than for one, so a helper call a database repeats on three hundred tables is one rule
and one block.  `mls import --fold` writes the policies a database repeats table by table this way,
and names the tables that have the rule's column but another rule; `mls explain --grouped` prints
the repeated rules once even in a spec that is not folded.

**Properties** are statements the solver proves about the rules.  They come in templates (tenant
isolation, column immutable, monotone in a relation, write ⊆ read, least privilege, invariant
preserved, role separation) plus two general ones: `custom` (an upper bound: every row a role can touch satisfies
a goal) and `must_allow` (a lower bound: every valid row meeting a condition is admitted).  A
good property set has both bounds: the upper bounds catch rules that grant too much, the
`must_allow`s catch rules that deny too much.

**Predicates** are small JSON trees over terms.  A term is a column (`{"col": "level"}`), a
context value of the current user (`{"ctx": "uid"}`), a constant (`{"const": 3}`) or, in
transitions and update conditions, an image column (`{"old": "tenant_id"}`, `{"new": "tenant_id"}`).
The predicate forms are `cmp`, `in`, `member`, `in_group`, `now_between`, `is_null`, `and`,
`or`, `not`, `lit` and `opaque`.  Their exact grammar and where each is allowed is in the
reference.

Two things about predicates matter from the start:

- **Three-valued logic.**  Every predicate means what the same expression means in SQL: a
  comparison with NULL is UNKNOWN, `and` and `or` propagate it the SQL way.  A policy *denies*
  on UNKNOWN; a check *passes* on UNKNOWN.  MLS does not paper over this; it normalizes the
  compiled objects so that every target admits a row exactly when the predicate is TRUE, and it
  makes you say what you mean about NULLs.  A nullable `owner_id` that must be a member is
  written `owner_id is null or member_of(owner_id, tenant_id)`, not the bare membership.
- **The fragment is deliberately small.**  Comparisons are `column op (context | constant)`,
  and `{"in": [column, [constants]]}` is shorthand for a disjunction of `=` (the checker expands
  it; the compiler emits one IN list).  Membership is `(context, column) ∈ relation`.  There are no joins, no subqueries, no
  arithmetic, no functions.  This is what makes every property decidable and every policy
  index-driven.  When you need more, you declare an `opaque` block and accept that proofs
  depending on it are conditional.

The JSON syntax is verbose by design (it is written by programs).  The same spec has a second,
terse syntax: one line per item, which `mls explain --terse` prints and this guide uses
when quoting rules.  The example above, rendered:

    mls 0.1
    comment 'Tenant-scoped documents with membership-based access, clearance levels, ...'

    identity supabase { uid: auth.uid uuid; clearance: jwt.claims.clearance int }
    roles authenticated

    table docs owned {
      id int not null,
      tenant_id int not null,
      owner_id uuid,
      level int not null,
      archived int;
      primary_key (id)
    }

    relation member_of = memberships(user_id, tenant_id)

    rules {
      R1 policy member_read on docs: authenticated select permissive using member_of(@uid, tenant_id) and level <= @clearance requirement 'REQ-1'
      R6 check level_range on docs: level >= 0 and level <= 3 requirement 'REQ-5'
    }

    properties {
      P1 tenant_isolation docs: tenant_id in member_of(@uid) for select, insert, update description '...'
    }

The two are views of one model: a construct exists when the model has it, and both syntaxes
get it in the same change.  The JSON stays the canonical serialization (what `mls schema`
describes, what the eval cases and every program hold); the terse form is what a person reads
in a diff or a transcript, and what `mls` reads from a `.mls` file (`mls fmt` converts either
way; every example has its `.mls` twin).  The grammar is in the reference, §13.

## 6. A complete example: tenant-scoped documents

`examples/tenant_docs.mls.json` is a small multi-tenant document store on Supabase.  Three tables:

- `memberships (user_id uuid, tenant_id int)`, primary key on both: who belongs to which tenant;
- `admins (user_id, tenant_id)`: who administers which tenant;
- `docs (id, tenant_id, owner_id uuid null, level int, archived int null)`.

Two relations name the membership tables as `(key, value)` pairs:

    "relations": {
      "member_of": {"table": "memberships", "key": "user_id", "value": "tenant_id"},
      "admin_of":  {"table": "admins",      "key": "user_id", "value": "tenant_id"}
    }

Identity is Supabase: the current user is `auth.uid()` and a `clearance` claim from the JWT.

    "identity": {
      "adapter": "supabase",
      "context": {
        "uid":       {"source": "auth.uid",             "type": "uuid"},
        "clearance": {"source": "jwt.claims.clearance", "type": "int"}
      }
    }

### 6.1 The rules

Here is the whole rule set as `mls explain --terse` prints it (the `rules` block of the terse
syntax, reference §13):

    R1 policy member_read on docs: authenticated select permissive using member_of(@uid, tenant_id) and level <= @clearance requirement 'REQ-1'
    R2 policy admin_read on docs: authenticated select permissive using admin_of(@uid, tenant_id) requirement 'REQ-2'
    R3 policy member_insert on docs: authenticated insert permissive check member_of(@uid, tenant_id) and level <= @clearance requirement 'REQ-3'
    R4 policy member_update on docs: authenticated update permissive using member_of(@uid, tenant_id) check member_of(@uid, tenant_id) and level <= @clearance requirement 'REQ-3'
    R5 policy not_archived on docs: authenticated all restrictive using not archived = 1 requirement 'REQ-4'
    R6 check level_range on docs: level >= 0 and level <= 3 requirement 'REQ-5'
    R7 inclusion owner_in_tenant on docs: (owner_id, tenant_id) in member_of on_delete restrict requirement 'REQ-6'
    R8 inclusion admin_is_member on admins: (user_id, tenant_id) in member_of on_delete restrict requirement 'REQ-6'
    R9 transition tenant_immutable on docs: new.tenant_id = old.tenant_id requirement 'REQ-7'

Read them as Postgres does: the permissive policies of a command are OR-ed, and the restrictive
ones are AND-ed on top.  So a member reads a document if its tenant is one of theirs and its
level is within their clearance, *or* if they administer its tenant; and in either case only if it
is not archived.  Nobody can delete: there is no delete policy, and a command with no permissive
policy is denied.

The JSON of R1 is what the terse line abbreviates:

    {
      "id": "R1", "requirement": "REQ-1",
      "kind": "policy", "name": "member_read", "table": "docs",
      "role": "authenticated", "command": "select", "mode": "permissive",
      "using": {"and": [
        {"member": {"relation": "member_of", "key": {"ctx": "uid"}, "value": {"col": "tenant_id"}}},
        {"cmp": [{"col": "level"}, "<=", {"ctx": "clearance"}]}
      ]}
    }

The `requirement` field is free text: a pointer back to the business requirement the rule
implements.  The LLM loop fills it in; nothing else reads it.

Note R5.  `archived` is nullable.  `not archived = 1` is UNKNOWN when `archived` is NULL, and a
policy denies on UNKNOWN, so a document with `archived` NULL is invisible to everyone.  Whether
that is what you want is a business question; MLS makes it a visible one (the `must_allow`
properties below answer it).

### 6.2 The properties

    P1 tenant_isolation docs: tenant_id in member_of(@uid) for select, insert, update
    P2 column_immutable docs: tenant_id
    P3 monotone_in: member_of
    P4 invariant_preserved: R6; R7; R8
    P5 write_subset_read docs
    P6 least_privilege: authenticated docs[select, insert, update]; authenticated memberships[select]; authenticated admins[select]
    P7 must_allow docs authenticated select: member_of(@uid, tenant_id) and level <= @clearance and not archived is null and archived <> 1
    P8 must_allow docs authenticated select: admin_of(@uid, tenant_id) and not archived is null and archived <> 1
    P9 must_allow docs authenticated insert: member_of(@uid, tenant_id) and level >= 0 and level <= 3 and level <= @clearance and owner_id is null and archived = 0
    P10 must_allow docs authenticated update: member_of(@uid, old.tenant_id) and old.archived = 0 and new.archived = 0 and new.tenant_id = old.tenant_id and new.id = old.id and new.owner_id is null and new.level >= 0 and new.level <= 3 and new.level <= @clearance

Every property carries a `description` in plain English; that sentence is the approval artifact.
`mls explain` (without `--terse`) renders each rule and property as a sentence too:

    - **P1**: Any row of docs a user can read, insert or update has a tenant_id among the current user's member_of.
    - **P5**: Whatever a user can insert into or update in docs, that user can also read.
    - **P7**: authenticated can read every row of docs where the row's tenant_id is among the
      current user's member_of and the row's level is at most the user's clearance and (not the
      row's archived is empty and the row's archived is not 1).

P1 is interesting because it is *not* obviously true from R1 alone: R2 lets an admin read a
document of a tenant they administer.  P1 holds because R8 says every admin pair is a member
pair, and the solver uses that foreign key as an assumption (stored rows satisfy every CHECK and
FK).  Delete the inclusion rule R8 and P1 is refuted with a counterexample.

P6 lists `select` on `memberships` and `admins` even though no policy mentions those tables.  A
policy that uses a relation reads the relation's table as the app role, so the compiler emits an
implicit policy and column grant on it, and least privilege must account for it.

P7 through P10 are the lower bounds.  P7 says: a member with enough clearance *can* read an
unarchived document of their tenant.  Note that it has to say `not archived is null`: with
`archived` NULL the row is invisible (R5 above), so a `must_allow` that did not exclude that case
would be refuted, and the report would show exactly the NULL row as the counterexample.  This is
how the NULL question in 5.1 gets answered and recorded.

### 6.3 Check

```bash
mls check examples/tenant_docs.mls.json
```

```text
examples/tenant_docs.mls.json: OK
```

The same spec in the terse syntax is `examples/tenant_docs.mls`; every command reads it the same
way (`mls check examples/tenant_docs.mls`), and `mls fmt` converts either way.
`check` validates the JSON against the pydantic model, type-checks every predicate, and enforces
the fragment (which predicate forms are allowed where).  It also runs the compiler's soundness
obligations, so a spec that passes `check` compiles.  Errors name the JSON path and, where
there is one, the fix:

```bash
mls check broken.json
```

```text
error at $.rules[0].using.and[1].cmp[0]: unknown column 'nope' of table 'docs'
  fix: one of: id, tenant_id, owner_id, level, archived
```

The same mistake in a terse file also says where in the text it is, at the atom, and quotes
the line; the path and the message are the ones the JSON gives:

```bash
mls check broken.mls
```

```text
error at $.rules[0].using.and[1].cmp[0] (broken.mls:32:103): unknown column 'nope' of table 'docs'
    R1 policy member_read on docs: authenticated select permissive using member_of(@uid, tenant_id) and nope <= @clearance
  fix: one of: id, tenant_id, owner_id, level, archived
```

`--json` gives the same as a list of `{code, path, message, fix, span}` objects (`span` is null
for JSON input).  The messages are written so that a program (an LLM in the generation loop)
can act on them.

### 6.4 Prove

```bash
mls prove examples/tenant_docs.mls.json
```

```text
# MLS proof report

**10 proved, 0 refuted, 0 unknown**

## Assumptions

- identity adapter 'supabase': Clients reach the database only through Supabase's API layer, which verifies the JWT before setting request.jwt.claims; direct database connections by untrusted clients are out of scope.
- trusted roles: the owner of the MLS schema and superusers bypass policies; the compiler forces RLS for owners, so only superusers (and roles granted BYPASSRLS outside MLS) remain trusted
- isolation level: no assumption (every construct is enforced by the engine on single rows)
- opaque blocks relied on: none
- Postgres versions validated by the differential tests: PostgreSQL 15, 16, 17, 18
- stored rows satisfy every CHECK and foreign key (constraints are created validated)
- invariant preservation uses only CHECKs, FKs and triggers as guards (policies are not trusted: trusted roles bypass them)

## Properties

### P1 (tenant_isolation): PROVED — a user only touches docs of tenants they belong to

- PROVED: select as authenticated: r.tenant_id ∈ member_of[key]
- PROVED: insert as authenticated: new.tenant_id ∈ member_of[key]
- PROVED: update as authenticated: new.tenant_id ∈ member_of[key]
...
```

Read the assumptions first; they are what the proofs are *about*.  Every report states the
identity adapter's trust assumption, which roles bypass the policies, the isolation level any
construct relies on, the opaque blocks relied on (their SQL in a section after the properties), and
the Postgres versions the templates were validated on.  On a large spec, assumptions many tables
share are one line each, with a count and the first five tables; `mls prove --all` names them all.
When verdicts rest on opaque blocks, the report opens with what depends on each helper function those
blocks call: its tables, the refutations that need it to return true, and the proofs conditional on
it, so you can see which one helper would settle the most if import could read it.

Each property expands into obligations, one per command and role (and for invariant preservation
one per table and statement kind, including deletes on referenced tables).  A `must_allow` has two
obligations: a witness (`some row meets the condition`, with an example row so you can see the
condition is satisfiable) and the bound itself (`every row meeting the condition is admitted`).

A refuted obligation comes with a counterexample rendered as a scenario: the context values, the
row (or old and new rows), and the membership facts.  Scenarios are concrete and small, and are
meant to be read by the person who approves the properties.  `--format json` gives the same
report as data; `--timeout` bounds the solver per obligation (default 20 s), and an obligation
that times out is reported UNKNOWN, never PROVED.

### 6.5 Compile

```bash
mls compile examples/tenant_docs.mls.json
```

The output is one SQL script in fixed sections: preamble, roles, tables, checks, fks,
transitions, rls, policies, indexes, grants (hierarchies and cardinality limits add helpers and
their internal role).  Some excerpts, each with the rule it comes from in a trailing comment:

    -- ==== checks ====
    alter table "docs" add constraint "level_range" check ((("level" >= 0) and ("level" <= 3)) is true);  -- R6

    -- ==== transitions ====
    create function "mls_tr_docs_tenant_immutable"() returns trigger language plpgsql as $mls$
    begin
      if not ((new."tenant_id" = old."tenant_id") is true) then
        raise exception 'MLS transition tenant_immutable on docs violated' using errcode = 'check_violation';
      end if;
      return new;
    end $mls$;  -- R9

    -- ==== policies ====
    create policy "member_read" on "docs" as permissive for select to "authenticated"
      using ((("tenant_id" = any (array(select "tenant_id" from "memberships" where "user_id" = (select auth.uid())))) and ("level" <= (select (auth.jwt() ->> 'clearance')::integer))));  -- R1
    create policy "mls_rel_member_of_authenticated_1" on "memberships" as permissive for select to "authenticated"
      using (("user_id" = (select auth.uid())));  -- implicit:member_of:authenticated:1

    -- ==== indexes ====
    create index "mls_ix_docs_tenant_id_level" on "docs" ("tenant_id", "level");

    -- ==== grants ====
    grant select ("tenant_id", "user_id") on "memberships" to "authenticated";
    grant select on "docs" to "authenticated";

Things to notice:

- `CHECK ((p) IS TRUE)` and `IF NOT ((p) IS TRUE)`: the NULL normalization.  A CHECK that
  passed on UNKNOWN would let a row through that the policy would hide.
- Membership compiles to `col = any(array(select ...))` with the context value wrapped in
  `(select auth.uid())`.  That exact shape is the one Postgres turns into an InitPlan and an
  index condition; the alternatives are ten to a thousand times slower (`docs/design/FINDINGS.md`).
- The implicit policy `mls_rel_member_of_authenticated_1` on `memberships` is what lets the
  app role see its own membership rows, and only those, while RLS is forced on every table.
- The preamble refuses to run as an app role; the roles section strips `BYPASSRLS` and the
  ability to set `session_replication_role`; every table gets `FORCE ROW LEVEL SECURITY` so
  even the owner is subject to the policies.  `mls drift` verifies all of this on a live
  database.
- `TRUNCATE` is never granted and `DELETE` is granted only to roles with a delete policy.

`--out FILE` writes the script instead of printing it.

### 6.6 Test

```bash
mls test examples/tenant_docs.mls.json --versions 16
```

```text
[pg16] differential: <n> statements, outcomes {...}, <n> rows visible, 0 mismatches
```

The differential test deploys the compiled script into a scratch database, generates random
rows, membership facts and contexts, runs random statements as the app role, and compares every
outcome and every visible row with a concrete evaluator of the spec's semantics written in
Python.  A mismatch means the compiler and the semantics disagree, and the first ten are printed
with the statement, the context and both outcomes.

Without `--dsn` it starts a Docker container per Postgres major version (all four by default;
`--versions 16,17` to limit).  `--seed`, `--rows`, `--contexts` and `--ops` size the run.  Add
`--explain` to also load the tables at `--scale` rows (default one million) and assert from
`EXPLAIN (FORMAT JSON)` that every membership and comparison atom of every select policy is an
index condition and the table is not sequentially scanned.

You do not need to run `mls test` on every spec you write: the templates are what is tested, and
the repository's own `pytest -m pg` runs them on every version.  Run it when you want the
evidence for a particular spec, or when you add an `opaque` block (whose SQL the test executes
but cannot otherwise check).

### 6.7 Lint

```bash
mls lint examples/tenant_docs.mls.json
```

```text
0 warning(s), 0 finding(s)
```

The lint is hygiene, not safety: it never changes a verdict and always exits 0.  The warnings
are about performance: per column type, the operators that are not leakproof (`LIKE`, pattern
matching, most text operators), which Postgres will not evaluate before the row policy, so a
query filtering on them cannot use its index and falls back to filtering every visible row.
Equality is leakproof.  With `--dsn` it reads the catalog of the real server rather than the
static list.

The findings are about the shape of the policy set, the things a reviewer would otherwise spot
by reading the rules twice: a policy that never admits a row (`contradiction`), one that admits
only rows another policy already admits (`subsumption`), one whose removal changes nothing
(`redundancy`), and a column rule or a governed table that no permissive policy backs, or an
`observed` table that a selector or a tenant column suggests should be governed (`coverage`):

    subsumption: policy R11 (legacy_member_read) and policy R1 (member_read) on docs admit the same rows for authenticated: one of them is enough
    0 warning(s), 1 finding(s)

One finding comes before all of these, because it is about who can see data rather than the
shape of the rules: `exposure`, a role whose sessions never have a current user (any role every
context value is `unset for`, such as Supabase's `anon`) that is admitted rows anyway.  It says
whether that role reaches every row, rows chosen by their own data alone (a `published` flag, say),
or rows only an opaque block decides, which MLS cannot check; and it points out a policy whose
name speaks of another role:

    exposure: anon, whose sessions never have @uid, can select every row of invites: policy R41 (read_by_all_authenticated_users); the name of policy R41 says authenticated, but the policy applies to anon

A public catalogue is meant to be read this way; a table of invitations usually is not.  Either
narrow the policy to the role it was meant for, or, if the access is intended, leave it: the
finding is a prompt to look, not an error.

The order, the hints (such as the policy-name one above) and the fix lines come from a content
pack, a TOML file of judgments kept apart from MLS's facts; the built-in `default` pack is used
unless you name another with `--pack` (or `--pack none` for the facts alone; REFERENCE §15 has the
format, so you or an LLM can write one).  Two more are built in: `tenant_isolation` (with `mls prove
--pack tenant_isolation --param tenant_column=team_id --param membership=member_of`, every table
with the column must keep its rows to their tenant's members) and `api_functions` (with `mls lint
--dsn --pack api_functions`, a callable function that picks rows by an id its caller passes is
named a caller-supplied identity).  The `default` pack puts the findings most serious
first: `exposure`, then with `--dsn` `bypass` (a view or function
that reaches a table's rows without its policies, as `mls drift` reports it), `membership` (a user
who can add themselves to a membership, or set their own role, and so grant themselves whatever
it grants), `claim` (a policy that trusts a claim the user sets, such as Supabase's
`user_metadata`, or an email address, sound only under the identity service's settings, which
it lists), with `--dsn` `definer` (a SECURITY DEFINER function that does not pin its
`search_path`), `opaque` (one opaque condition, usually a helper the import could not read, shared by
twenty tables or more, reported once), then `contradiction`, `subsumption`, `redundancy` and
`coverage`, and the warnings last.  On an
imported schema of a thousand tables there can be thousands of lines, so each kind shows its
unconditional lines (a role reaching every row, say) and then at most five in all, and says how
many more there are at each level, and many warnings collapse to a count per column type;
`mls lint --all` lists everything, and `--json` always does, with the pack's annotations apart from
the facts.  In CI, `mls lint --fail-on exposure:unconditional` exits 2 when a role with no current
user reaches every row of a table; a pack can make that its default with `fail_on`.

To see what a role can reach without reading every rule, ask `mls roles`.  It reads the rules
(no proofs, so it answers at once) and prints a line per role, or with `--role` a line per table
that role reaches:

```bash
mls roles spec.mls --role anon
```

```text
invites: select every row
posts: select some rows
anon: reads 2 tables, writes no table; every row of 1 table; its sessions never have @uid
```

To ask whether access depends on a column across the schema (does what each role reaches change
with `team_id`?), use `mls depends spec.mls --column team_id`: per table, role and command it
answers `dependent`, `independent`, `opaque` (only through an opaque block reading the column) or
`no access`.

Both read the rules.  A function that runs as its owner and reads a table without its policies is
outside them; give either command `--dsn` and it also lists, per role, the functions it can call,
the tables they reach and what their filters compare, so `mls depends --column team_id --dsn` says
whether such a function picks rows by `team_id`, and by what.

The questions are put to the solver on the same three-valued encoding as the proofs, which
matters: `level < 1 or level >= 1` is a tautology in two-valued logic and UNKNOWN on a NULL
level, so it subsumes an owner policy only when the column is NOT NULL.  When the LLM loop
(§12) repairs a rule set, the findings go into the repair prompt as hints.

To say that two roles never reach the same row, use the `role_separation` property, which is
proved like any other: *No row of approvals can be updated by both requester and approver.*

The lint never fails a build.  When a finding is something CI should hold you to, turn it into a
property.  For the `exposure` finding that is `no_access`: *anon can reach no row of any table,
except: read products.*  It is proved like any other, so `mls prove` exits 2 the day a policy opens
another table to signed-out visitors.  You need not write the first ones yourself: `mls suggest`
drafts a `no_access` for each role without a current user (excepting what it reaches today), a
`least_privilege` with today's grants, and a `tenant_isolation` for each table whose policies read
a membership of the current user, and `mls import --suggest-properties` appends them to an
imported spec:

```bash
mls suggest spec.mls
```

```text
S1 no_access anon except products[select] baseline description 'anon reaches no table beyond what it reaches today'
S2 least_privilege: anon products[select]; authenticated orders[select, insert]; authenticated products[select] baseline description 'no role gets a privilege beyond what it has today'
S3 tenant_isolation orders: team_id in member_of(@uid) for select description 'a user reads only the rows of orders whose team_id is theirs by member_of'
```

The first two are *baselines*: recorded from the spec as it is, they hold by construction and
refute any later change that widens access, but they do not say today's access is right, so `mls
status` shows a table they alone cover as `baseline`, not `proved`.  Each exception is a note on
stderr naming the rules that force it, every-row ones first: read them as a to-do list and narrow
the rules where today is wrong.  `--strict` drafts `no_access` without exceptions instead, refuted
wherever the role reaches rows, each counterexample a row to look at; it replaces a baseline
`no_access` the spec already has for the role.  The report ranks those refutations: `unconditional`
ones (every row) first, then `conditional`, then `opaque` ones, which need an opaque block to
return true and may not be real; `mls prove --fail-on refuted:unconditional` fails a CI run only on
the first kind.  A suggested
`tenant_isolation` may be refuted, and its counterexample is the row to look at.  `mls suggest
--out spec.mls` writes the spec with them added.

## 7. Recipes

Most access requirements are one of a dozen shapes, and most of them start from something the
schema already has: an owner column, a membership table, a helper function the old policies
call, a soft-delete column.  Each recipe below names what you have, gives the terse lines that
implement the requirement and, where there is one, a property that pins it down.  The tables
are the Supabase starter's of section 3 (`projects` with an `owner_id` and a `team_id`,
`team_members`, `tasks`) and small ones in the same style; every recipe checks and proves as
shown.

**You have `projects.owner_id → auth.users`.**  The owner is the user whose id is in the row:

    R1 policy owner_all on projects: authenticated all permissive using owner_id = @uid
    R6 transition owner_fixed on projects: new.owner_id = old.owner_id
    P2 must_allow projects authenticated select: owner_id = @uid and deleted_at is null description 'the owner reads their live projects'

`@uid` is `auth.uid()` on Supabase (section 9); the foreign key to `auth.users` stays where it
is, listed by drift as foreign.  Give the owner `select` as well as the write (`all`): an update
or a delete finds its rows through the select policies, so an owner who cannot read a row
cannot edit it either.  The transition keeps an owner from giving a project away (a policy cannot say that:
it sees the new row, not the change).

**You have a membership table.**  `team_members (team_id, user_id)` with both key columns
referring to their tables is what `mls import` turns into a relation; written by hand:

    relation team_members = team_members(user_id, team_id)
    R2 policy member_read on projects: authenticated select permissive using team_members(@uid, team_id)

The relation is keyed by the user, so `team_members(@uid, team_id)` reads "the current user is
a member of the row's team", compiled to one indexed subquery evaluated once per statement.  A
policy *on* `team_members` may read the `team_members` relation too ("a member sees every
membership of their teams"), and so may two tables' policies that read each other (members read
their teams through `team_members`, the team's owner manages `team_members` through a relation
over `teams`).  As plain subqueries Postgres would apply a table's policies inside themselves
and refuse every query on it ("infinite recursion detected in policy"), so the compiler reads
exactly those memberships through a helper function, `mls_lookup_<relation>`, which reads the
relation without the policies and runs once per statement.

**A row belongs to the owner of its parent.**  `candidates.interview_id → interviews.user_id`:
the owner of an interview manages its candidates.  The pair `(user_id, id)` of `interviews` is
unique because `id` is its primary key, so it is a relation as it stands:

    relation interview_owner = interviews(user_id, id)
    R5 policy owner_manages_candidates on candidates: authenticated all permissive using interview_owner(@uid, interview_id)

The compiled policy is `interview_id = any (array(select id from interviews where user_id =
...))`, and the owner may read the `(user_id, id)` of their interviews (the compiler's policy
`mls_rel_interview_owner_authenticated_1`).  A hand-written `exists (select 1 from interviews
where interviews.id = candidates.interview_id and interviews.user_id = auth.uid())` is what
`mls import` reads as this relation, and an `exists` that joins its way up (`from sessions join
interviews on ...`) as a composed relation through the join.  An inclusion rule into such a
relation compiles to a foreign key onto the pair, and the compiler adds the unique constraint on
exactly the pair that a foreign key references (`mls_key_interviews_user_id_id`).

**Only some members count.**  `organization_members (user_id, org_id, role)`, and only owners
and admins manage the projects.  Give the relation a condition on the table's own columns:

    relation org_admin = organization_members(user_id, org_id) where role in ('OWNER', 'ADMIN')
    R6 policy admin_manages_projects on projects: authenticated all permissive using org_admin(@uid, org_id)

The pair is in `org_admin` when the row exists and the condition is true for it; a NULL role
leaves the row out.  The condition reads only that table's columns and constants.  A relation
with a condition is used like any other in policies and properties, and as the start of a
composed relation (`org_admin . projects(org_id, id)`: the projects of the orgs a user
administers); it cannot be the target of an inclusion rule, a hierarchy's members, or appear in
an invariant.  When the key column is of an enum type the key is a label, with no user in it:
`relation session_state = sessions(status, id)` read as `session_state('IN_PROGRESS',
session_id)` is "the session is in progress".

**Your policies call `is_admin()`.**  Read the function's body.  Usually it looks a row up in a
table keyed by the user, such as `team_admins (team_id, user_id)`; that table is then a
relation, and the prover can reason about it:

    relation admin_of = team_admins(user_id, team_id)
    R3 policy team_admin_edit on projects: authenticated update permissive using admin_of(@uid, team_id)
    P1 custom projects authenticated update old: owner_id = @uid or admin_of(@uid, team_id) description 'only the owner or a team admin edits a project'

When the function does something the language cannot say, keep it as an `opaque` block with the
inputs it reads:

    opaque is_admin on projects (@uid) relations () sql $$ public.is_admin() $$
    R4 policy admin_read on projects: authenticated select permissive using opaque(is_admin)

It is enforced like any policy expression, and the prover treats it as an unknown: every proof
that depends on it says `conditional on opaque blocks: is_admin`, and the report quotes its SQL.
A proof that holds whatever the block returns (the `deleted_at` recipe below, a lower bound met
by another policy) is not marked: the prover checks which proofs need the block.
If the function is `SECURITY DEFINER`, drift lists it as a bypass path when app roles may call
it.  A policy calls it as the user who runs the query, so revoking it from the app roles would
break the policy: review its body and assume the path on the table it reads instead
(`assume ('bypass function is_admin()')`).

**You have a `deleted_at` column.**  Soft-deleted rows disappear for everyone, whatever the
other policies grant:

    R5 policy hide_deleted on projects: authenticated select restrictive using deleted_at is null
    P3 custom projects authenticated select new: deleted_at is null description 'a deleted project is never read'

A restrictive policy is ANDed with the permissive ones, so a later grant cannot bring deleted
rows back; `deleted_at is null` says what NULL means, which `not deleted` on a boolean would
not (section 4, step 4).

**You have a `team_id` on every table.**  A *selector* writes the rule once and applies it to
every table with the column:

    R1 policy team_read applies_to has_column(team_id int): authenticated select permissive using member_of(@uid, team_id)

`mls check` expands it into `R1.posts`, `R1.comments`, and so on.  Look at the list `mls
explain` prints.  A selector that reaches the membership table itself is refused there, for the
reason of the membership recipe; restrict it with `tagged(tenant)` and `tags (tenant)` on the
tables you mean, or `named(posts, comments)`.  A selector that matches no table is an error, so
renaming a column cannot quietly switch a policy off.

**You have an `author_id`: only the author edits, and cannot give the row away.**

    R2 policy author_update on posts: authenticated update permissive using author_id = @uid and member_of(@uid, team_id)
    P3 write_subset_read posts description 'a user can read back every post they edit'

An update policy without `check` uses its `using` for the new row as well, so the edited post
must still belong to the editor and to one of their teams.  `write_subset_read` catches the
classic mistake of an edit policy broader than the read policy.

**A column never changes once set.**

    R3 transition author_fixed on posts: new.author_id = old.author_id
    P2 column_immutable posts: author_id description 'a post never changes author'

A transition is a trigger, so it binds every role, the table owner included, which a policy
does not.

**A state that only moves forward.**

    R4 transition final_stays_final on posts: old.status <> 'final' or new.status = 'final'

**You have a `status` column with a closed set of values.**

    R5 check known_status on posts: status in ('draft', 'review', 'final')

Compiles to `CHECK (... IS TRUE)`, so a NULL `status` would be rejected, not waved through.
(Here the column is `not null` anyway.)

**At most N rows per parent.**

    R6 cardinality posts_per_team on posts: team_id -> teams max 100

`teams` must have a single-column primary key of `team_id`'s type.  The compiled trigger locks
the parent row before counting, which is what makes the limit hold with concurrent inserts.
That argument holds under READ COMMITTED, and the proof report says so: under REPEATABLE READ
the count would read a stale snapshot.

**Anonymous visitors see published rows inside a time window, and only some columns.**

    roles authenticated, anon
    ...
    R7 policy public_read on posts: anon select permissive using published = true and now_between(visible_from, visible_until)
    R8 column_rule on posts: anon read id, status
    P4 custom posts anon select new: published = true description 'an anonymous visitor only reads published posts'

`now_between` treats a missing or NULL bound as open.  A column rule is per role, not per row:
if a column should be visible on some rows and not others, it belongs in its own table with
its own policies (section 15).

**Archived rows are hidden from everyone.**  See step 4 of the tour, and say what NULL means.

**Two roles never act on the same row.**  A request is edited by its requester while it is a
draft, and decided by an approver once submitted.  (This spec uses the `pg_roles` adapter,
where `@user` is `current_user`; section 9.)

    R1 policy request_edit on approvals: requester update permissive using requested_by = @user and state = 'draft'
    R2 policy approve on approvals: approver update permissive using state = 'submitted' check state = 'approved' or state = 'rejected'
    S1 role_separation approvals update: requester | approver description 'no request can be edited both by a requester and by an approver'

**Access flows down a tree of groups.**  A user sees the files of their groups and of every
group below them:

    hierarchy org = groups id id parent parent_id depth depth max_depth 3 members group_member
    R1 policy group_read on files: authenticated select permissive using in_group(org, @uid, group_id)

The tree has a declared maximum depth, which is what keeps the proofs exact.
`examples/org_tree.mls` is the complete spec.

**You have `tasks.project_id → projects.team_id → team_members`.**  Ownership is two or three
tables away, and no `team_id` on `tasks`.  Compose the relation instead of copying the
column:

    relation member_of = team_members(user_id, team_id)
    relation in_project = member_of . projects(team_id, id)
    relation in_task = member_of . projects(team_id, id) . tasks(project_id, id)
    R2 policy member_reads_tasks on tasks: authenticated select permissive using in_project(@uid, project_id)
    R4 policy member_reads_comments on comments: authenticated select permissive using in_task(@uid, task_id)
    P1 tenant_isolation tasks: project_id in in_project(@uid) for select

Each step must go through a key (`projects.id` is its primary key), so a step is a lookup, not
a join; that keeps the proofs exact and the compiled policy one indexed subquery per level.  At
most three steps.  The compiler also lets the role read the `(team_id, id)` of the projects
it reaches (a policy `mls_rel_in_project_h1_authenticated_1` on `projects`), since the nested
subquery runs as the user.  A step through a column that is not a key is refused; then use a
membership table, or copy the column onto the child table with an inclusion rule.  Moving a
project to another team moves its tasks with it; if that should not happen, add a transition
on `projects`.  `examples/team_tasks.mls` is the complete spec, and `mls import` reads a
hand-written nested `in (select ...)` policy as a composed relation.

**Something the language cannot say.**  Declare an `opaque` block with the raw SQL and the
columns and context values it reads (reference §8).  It is enforced like any other policy
expression, but the prover treats it as an unknown, so every proof that depends on it says
so.  Keep opaque blocks few and small.

**Every grant deserves a lower bound.**  Upper-bound properties (`tenant_isolation`, `custom`,
`least_privilege`) say what must *not* happen, and a spec that denies everything satisfies
all of them.  For each thing a requirement says a user *can* do, add a `must_allow`, as in
step 4 of the tour.  That is how you find out that a rule is narrower than you meant.

## 8. When a proof fails

A REFUTED property comes with a counterexample: one small, concrete database state in which
the property is false.  Read it as a story.

    - context: uid = uuid#2                      who is asking (every context value)
    - r (notes): team_id = 3, archived = None    the row in question (old and new for an update)
    - admin_of = {∅}                             the facts in each relation; {∅} is empty
    - member_of = {(uuid#2, 3)}

`uuid#0`, `uuid#1` and so on are distinct, otherwise arbitrary UUIDs.  `None` is NULL.  A
context value declared `optional` reads `uid not set` for a caller who lacks it.  Columns
the solver did not need are usually left out.  `mls diff` and the LLM loop print the same
scenario as an English sentence.

Then decide which of three things is wrong.  The solver cannot decide this for you, and it is
the most useful question the toolchain asks:

1. **The rule is wrong.**  The counterexample shows a user doing something the business would
   not allow.  Fix the rule (tour, step 4).
2. **The property is wrong.**  The counterexample is fine by the business: the promise was
   stated too broadly.  Fix the property, and record why; a property you weaken is a decision
   someone should sign off on.
3. **A fact is missing.**  The counterexample is a database state that should never exist,
   like an admin who is not a member (tour, step 3).  State the fact as a rule (an
   `inclusion`, a `check`, a `transition`) so that Postgres enforces it and the prover may
   rely on it.  Only state facts that are true of your data: `mls preflight` counts the
   existing rows that violate a new constraint before you deploy it (section 11.2).

Some other outcomes:

- **A `must_allow` whose first obligation (`some row meets the condition`) is refuted.**  The
  condition can never be true, usually because it contradicts a `check` rule.  The property
  is vacuous; fix the condition.
- **UNKNOWN.**  The solver ran out of time (`--timeout`, 20 seconds per obligation by default).
  UNKNOWN is never counted as PROVED.  Raise the timeout.
- **Rows vanish after deploying, and every property is proved.**  Then nothing says those rows
  should be visible.  Write the `must_allow` that does; its counterexample will show you the
  row, very often one with a NULL in it.

`mls check` errors come before any of this.  Each one gives the JSON path, the place in the
`.mls` file, the line, and the allowed alternative.  Two of them:

```bash
mls check posts.mls
```

```text
error at $.rules[1].using.and[1].not (posts.mls:39:100): negated membership of a column in a policy's using is an anti-join and cannot be index-driven
    R2 policy author_update on posts: authenticated update permissive using author_id = @uid and not member_of(@uid, team_id)
  fix: restate positively, negate one that reads no column of the row (a constant value, or `_` for some value), move the test to the policy's check (an insert or update tests the written row only), or wrap it in an opaque block
```

```bash
mls check posts.mls
```

```text
error at $.rules[0].applies_to (posts.mls:38:34): rule 'R1' applies to no table (has column tenant_id of type int)
    R1 policy team_read applies_to has_column(tenant_id int): authenticated select permissive using member_of(@uid, team_id)
  fix: declare a table the selector matches, or name the table with "table"
```

They are written to be acted on by a program as much as by a person: the LLM loop (section
12) feeds them back to the model.

## 9. Identity: who the current user is

A policy's context values (`@uid`, `@clearance`) come from an identity adapter.  The adapter
decides how a name becomes SQL and what has to be true outside the database for the policy to
mean anything.  Four adapters ship:

**`session_setting`.**  `app.<name>` is a session setting read with
`current_setting('app.<name>', true)` and cast to the declared type.  A setting that is
absent or empty is NULL, so every comparison with it is UNKNOWN and the row is denied: no
context set, denied.  Any client with a direct connection can `SET` it, so the adapter states
its trust assumption in every proof report, `explain` and diff: clients cannot execute `SET`
on `app.*`; the setting is established by a trusted path (a pooler, a `SET LOCAL` inside a `SECURITY
DEFINER` entry point, or the application's connection layer) that no untrusted client reaches.
`mls drift` checks the two ways that path leaks into the database: an app role that may execute
a function whose body sets `app.*`, and an `ALTER ROLE ... SET app.*` default on an app role.
The tour's spec (`examples/team_notes.mls`) and the document store
(`examples/session_docs.mls.json`) use this adapter.

**`pg_roles`.**  `current_user` is the identity (type `text`).  No external assumption: Postgres
authenticated the session.  Use this when every user is a database role, or when a connection
pooler sets the role per request with `SET ROLE`.

**`supabase`.**  `auth.uid` is the user id (`(select auth.uid())`, type `uuid`) and
`jwt.claims.<name>` is a JWT claim (`(select (auth.jwt() ->> 'name')::type)`), and
`jwt.claims.app_metadata.role` a nested one (`auth.jwt() -> 'app_metadata' ->> 'role'`).  The trust
assumption, stated in every proof report, is that clients reach the database only through
Supabase's API layer, which verifies the JWT.  A direct connection as `authenticated` with a
forged claim is outside the model.

**`trusted_function`.**  The value is the result of a function without arguments that you
trust to return the current user: `identity trusted_function { uid: app_public.current_user_id
uuid md5 '<hex>' }` compiles to `(select app_public.current_user_id())`.  graphile/starter's
`current_user_id()`, which looks the user up from a session id the API server sets, is the
example.  The proofs trust the function as it was when the spec was written, so the spec pins its
body with an md5 (`mls import` writes it), and `mls drift` reports a changed body, return type or
volatility, and an app role as its owner.  A NULL result denies, as a missing setting does.

`now` is a built-in context value in every adapter (the transaction start time), used by
`now_between`.

Choose the adapter once.  `mls migrate` refuses to change it, because every policy would change
meaning at the same time.

## 10. Deploying the DDL

The compiled script is idempotent for roles (`create role` if missing) but not for owned tables
and their policies: it is the *initial* deployment.  Run it as the role that will own the objects, in a
transaction:

    mls compile spec.mls.json --out deploy.sql
    psql "$DSN" --single-transaction -v ON_ERROR_STOP=1 -f deploy.sql

The owner must not be an app role (the preamble checks).  On Supabase run it as `postgres`
through the SQL editor or a migration.  `postgres` is not a superuser there, and the script is
tested as it on Supabase's own image: the roles `authenticated` and `anon` already exist and are
already hardened, so the script leaves them alone.  Supabase grants every new table to `anon`,
`authenticated` and `service_role`; the script takes those grants back from the roles your spec
does not use (usually `anon`) and keeps `service_role`, whose key your backend uses to bypass
row-level security.  Every proof report says so: `service_role` is a trusted role.

After deploying, confirm the live database matches the spec:

```bash
mls drift spec.mls.json --dsn "$DSN"
```

```text
drift: none, the live schema matches the spec
```

`drift` deploys the spec into a shadow schema in a transaction it rolls back, snapshots both
catalogs and compares them.  It reports missing objects, unexpected objects on MLS tables (a
hand-added policy, a trigger), definitions that differ (an edited expression, a constraint left
NOT VALID, a changed grant) and hardening violations (an app role with `BYPASSRLS`, RLS not
forced, a login-capable `mls_internal`).  On an adopted table (section 10.1) it also lists, without
failing, the objects MLS did not create and the hardening the spec assumes.  Run it from CI
against production; it needs only read access to the catalog plus the ability to create and roll
back the shadow schema (and, before the first deploy, CREATEROLE for the roles the deploy will
create).

### 10.1 Adopting an existing schema

MLS does not have to create the tables it governs.  A table declares its `mode`:

- `owned` (the default): MLS creates it, hardens it, and everything on it that the spec did not
  produce is drift.
- `adopted`: the table exists.  Its columns and keys are described in the spec as they are in
  the catalog, and MLS adds rules to it: policies, constraints, triggers, indexes, grants, and
  `ENABLE ROW LEVEL SECURITY`.  What MLS would do to an owned table but cannot do to one it did
  not create (force row-level security, change the owner) is either already in place, and drift
  verifies it, or stated as an assumption the proofs repeat.
- `observed`: in the schema, mentioned, not governed.  No rule may name it.

MLS takes over the whole policy set of an adopted table.  Whatever policies are on it when the
script runs, hand-written or left over from an earlier attempt, are dropped before the spec's
are created, in the same transaction, so a permissive `using (true)` someone wrote last year
cannot quietly keep granting what the proofs say is denied.  The script names each one it drops
that the spec does not declare:

    NOTICE:  MLS drops policy Enable read access for all users on profiles: the spec does not declare it

To see the list before deploying, run `mls drift`: its `unexpected` policies are exactly the
ones the deploy will drop.

To adopt a live schema, let MLS write the first version of the spec:

    mls import --dsn "$DSN" --out spec.mls.json

If you are keeping the tables but not the policies, the common case, ask for a skeleton
instead:

    mls import --dsn "$DSN" --policies discard --out skeleton.mls.json

Every table becomes `adopted` (row-level security is enabled on deploy where it is off today;
`--observe t1,t2` leaves tables out), no policy is imported, and the notes list each discarded
policy with its SQL so you can see what the old rules allowed.  Membership tables are found
from the schema: a `team_members (team_id, user_id)` whose key columns both have foreign keys,
one of them to `auth.users` (or to `profiles`), becomes a relation keyed by the user.  The
foreign keys and readable CHECKs come in as rules; a CHECK that already exists is kept by the
deploy when it is the same constraint and replaced, with a notice, when it is not.  Hand the
skeleton to `mls generate --skeleton skeleton.mls.json` with your requirements, or write the
rules yourself.  Section 3 is the whole procedure, from the backup to the rollback.

The rest of this section is the `keep` import:

Every table with row-level security becomes `adopted` (a table without it is `observed`: a
policy on it would mean nothing), the identity adapter is guessed from what the policies read,
relations are proposed from the foreign keys and the memberships the policies look up, and
every existing policy becomes a rule.  The lifter reads the policy's SQL into the fragment when
it is built from the shapes MLS itself emits or from the usual hand-written idioms (a bare
`auth.uid()`, `col in (...)`, `col in (select ...)`, a correlated `exists`, also one that joins
its way up to the owner of a parent row or that keeps only some rows of the membership table, a
boolean column);
what it cannot read, a call to a function of yours for instance, becomes an `opaque` block
carrying the columns, context values and relations the SQL reads, and the notes say which part
of which policy and why.  A permissive policy written without USING (an insert policy without
WITH CHECK) grants nothing in Postgres, and is imported as `false` with a note; a restrictive one
without it restricts nothing (`true`).  On Supabase, `auth.uid() IS NULL` is kept when the
spec names `anon` (anon's caller has no user id), and `auth.role() = 'x'` is the caller's role:
a policy reading it is imported once per role, the test TRUE in the rule for role `x` and FALSE in
the others.  A CHECK it reads becomes a check rule.  The notes printed on stderr
list what was left out: a column whose type MLS does not model (`bigint` keys, Supabase's
default, are modelled; a `varchar` column is read as `text`; a column of one of the schema's
enum types is read with the type's labels), a trigger (listed, not
imported), a grant with no policy behind it, a policy whose name is not an identifier; the ones
prefixed `lint:` name shapes a deploy improves on.  The hardening state is recorded as
assumptions, and so is each trigger the spec does not model, with what its function writes:

    "tasks": {
      "columns": { ... },
      "mode": "adopted",
      "assume": [{"rls": "not_forced"},
                 {"trigger": "tasks_touch before update for each row executes tasks_touch()"}]
    }

A trigger whose function runs as its owner (`definer`) and writes a table a relation reads is a
write path the proofs do not see; `mls lint` lists it with the roles that can fire it.

which the proof report states as *assumed: row level security is not forced on adopted table
`tasks`; its owner bypasses every policy and is trusted*, and which `mls drift` reports as
`assumed` rather than as drift.  Force row-level security on the table, remove the assumption,
and drift is clean; leave the assumption in and drift tells you it is no longer needed.  An
`adopted` table owned by an app role works the same way with `{"owner": "<role>"}`; the same
table declared `owned` is refused by `mls check --dsn`, because the compiler never emits a
hardening it then has to assume.

The policies are not the only way into a table.  A view runs as its owner unless it is
`security_invoker`, and the owner of an adopted table is usually the role that created the
view, which the policies do not bind; a `SECURITY DEFINER` function runs as its owner too.
Supabase's starter has one of each, a `project_overview` view and an `is_team_member` helper,
and `mls import`, `mls drift` and `mls status --dsn` all list them as bypass paths:

    hardening: view project_overview reaches table projects without its policies: it runs as its
      owner (it is not security_invoker), and anon, authenticated may use it (fix: alter view
      project_overview set (security_invoker = true), or revoke its privileges from anon,
      authenticated; or assume {"bypass": "view project_overview"} on projects)
    hardening: function is_team_member(bigint) reaches table team_members without its policies:
      it is SECURITY DEFINER, owned by postgres, who bypasses the policies, and anon,
      authenticated may use it (fix: revoke execute on function is_team_member(bigint) from
      public, anon, authenticated; or assume {"bypass": "function is_team_member(bigint)"} on
      team_members)

Apply the fix, or, when the path is meant to be there (a reporting view only the dashboard
reads, a helper whose body you have reviewed), assume it on the table: every proof report then
says that what an app role reaches through it is not covered by the proofs.

A path is reported whoever may use it, not only the roles the spec names: a login function
callable by a role the spec never mentions reaches the table all the same, and the report names
that role as one outside the spec.  A view is not a path when its owner is an app role the
policies bind, as in PostgREST's layout, where the views of an `api` schema are owned by a role
`api` and the policies are written `to api`: the policies decide what the view's users reach.
They act as `api`, and import records that on the table (`assume ('delegate view api.todos as api
to anonymous, webuser')`), so every proof report says whom the properties about `api` cover.

The imported spec is a starting point.  It checks, compiles and proves as it is.  A lifted
policy is proved, diffed and explained like one MLS wrote; a proof over a policy that stayed
opaque is conditional on its block, which says little a reviewer can act on, so rewrite the
ones that matter by hand in the fragment and let `mls diff` confirm the rewrite changes
nothing.  Importing the database that `mls compile` of a spec deployed gives that spec back:
the same rules, no opaque block, an empty `mls diff`.  From the import on, the spec is the
source of truth: `mls check --dsn` verifies that the adopted tables still have the columns the
spec declares, and `mls drift` says whether the database and the spec still agree (a
hand-written CHECK it imported shows as `differs` until a deploy rewrites it to the template's
`IS TRUE` form).

`mls status` is the overview while the rewrite is under way: one line per table, `proved` when
every property about it holds outright, `opaque` with the blocks its proofs still depend on,
`unproved` when no property mentions it yet, `refuted`, and `ungoverned` for an observed
table.  With `--dsn` it also reads the live catalog, so a table that lost row-level security or
a table nobody has added to the spec shows up as `ungoverned`:

```bash
mls status spec.mls.json --dsn "$DSN"
```

```text
projects: proved (P1, P3)
tasks: opaque (conditional on insert_into_own_projects_check)
project_members: unproved (no property mentions it)
audit_log: ungoverned (not in the spec)
status: 1 ungoverned, 1 opaque, 1 unproved, 1 proved
```

Keep the spec in version control next to the application.  The spec, not the SQL, is the source
of truth; the SQL is a build artifact.

## 11. Changing a deployed spec: diff, migrate, preflight, drift

Specs change.  `examples/tenant_docs_v2.mls.json` is the next version of the walkthrough spec:
owners may delete their documents, documents get a `title` that must not be blank, the level
range widens to 4, a `tenant_settings` table appears, and an owner can no longer be changed once
set.  The release sequence is:

### 11.1 See what changed in effect

```bash
mls diff examples/tenant_docs.mls.json examples/tenant_docs_v2.mls.json
```

```text
# MLS access diff

**2 access change(s), 3 integrity change(s), 2 privilege change(s), 0 undecided**

## Access changes

- authenticated can now delete rows of docs that were not allowed before
  - before: `false`
  - after: `owner_id = @uid and not archived = 1`
  - for example: the current user is uuid#2; the existing row of docs with tenant_id = 3, owner_id = uuid#2, level = 0, archived = 2, title = empty; member_of has (uuid#2, 0), (uuid#2, 2), (uuid#2, 3).

## Integrity changes

- some rows of docs that were valid before are now rejected
  - before: `level >= 0 and level <= 3 and (owner_id is null or member_of(owner_id, tenant_id))`
  - after: `level >= 0 and level <= 4 and (title is null or title <> '') and (owner_id is null or member_of(owner_id, tenant_id))`
  - for example: a row of docs with tenant_id = 0, owner_id = empty, level = 0, title = ''; member_of has no entries.
...
```

The diff is semantic, not textual.  For every table, role and command it asks the solver whether
some row is admitted by the new spec and not the old (a new grant) or by the old and not the
new (a new denial), and shows a concrete scenario for each.  Integrity changes are the same
question about the stored-row constraints and the transitions.  A rename of a rule that keeps
its meaning produces nothing.  The `before` and `after` lines are the effective predicates in
the terse notation, so a reviewer sees what the net effect was and now is rather than which
rule changed.  Exit code 2 means something changed, which makes the diff a usable CI gate:
require a human sign-off on the scenarios when it is non-zero.

Properties also travel: `mls prove` on the new spec tells you which of the old guarantees still
hold.  The usual practice is to keep every property and add new ones; a property you have to
delete is a decision to record.

### 11.2 Check the existing data

    mls preflight new.mls.json --old old.mls.json --dsn "$DSN"

For every new or tightened CHECK, foreign key, NOT NULL, UNIQUE, cardinality limit and hierarchy
bound, pre-flight counts the existing rows that would violate it, with samples, in a read-only
transaction.  With `--old` only the changed constraints are checked.  Fix or migrate the data
before the schema; the migration script aborts on the first violating row.

### 11.3 Generate the migration

    mls migrate old.mls.json new.mls.json --out migrate.sql

The migration is phased: additive schema changes; new constraints as `NOT VALID` and new
triggers; `CREATE INDEX CONCURRENTLY`; `VALIDATE CONSTRAINT`; then the swap of policies, grants
and constraint names in one transaction; then `DROP INDEX CONCURRENTLY`.  Every statement is
annotated with the lock it takes, from a table that the test suite observes on every Postgres
version:

    alter table "docs" add column "title" text;  -- lock: AccessExclusiveLock on docs
    create index concurrently "mls_ix_docs_tenant_id_level" on "docs" ("tenant_id", "level");  -- lock: ShareUpdateExclusiveLock on docs
    alter table "docs" validate constraint "title_not_blank";  -- lock: ShareUpdateExclusiveLock on docs  -- R11

Policies go live only after validation, because the proofs assume stored rows satisfy the
constraints.  The phases marked "autocommit" must run outside a transaction (`psql -f` does
this; a migration tool that wraps the file in one transaction will fail on `CONCURRENTLY`).
`DROP COLUMN` and `DROP TABLE` are emitted only with `--allow-destructive`.  Column type
changes, primary key changes and identity adapter changes are refused with the JSON path and
the manual procedure.  The script annotates every statement with the lock it takes.

### 11.4 Confirm

    mls drift new.mls.json --dsn "$DSN"

must report nothing.  This whole sequence (deploy v1 with data, migrate, drift clean,
differential test of v2 on the migrated database) is the repository's own acceptance test for
migrations, on every Postgres version.

## 12. Writing specs with an LLM

`mls generate` turns business requirements and a skeleton into a checked and proved spec.
Section 3, step 6 is a worked example on an imported schema, the usual case; this section is how
the loop works and what to do with its answer.

    export ANTHROPIC_API_KEY=...
    mls generate requirements.txt --skeleton skeleton.json --out spec.mls.json --transcript t.json

The skeleton is a spec without properties (identity, roles, tables, relations, hierarchies,
opaques, and any rules it already has), in either syntax.  The requirements are plain prose.  `--out` writes the
spec in the syntax its extension names (`spec.mls` for terse).  The loop:

1. asks the model for the *relations* the requirements need that the skeleton lacks (often
   none), checks them against the schema, and adds them to it: an import reads a membership table
   as a relation, but not a path such as "the tasks of the projects of a user's teams", which is a
   composed relation;
2. asks it for the *properties* and their plain-English descriptions, from the requirements;
3. separately asks it for the *rules*, from the same requirements, without showing it the
   properties (both are shown the relations of step 1);
4. checks the spec; every error goes back to the pass that owns that JSON path;
5. proves the properties; every refuted one goes back to the rules pass as its English
   statement, the failing obligation and the counterexample scenario in English, with the lint's
   findings on the rules as hints (a rule set that proves is never sent back for a finding);
6. stops after `--max-repairs` rounds (default 3) with status `proved`, `invalid` (still does not
   check) or `escalated` (a property is still refuted and the model stands by its rules: a human
   decides whether the rule or the property is wrong).

The output ends with what you approve: the relations the model added, if any, and the
properties, each with its verdict:

    status: proved after 0 repair round(s)
    ...
    # Relations added to the schema (for approval)
    - in_project: team_members, then projects (team_id → id): a user's in_project are the id of every projects row whose team_id is among that user's team_members.

    # Properties (for approval)
    - P1 (PROVED): Any row of projects a user can read or insert has a team_id among the current user's team_members.
    - P2 (PROVED): ...

Each sentence is rendered from the relation or property itself, the way `mls explain` renders
it, not taken from the model's description, so what you approve is exactly what was proved.  A
relation is approved like a property: the properties are stated in its terms, so a wrong
relation makes a correct-sounding property say the wrong thing.  The model's
descriptions stay in the spec and the transcript.

A skeleton may already have rules: the one `mls import --policies discard` writes carries the
CHECKs it read (section 3, step 3).  Its relations are kept as they are too: the model may add relations, never
change or rename one.  The model is shown the rules as rules the spec already has, numbers
its own rules after them, and the result is its rules followed by those; a rule of its own that
takes one of their ids or names is sent back for repair.

Approve the sentences.  If one is wrong, the requirements were ambiguous or wrong; fix the text
and rerun rather than editing the spec.  The transcript (`--transcript`) records every prompt
and answer, the generated spec in terse form, and the model's notes, which usually name the
ambiguity.

The model writes its answers in the terse syntax by default: the prompt carries the grammar and
three worked examples, and a checker error points at the line and column of the model's own
text.  `--syntax json` gives it the JSON Schema instead.  Both were measured on the whole corpus
and scored the same or better in terse, at a third fewer tokens, which is why terse is the
default.

**From Claude Code.**  The checkout carries a skill, `mls-spec`, that runs this section and
section 3's steps 3 to 8 as a conversation: it imports the skeleton, interviews you for the
requirements (one sentence per grant, every table covered), runs `mls generate`, and puts the
relations and properties in front of you verbatim.  It never edits what the loop wrote: a wrong
sentence sends it back to the requirements, and an escalation becomes a question for you.  It
never changes the database; the fixes and the deploy stay yours to run.  Open Claude Code in the
checkout and ask it to write a spec, or type `/mls-spec`.

The default model is `claude-opus-5-5` with effort `high` (`--model`, `--effort`).  Setting
`MLS_LLM_SCRIPT` to a JSON file of answers replays them instead of calling the API; the tests work
that way.

How well it works: on the eval corpus (`evals/cases`, measured with `mls eval --llm`), all 37
seed cases ended proved and equivalent in effect to their reference in the latest run, three of
them on a skeleton without the relations they need, and all 229 deliberately broken rule sets were
repaired, after about one repair round.  Runs vary by a few cases on sentences that admit two
readings.  Those requirement texts were written
by the loop's author, so they say as much about the phrasing as about the model; a corpus of real
ones is the open question.  `docs/design/LLM.md` has the loop's internals, the corpus, the metrics
and every measured run.

## 13. Performance

The compiler emits the one policy shape that stays index-driven at scale (`col = any(array(select
...))` with context in an InitPlan) and a composite index for every conjunctive group of a
permissive policy, membership columns first.  Measured on a one-million-row table with a
thousand tenants, a count as the app role takes a fraction of a millisecond with this shape and
tens to thousands of milliseconds with the shapes hand-written policies usually use
(`docs/design/FINDINGS.md`).  `mls test --explain` checks the plan on your spec; `mls lint` warns
about non-leakproof operators that defeat the index.

Hierarchies (`in_group`) compile to a `SECURITY DEFINER` function that returns the array of
groups reachable from the user's groups, called once per statement as an InitPlan, so the policy
atom is again `col = any(...)`.  The function and the cardinality trigger are owned by a
dedicated role `mls_internal` that cannot log in and has no other privileges; drift checks that.

Opaque blocks are excluded from every performance guarantee.

## 14. Testing your own specs in CI

A minimal pipeline for a repository that holds `spec.mls.json`:

    uv tool install 'mls @ git+https://github.com/neptunestation-org/more_ls@v0.4.4-alpha'
    mls check spec.mls.json                                  # exit 1 on any error
    mls prove spec.mls.json --format json --out proof.json   # exit 2 if a property is refuted or unknown
    git show main:spec.mls.json > /tmp/spec.main.json
    mls diff /tmp/spec.main.json spec.mls.json               # exit 2 if the effect changed
    mls drift spec.mls.json --dsn "$PROD_RO_DSN"             # exit 1 on drift (scheduled)

Pin the release tag, so that a new release changes your pipeline only when you change the tag.

Keep the proof report as a build artifact: it is the record of what was guaranteed, under what
assumptions, at each release.  Gate merges on a clean `check`, a `prove` with no refuted
property and, when `diff` exits 2, an explicit approval of the scenarios it printed.

For the toolchain itself (in the activated environment of a clone, §2), `pytest -m "not pg"` is the fast suite, `-m pg` runs the
differential, mutation, migration, lock, preflight and drift tests on Postgres 15–18 in Docker
(`MLS_PG_VERSIONS=16` for one, `MLS_PG_DSN=...` for an existing superuser server), `-m slow`
runs the EXPLAIN checks at a million rows, `-m cvc5` cross-checks the proofs with a second
solver, and `-m lean` builds the Lean formalization when `lake` is on the path.

## 15. Limits and things MLS refuses to do

These are decisions, not gaps; `docs/design/DECISIONS.md` has the reasoning.

- **Ownership is per table.**  MLS creates the tables it owns and adopts the ones it did not
  create (section 10.1), but it never silently applies to an adopted table a hardening it would
  have to assume: an app-role owner or unforced row-level security is stated in the spec and
  repeated in every report, or it is drift.  A hand-written policy is lifted into the fragment
  when the lifter reads it and adopted as an opaque block otherwise.  A function of yours in a
  policy is read as its body only when it is a one-statement SQL helper returning a boolean
  (`is_member(team_id)`, its arguments' defaults filled in when the call leaves them out), or
  one returning a set of values that a policy selects from (`id in (select my_team_ids())`), or a
  plpgsql one made of declarations, assignments (`v := e`, or `select e into v` with no `from`),
  `if .. then return false; end if;` (or `raise`)
  guards and one `return`, or
  Supabase's documented `authorize(permission)` (plpgsql: it counts the caller's role's rows of
  `role_permissions` and returns whether there are any, read as `role_grants(@user_role,
  'channels.delete')`), in any schema (`private.my_team_ids()` keeps its schema in the spec); the
  spec then states that the helper keeps that body, and drift checks
  it.  Any other function stays an opaque call.  When you know what such a helper computes, say
  so in the block: `opaque gate on each (team_id, @uid) relations (member_of) sql $$
  is_member(team_id) $$ means member_of(@uid, team_id)`.  The proofs then use the meaning (the
  report states it as an assumption), and `mls test spec.mls --meanings --dsn <a schema-only copy>`
  checks it against the function on random rows and sessions.
- **The fragment.**  No joins, subqueries, arithmetic or functions in predicates (a chain of
  lookups through keys is a composed relation, section 7).  Comparison
  right-hand sides are context or constants; membership keys in a policy's `using` are context or
  constants, not columns, and a negated
  membership of a column is rejected there (it is an anti-join the planner cannot drive from an
  index); its `check` tests the one row written, so it may do both.  A negated membership that reads
  no column of the row (`not suspended(@uid, _)`, `not
  restricted(@uid, 'comments')`) is allowed; `in_group` is not allowed in checks and transitions (it reads other tables).  Anything
  else is an `opaque` block, and its proofs are conditional.
- **Names** of tables, columns and roles are case-sensitive and may mix case (`"userId"`), but
  only ASCII letters, digits and underscores, and hyphens in a role name (`"my-api-a"`): a name
  with `$`, a space, a dot or a non-ASCII letter, or a table or column name with a hyphen, is
  refused (rename it, or leave it out of the spec; `mls import` leaves it out with a note).
- **Enum columns** exist only on adopted tables (MLS creates no types; on a table it owns, a
  fixed set of values is a `text` column with a check rule `col in (...)`), and compare with
  their labels by equality and `in` only, not by the type's order.
- **Timestamp constants** are not supported in v1; compare timestamp columns with `now_between`
  or with a context value.
- **Column rules are per role, not per row.**  A column some users may see only on some rows
  (your own salary, others' titles) is its own table with its own row policies.  There is
  no masking construct.
- **Hierarchies** have a declared maximum depth (1–16) and an immutable parent: a group cannot
  be reparented in v1.  Both are what make the proofs exact.
- **Cardinality limits** rely on a parent-row lock and are correct under READ COMMITTED.  The
  proof report says so whenever a spec has one.
- **Trusted roles.**  Superusers and roles granted `BYPASSRLS` outside MLS bypass everything.
  The owner does not (RLS is forced), but it can of course alter the objects; drift will tell
  you.  Views that are not `security_invoker` and `SECURITY DEFINER` functions over a governed
  table are reported as bypass paths, never rewritten: they are your objects.  The
  function check is a text match on the table's name in the body, so it can report a function
  that only mentions it, and it cannot see a function that reaches the table through another.
- **Postgres only**, versions 15 through 18.  The templates are validated on those four;
  another database would need its own normalization (Snowflake, for one, defaults foreign keys
  to MATCH FULL).
- **Migrations** refuse column type changes, primary key changes and identity adapter changes.

## 16. Where to read more

- `docs/REFERENCE.md`: every construct, field, predicate form, property template, CLI flag,
  exit code and error format.
- `docs/SEMANTICS.md`: the meaning of every construct, the source of truth for the prover, the
  evaluator and the compiler.
- `docs/design/`, for contributors: `DECISIONS.md` (the settled design decisions, numbered, with
  what was rejected and why), `FINDINGS.md` (what the experiments on real Postgres established:
  performance tiers, leakproofness, NULL and UPDATE semantics, what the live LLM runs found),
  `LLM.md` (the LLM loop's internals, eval corpus and measured results) and `BACKGROUND.md` (what
  `pg_more_ls`, the project MLS grew out of, established: the undecidability result that
  motivates the fragment and the survey of authorization languages).
- `lean/`: the Lean 4 formalization of the logic, the policy combination, the normalization and
  the templates, checked against the Python by generated test vectors.
