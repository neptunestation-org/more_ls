# Takeovers of open-source projects

A program of takeovers (GUIDE §3) on open-source Postgres applications, run to find what MLS gets
wrong or cannot do on schemas it was not written for.  Each takeover follows the protocol below and
adds one row to the log; the next project is chosen from the coverage table, not by availability.

## Contents

- [The question](#the-question)
- [Classes of fix](#classes-of-fix)
- [Protocol](#protocol)
- [What a row records](#what-a-row-records)
- [Log](#log)
- [Coverage](#coverage)
- [Drawing a project](#drawing-a-project)
- [Choosing the next project](#choosing-the-next-project)
- [Candidates](#candidates)

## The question

Two questions, the first the more important:

1. **Can MLS express the project's policies?**  Written by hand if need be, with the schema as it
   is or after a change a careful designer would accept (a join table for an array of keys, a
   parent column for a path).  A no names the construct the language lacks.
2. **Does the tooling get there by itself?**  Import reads today's policies, the loop writes and
   proves the spec.  A gap here is tooling work, not a limit of the language.

A takeover that stalls on the second still answers the first (protocol step 5).

The second question has a convergence test of its own.  Is MLS converging: does a takeover of an unfamiliar project still turn up cases where the tool says
something false?  A falling count of fixes alone does not answer it.  Projects differ in size,
and every new project brings idioms import has not seen, which produce fixes however sound the core
is.  So fixes are counted by class, projects by size, and the claim we test is about class A only.

**Converged, provisionally,** means: three consecutive takeovers, each in a coverage cell no earlier
takeover filled, with no class A fix.  Any class A fix resets the count.

The first question has the convergence test that matters most: **is the language closed?**  Does
a project nobody chose for its novelty still need a change to what MLS can say?  Import may keep
needing work for as long as projects write SQL in new ways; that is question 2 and is not counted
here.  Two numbers per takeover answer it, and both are needed, since either alone can be gamed (a
language never changed because every gap was declined is not closed, and a high share bought by a
construct per project is not closed either):

- **Language changes (L)**: the changes to what a spec can say or what it means, made because of
  this takeover (see [Classes of fix](#classes-of-fix)).
- **Share**: of the objects in scope (protocol step 5), the fraction expressible with the language
  as it stood when the project was loaded, as is or after a schema change a careful designer would
  accept.

**Language closed, provisionally,** means: over the last 20 *drawn* takeovers (see
[Drawing a project](#drawing-a-project)), the pooled share is at least 95% and its 95% lower bound
is at least 90%. The bound comes from a bootstrap that resamples whole draws, because the objects of
one project are not independent. The share counts each draw with the language as that draw found it,
so a language change costs only the objects it was needed for, and nothing resets. A rare gap that
covers 2 objects of 43 weighs as that; a common one keeps the share down until it is closed.
`takeover_closure.py` computes the measure from `takeover_scores.jsonl` (one line per drawn
takeover), and prints the 95% upper bound on the chance that a draw needs a language change beside
it. That chance is reported, not required: a bound below 15% takes about 20 draws in a row without
a change, and a gap that is rare and small should not hold the claim back.

The earlier rule (n consecutive drawn takeovers with L = 0 and a pooled share of at least 95% over
them, n reset by any language change) is replaced: at the rate measured over draws 2 to 49, about
one draw in five needing a change, a run of seven clean draws happens one time in five by chance,
and a single small change reset the evidence of all of them.

The draws that caused a language change are training data for the language, not evidence that it
is closed, so they are never re-run to move the measure. Their hand-written specs are kept as a
regression corpus instead (`tests/takeovers/`, the source of each in `draws.json`): the fast suite
checks, compiles and round-trips every one, so a change that breaks a real schema fails at once.

## Classes of fix

Every issue a takeover files, and every fix made without one, gets exactly one class, recorded in
the issue body (`Class: A`) and in the log.

- **A, wrong answer.** The tool said something false about the database or the spec: a proof that
  does not hold on Postgres, an import that misreads today's policies (so `before.mls` and the diff
  are wrong), enforcement weaker than the spec, a scenario that is not a real state.
- **B, missing.** The tool could not express or read something, and said so: an opaque block, a
  construct the language lacks, an import shape not yet read, a check that refuses.  A B issue says
  which: **B (language)** when MLS cannot state it even by hand (question 1), **B (import)** when
  only the tooling cannot read or write it (question 2).  An issue with parts of both says so per part.
- **C, friction.** Crashes, error messages, wording, CLI ergonomics, drift noise.

When an issue is both, it takes the higher class (A over B over C).

**Language change** is orthogonal to class.  It is a change to the spec model or to
`docs/SEMANTICS.md` beyond wording: a construct, a field, a property template, a type, or a changed
meaning of one (so a class A fix in the semantics, a NULL handled where it was not, counts too).
Import, the compiler's templates, the CLI and the proofs' encoding of meanings that do not change
are not language changes.  A B (language) gap found in a takeover is either fixed (L counts it) or
**declined**: a decision in DECISIONS saying why (it serves one project; it would leave the
decidable fragment; a schema change is the better answer), the issue closed `wontfix`, and the
objects it covers counted against the share.

## Protocol

1. **Draw or choose** the project.  A drawn project is the next in the frame's order
   ([Drawing a project](#drawing-a-project)); a chosen one comes from [Coverage](#coverage).  Record
   which in the row, and for a chosen one the cell it fills and why.
2. **Load** it into a throwaway database (the scratchpad loaders; `supabase/postgres` for Supabase
   projects, plain `postgres` otherwise) with its own migrations, unchanged except where the row says.
3. **Measure before fixing.**  Run both imports and record tables, policies, opaque blocks and
   import notes *before any fix*.  These are the row's baseline; later fixes never change them.
4. **File** every gap as an issue with its class, then fix in the usual way (decision, tests,
   docs).  Re-import after the fixes and record the opaque blocks left.
5. **Express what import could not.**  For every policy still opaque, write it by hand in MLS
   against the imported skeleton (a measurement, not the spec that is deployed), check it, and
   compare it with the original on the loaded data.  Record each as expressible, expressible after
   a schema change (which), or not expressible (the construct missing, filed as B (language)).
   Then score the share against the language as it stood at step 2, over every **object in scope**,
   counted one per object (a policy, a CHECK, a trigger on one table): the policies, the CHECK
   constraints, and the triggers that refuse a write or set a column from the caller's identity.
   Out of scope, and listed without being scored: plain foreign keys (an inclusion states one, and
   one left foreign weakens nothing), triggers that maintain data (timestamps, normalization,
   derived columns, clean-up), functions no policy, constraint or in-scope trigger reaches, and
   policies on the platform's own tables (Supabase's `storage.objects` and `storage.buckets`): the
   row counts them, but they measure the platform's file service, not the project's schema.
   (Amended after draw 17, the first draw to find this unstated: draws 2 and 3 had imported
   `public` alone, and draws 9 to 16 had loaded without the `storage` tables.)
   A drawn takeover adds its score to `takeover_scores.jsonl` and its hand-written spec to
   `tests/takeovers/` (with its source in `draws.json`).
   A pattern applied to every table weighs by every table: it is what the project enforces.  Fixes made during this takeover do not raise its share; they show as L.
6. **Takeover**: requirements, `mls generate` (record attempts and repair rounds), approval, prove,
   diff, check, preflight, compile, deploy, drift, status.  Record the outcome.
7. **Close the row** with the numbers below and one sentence on what the project taught.
8. **Stop the database.**

## What a row records

| Column | Meaning |
|---|---|
| Project | repository, and the date the takeover ended |
| Draw | `drawn k` (the k-th draw of the frame) or `chosen` |
| Cell | platform / identity, size, the patterns it exercises (see [Coverage](#coverage)) |
| Tables, policies | governed tables and today's policies, at load |
| Opaque, first / final | opaque blocks on the first import (before any fix) / after the fixes |
| Expressible | question 1: yes; yes after a schema change; partly (what is not); — not established |
| L | language changes this takeover made (decisions), and the gaps declined |
| Share | objects in scope expressible with the language as loaded, as `expressible / in scope` |
| A, B, C | fixes by class, with their issues |
| Generate | attempts and repair rounds of the run that was approved |
| Properties | properties proved in the approved spec |
| Outcome | deployed, drift, status |

## Log

Rows before slack-clone were backfilled on 2026-11-25 from commits, issues and session notes; their
baselines were not recorded before the fixes, so "—" marks what is not known, and their classes
were assigned after the fact.  Their "yes" in Expressible means an approved spec stated the
project's rules; it was not established policy by policy, as step 5 now does.

| Project | Draw | Cell | Tables, policies | Opaque first / final | Expressible | L | Share | A | B | C | Generate | Props | Outcome |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| scarpar (11-23) | chosen | Supabase JWT, M, ownership through parents | — | — / — | yes | — | — | 1 (#58) | 6 (#56 #57 #59 #60 #61 #62) | 1 (#55) | run 21 | — | approved |
| aural-oss (11-23) | chosen | Supabase JWT, M, filtered owner rule | — | — / — | yes | — | — | 0 | 1 (#54) | 0 | run 22 | — | approved |
| chatbot-ui (11-23) | chosen | Supabase JWT, L, parent-flag sharing | —, 79 | 8 / 0 | yes | — | — | 0 | 1 (#63) | 3 (c0469e2) | not run | — | import only |
| basejump (11-23) | chosen | Supabase JWT, M, accounts with roles, own schema | —, 14 | 10 / 4 | — | — | — | 0 | 1 (#64) | 0 | not run | — | import only |
| supabase-tenant-rbac (11-24) | chosen | Supabase JWT, S, RBAC in text[] claims, own schema | 7, 14 | 14 / — | yes | — | — | 1 (#67) | 3 (#65 #66 #68) | 2 (#69 #70) | run 6 | — | deployed, drift none, 7 proved |
| graphile/starter (11-25) | chosen | plain PG, function identity, M, own schemas, citext | —, — | — / — | yes | — | — | 0 | 5 (#72 #73 #74 #75 #76) | 3 (#71 #77 #78) | run 2, first try | — | deployed, drift none, 6 proved |
| midday (11-25) | chosen | Supabase JWT, L, teams, helpers in another schema | 49, 110 | — / 0 | yes | — | — | 3 (#81 #83 #84) | 2 (#80 #82) | 1 (#79) | run 1, first try | 221 | deployed, drift none, 49 proved |
| nextbase (11-25) | chosen | Supabase JWT, S, `to public` policies, `auth.role()` | 3, 12 | — / — | yes | — | — | 1 (#85) | 1 (#86) | 2 (#87 #88) | first try | 43 | deployed, drift none, 3 proved |
| slack-clone (11-25) | chosen | Supabase JWT, S, RBAC through a role claim and `authorize()` | 5, 13 | — / 0 | yes | — | — | 0 | 2 (#89 #90) | 1 (b3e95f4) | 1 repair round | 34 | deployed, drift none, 5 proved |
| postgrest-starter-kit (11-25) | chosen | session settings (PostgREST claims, read through helper functions), S, views as the API | 2, 1 | 0 / 0 | yes | — | — | 1 (#91) | 1 (#92) | 1 (#93) | first try | 12 | deployed, drift none, 2 proved |
| neutree (11-26) | chosen | plain PG with GoTrue's `auth.uid()` (read as the Supabase identity), L, Kubernetes-style composite columns, RBAC through plpgsql definer helpers | 31, 93 | 119 / 147 | yes, after one schema change (org units need a parent id and a depth), but for two NULL-element edge cases | — | — | 0 | 3 (#94 #95 #97; #100 #101 open) | 1 (#96) | not run | — | import only |
| logto (11-29) | chosen | database roles (a login role per tenant, `current_user`), L, tenant isolation through the tenant table, cross-table CHECKs through plpgsql helpers | 79, 153 | 76 / 0 | yes; the cross-table CHECKs as inclusions, stricter (same tenant); not the trigger that fills `tenant_id` (#106) | 0 (#106 open) | 168 / 244 | 1 (#103) | 3 (#104 #105; #106 open) | 3 (#102 #107; #108 open) | run 2, first try (run 1: 1 repair round, two ambiguous sentences) | 396 | deployed in a clone, drift none, 79 proved |
| tokenqube (11-29) | drawn 2 | Supabase JWT, L, owners, DM rooms with two member columns, marketplace parties, guilds, friends both ways; migrations incomplete (51 of 2,024 statements never load) | 175, 352 | 29 / — (import not fixed) | partly: all but a pattern owned through a non-unique pair, a two-column CHECK and two length CHECKs; `call_signals` after a schema change (its polymorphic `room_id`) | 2 (#112 #113), 1 declined (#114) | 438 / 442 | 1 (#110) | 1 (#111) | 0 | not run (step 6 skipped) | — | steps 2–5 |
| dinevibe (11-29) | drawn 3 | Supabase JWT, S, owners of venues and restaurants, customers and owners of chat conversations; `profiles` never created (9 of 87 statements never load, among them every admin policy) | 12, 39 | 1 / — (import not fixed) | yes, as is (the one opaque block reads two member columns, and as loaded never passes: no select policy on `chat_conversations` loaded) | 0 | 47 / 47 | 0 | 0 (#111 items 1 and 3 again) | 0 | not run (step 6 skipped) | — | steps 2–5 |
| ClaudeDesktop (11-29) | drawn 4 | Supabase JWT, L, a salon booking app: roles per salon in `user_roles` (several per user, read directly and through SQL helpers), customers per salon, staff; columns no migration defines (56 of 898 statements never load) | 66, 76 | 41 / — (import not fixed) | after two language changes: 38 policies check a role per salon (`user_roles` unique on user, salon and role), 4 CHECKs order `date` and `time` columns | 2 (#115 #116) | 83 / 125 (125 / 125 after them) | 0 | 0 (#111 item 1 again) | 0 | not run (step 6 skipped) | — | steps 2–5 |
| Gear-Guard (11-29) | drawn 6 | Supabase JWT, S, signed-in users and own rows; scripts that rebuild the schema twice (the second, for another identity provider, with only `true` policies), so what stays in force is the first script's tables beside the rebuilt ones | 11, 35 | 0 / — | yes, as is | 0 | 41 / 41 | 0 | 0 (#111 item 1 again) | 0 | not run (step 6 skipped) | — | steps 2–5 |
| electoapp (11-29) | drawn 7 | Supabase JWT, M, an election-campaign app: signed-in users, own rows, roles read from the user's actor row; ten unnumbered scripts (loaded by name, retried: 177 of 232 statements load, 34 DROPs before their objects exist are not run again, 20 of the 21 failures read a column no script creates) | 15, 27 | 0 / — | yes, as is | 0 | 37 / 37 | 0 | 0 (#111 item 1 again) | 0 | not run (step 6 skipped) | — | steps 2–5 |
| mango-money-whisper (11-29) | drawn 8 | Supabase JWT, S, a personal finance app: own transactions, categories, goals and schedules, money in `numeric(10,2)`; all 110 statements of its five migrations load | 7, 25 | 0 / — | after one language change (4 CHECKs on the money columns); not a CHECK against a timestamp's date nor two regular-expression CHECKs (both declined) | 1 (#117), 2 declined (#118 #119) | 33 / 40 (38 / 40 after it) | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| Egie-Ecommerce (11-29) | drawn 9 | Supabase JWT, M, a shop's compliance and security back office: own rows (requests, objections, likes, profiles), public reference tables, admin tables that read columns no script creates, breach notices read by the users a jsonb list names; 27 unnumbered scripts (loaded by name, retried: 518 of 636 statements load and 32 DROPs before their objects exist are not run again; the rest need those columns, tables of failed scripts or `pg_cron`; re-run after draw 17 with the stock `extensions` and `storage`, which the first load lacked: 458 loaded then, 33 policies, 74 / 74; re-run after draw 29 without the DROPs, one more policy) | 45, 46 | 2 / — (import not fixed: jsonb containment) | yes, after a schema change (`data_breach_incidents.affected_users`, a jsonb list of user ids or `"all"`, as a table of affected users and a flag) | 0 | 87 / 87 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| toy-shopBD (11-29) | drawn 11 | Supabase JWT, M, a toy shop: customers' own carts, orders, reviews and returns, public catalogue, an admin role in the token's `app_metadata` read through a definer helper; all 183 statements load (on the stock `storage`, which the first load lacked; its 8 policies on `storage.objects` are listed, not scored) | 36, 60 | 44 / 7 (import not fixed: an admin test inside an EXISTS over a NOT NULL foreign key) | after one language change: 44 policies read the nested claim | 1 (#120) | 53 / 97 (97 / 97 after it) | 0 | 0 (#111: the `or` inside an EXISTS) | 0 | not run (step 6 skipped) | — | steps 2–5 |
| tripflow-cr (11-29) | drawn 14 | Supabase JWT, S, a travel booking app: tourists' own bookings, rentals and itineraries, providers' own listings, providers reading bookings of their activities through the provider table; 82 of 89 statements load (the rest repeat policies or seed rows the keys refuse) | 11, 22 | 1 / — (import not fixed: an IN over a join) | yes, as is (the providers' path is a composed relation; `num_nonnulls(a, b, c) = 1` an `or` of IS NULL tests) | 0 | 31 / 31 | 0 | 0 (#111: an IN over a join) | 0 | not run (step 6 skipped) | — | steps 2–5 |
| jarvis-operator (11-29) | drawn 15 | Supabase JWT, S, a sales CRM: owners' own rows, workspaces read by their members and managed by their owner (policies written by a `%I` loop); all 136 statements load | 22, 36 | 0 / — | yes, as is | 0 | 36 / 36 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| mirabile-career-roadmap (11-29) | drawn 16 | Supabase JWT, S, a career-roadmap app: own chat sessions and their messages, events, profiles; the first migration's `create table roadmaps` has a typo, so the roadmap tables and their 32 policies never load (35 of 76 statements load; 4 policies on `storage.objects`, listed, not scored) | 5, 14 | 0 / — | yes, as is | 0 | 15 / 15 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| SabaiApply (11-29) | drawn 17 | Supabase JWT, M, a university-admissions app: students' own profiles, applications and portfolios; faculty admins and university admins (a role enum in `profiles`, read directly and through plpgsql definer helpers) reading the records of their programs' applicants; invites; six unnumbered scripts (loaded by name: 273 of 277 statements load, the 4 others re-create the invites table an earlier script made); 5 policies on `storage.objects`, listed, not scored | 18, 66 | 13 / — (import not fixed: an enum `= any (array[..])` inside an EXISTS; applicants through a join over a non-unique pair) | yes, as is (the applicants chain steps through `applications(id, student_id)`, since a student applies to a program once per round) | 0 | 66 / 66 | 0 | 0 (#111) | 0 | not run (step 6 skipped) | — | steps 2–5 |
| V.6-BKPOS (11-30) | drawn 23 | Supabase JWT, S, a point of sale: cashiers' own sales and their taxes, admins and managers by a role read from `public.users` and, live, from `auth.users`' user metadata (which a user can set on their own account, as they can their `users.role`: today's rules let any cashier make themself a manager); 17 same-dated migrations and two policy scripts (loaded by name: 155 of 238 statements load and 25 DROPs before their objects exist are not run again; the empty initial schema never creates `products`, so `sale_items` fails with it) | 5, 32 | 7 / — (import not fixed: an `= any (array[..])` inside an EXISTS; `auth.users` metadata) | yes, after a schema change (the role read from `public.users.role`, the project's own copy, instead of `auth.users`' metadata: 6 policies) | 0 | 34 / 34 | 0 | 0 (#111) | 0 | not run (step 6 skipped) | — | steps 2–5 |
| andpay-platform (11-30) | drawn 25 | session settings on plain Postgres, M, a card fulfilment platform: six services' Prisma migrations in one database, a schema each (all 580 statements load on stock `postgres`, loaded as its superuser owner, the services' work roles without BYPASSRLS); restrictive reads by the caller's programs, a list the connection layer sets (`app.program_ids`), a vendor's batches, units and shipments (`app.vndr_id`), writes scoped to one program (`app.program_id`) | 59, 82 | 11 / 1 (the vendor's shipments, an EXISTS through two tables, written by hand as a composed relation) | yes, after one language change (a column among a list the session supplies: 10 policies) | 1 (#121) | 85 / 95 (95 / 95 after it) | 0 | 1 (#121) | 1 (#122: import crashes on a `--role` the database lacks) | not run (step 6 skipped) | — | steps 2–5 |
| ai-marketing-agent (11-30) | drawn 27 | Supabase JWT, S, a marketing assistant: each table reached through the company its user owns, carousel slides two tables away; six migrations (92 of 111 statements load: 005 and 006 key `varchar(36)` columns to uuid ids, so the publishing and workspace tables and their 4 policies were never in force) | 13, 13 | 1 / — (an `IN` over a join, which import reads only inside an EXISTS) | yes, as is | 0 | 14 / 14 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| p023 (11-30) | drawn 28 | Supabase JWT, S, a meal and weight log: each user's own rows, meal items through their meal; a schema script and a storage script (all 54 statements load; 8 storage policies listed, not scored) | 5, 16 | 0 / — | yes, as is | 0 | 16 / 16 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| kalpana_latwade_ai_edu_tablet (11-30) | drawn 29 | Supabase JWT, S, a classroom app: a teacher's classes, topics and materials, students through class membership to published topics, quizzes, notebooks; 17 migrations (168 of 169 statements load: an index on a column no migration creates) | 10, 25 | 2 / — (import not fixed: a joined EXISTS with its condition on the hop's table; a teacher's read of quiz attempts through materials, which the caller's policies hide; two CHECKs on nullable columns listed, not imported) | partly: all but the join code's regular-expression CHECK (declined); the two chains, the two CHECKs (`c is null or c in (..)`) and the role-immutable trigger (a transition) by hand | 0 | 31 / 32 | 0 | 0 (#111) | 0 | not run (step 6 skipped) | — | steps 2–5 |
| alexia-cognitive-core (12-01) | drawn 30 | Supabase JWT, S, an assistant's memory: each user's own conversations, messages through them, documents, memories, model logs and caches; three migrations (79 of 86 statements load: `cognitive_clusters` is never created, so its 4 policies never load, and 2 policies already exist) | 9, 28 | 10 / — (import not fixed: `auth.uid()::text = user_id::text` on a uuid column; the same against a text column; two CHECKs on nullable columns listed, not imported) | yes, as is: the uuid ones as `user_id = @uid`, the text ones against a second context value, the token's `sub` claim as text (the same string while the auth service writes ids in canonical form, as it does) | 0 | 34 / 34 | 0 | 0 (#111) | 0 | not run (step 6 skipped) | — | steps 2–5 |
| stark-os (12-01) | drawn 31 | Supabase JWT, M, a Kubernetes-like cluster manager: nodes, pods, packs, services, namespaces, secrets; roles from the token's `app_metadata.roles` through `get_user_roles()` (25 objects: `'admin' = ANY(get_user_roles())`, `&&` a role list), from `users.roles` (10), or by owner; 43 migrations (all 578 statements load) | 18, 76 | 35 / — (import not fixed: the token's role list read through helpers; `users.roles` read in an EXISTS) | yes, after one language change (a constant among a list the session supplies), on `trusted_function` with `auth.uid` and `get_user_roles` as the functions; `users.roles` through a hop to each element; a user's own roles unchanged unless an admin as a column guard (a NULL role with no admin is UNKNOWN there and lets the change through, where the policy refuses it) | 1 (#123) | 55 / 80 (80 / 80 after it) | 0 | 0 (#111) | 0 | not run (step 6 skipped) | — | steps 2–5 |
| cabjnu-website (12-01) | drawn 32 | Supabase JWT, S, a research database of plants, compounds and papers: public reads, writes by researchers, faculty and admins, a role read through `current_role()` (the caller's `profiles.role`, else `'visitor'`); two migrations (all 46 statements load) | 9, 20 | 14 / — (import not fixed: a text-returning helper, which the lifter does not inline) | yes, as is: the role as the membership `profiles(id, role)` (the `'visitor'` default never equals a tested role) | 0 | 23 / 23 | 0 | 0 (#111) | 0 | not run (step 6 skipped) | — | steps 2–5 |
| cs308-team9-ecommerce-app (12-01) | drawn 34 | Supabase JWT, M, a course project's shop: own carts, wishlists, orders and profiles, staff by tables of one column (`sales_managers`, `product_managers`, `support_agents`) read through `EXISTS` and definer helpers, support chats; unnumbered scripts in six folders, loaded folder by folder and by name (104 of 179 statements load and 3 DROPs before their objects exist are not run again: a missing semicolon in `create_table_1.sql` leaves `categories` and `products_belong_to` uncreated, and with them reviews, order items, refunds and notifications; `discount_campaigns`' row security is never enabled, so its 2 policies are not in force) | 9, 20 | 10 / — (import not fixed: the role tables' `EXISTS` is read, but kept as the caller's read, whose visibility it cannot show; `auth.uid()::text`; LIKE) | partly: all but a guest conversation's `user_id LIKE 'guest_%'` (declined, with regular expressions), after one language change (the user among a set: 6 policies); `customers` as `customers(uid, tax_id)` with `(@uid, _)`, the text `user_id` against the `sub` claim | 1 (#124), 1 declined (#125) | 16 / 23 (22 / 23 after it) | 0 | 0 (#111) | 0 | not run (step 6 skipped) | — | steps 2–5 |
| Klin-Ghana (12-01) | drawn 35 | Supabase JWT, M, a smart-bin waste service: public reads of bins, alerts and telemetry, own AI conversations and push tokens, staff by the token's `app_metadata.role` or a profile whose role is not `USER`; seven migrations (all 120 statements load) | 21, 25 | 6 / — (import not fixed: `coalesce(<claim>, '') = ANY (..)`, which the lifter reads only as `coalesce(p, false)`) | yes, as is: `@app_metadata_role in (..)` (a missing claim is FALSE there and UNKNOWN here, and both deny) | 0 | 29 / 29 | 0 | 0 (#111) | 0 | not run (step 6 skipped) | — | steps 2–5 |
| studio-lili (12-01) | drawn 36 | Supabase JWT, L, a content studio: an owner who must have signed in with a second factor (`personnes.role` and the token's `aal`), clients and guests per space (`role_dans()`, a scalar of `membres`), publications readable through four arms (owner, shared to a client, a client's own, a guest's share), co-members, column guards and identity triggers; 21 migrations (329 of 330 statements load: the two-factor file reads `auth.mfa_factors`, which the image lacks) | 43, 77 | 82 / — (import not fixed: `role_dans()` returns a role, not a boolean) | partly: all but a media upload's path test (LIKE and `position()`, declined), a regular-expression CHECK (declined) and the trigger that fills a publication's validator on a status change; as relations (filtered memberships, composed through `publications` with hop conditions, `partages` keyed by type, co-members), two guards on the owner, a default of the caller's id with the policies' own check for three triggers that overwrite the author (a foreign id refused, not corrected), and after a schema change (comment pins as `numeric(p, s)`; a publication's media in its space by an `espace_id` column with two inclusions) | 0 | 125 / 128 | 0 | 0 (#111) | 0 | not run (step 6 skipped) | — | steps 2–5 |
| Maven-AI (12-01) | drawn 37 | Supabase JWT, S, two app templates: a to-do list's own tasks, and organizations seen by their members (writes left to a trusted back end); two migrations (all 22 statements load) | 3, 6 | 0 / 0 | yes, as imported | 0 | 9 / 9 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| luck-journal (12-01) | drawn 38 | Supabase JWT, S, a personal journal builder: own pages, blocks, items and habit logs, each written only under the user's own parent row; two migrations (all 28 statements load) | 5, 5 | 0 / 0 | yes, as imported | 0 | 6 / 6 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| LeetLoop-DSA-MATE (12-01) | drawn 39 | Supabase JWT, S, a coding-practice tracker: own profiles, progress and reviews, and two tables owned through `profile_id IN (SELECT id FROM profiles WHERE auth.uid() = id)`; four migrations (all 50 statements load) | 5, 18 | import failed (it paired `profiles.id` with itself) / 8 (fixed: read as `profile_id = @uid and profiles(profile_id)`, kept as the caller's read, whose visibility it cannot show) | yes: the eight as that, the two nullable CHECKs as `c is null or ..` | 0 | 22 / 22 | 0 | 1 (#126) | 0 | not run (step 6 skipped) | — | steps 2–5 |
| Agriconnect-Liberia (12-01) | drawn 40 | Supabase JWT, S, a farm-produce market: farmers' products (writes by a farmer profile), buyers' enquiries, payment profiles a buyer sees once a farmer has answered their enquiry, payments whose status each party moves; 19 migrations (all 203 statements load) | 6, 19 | 2 / — (import not fixed) | yes: the payment profile through the buyer's answered enquiries to their farmer (`enquiries(buyer_id, id) where status in (..)` then `enquiries(id, farmer_id)`: the buyer–farmer pair is not unique, the chain through the enquiry's id is), and a payment's enquiry is the buyer's and names its farmer (an inclusion of `(enquiry_id, farmer_id)` in `enquiries(id, farmer_id)`, stricter: every writer) | 0 | 25 / 25 | 0 | 0 (#111) | 0 | not run (step 6 skipped) | — | steps 2–5 |
| owner (12-01) | drawn 42 | Supabase JWT, S, a sales CRM: each rep's opportunities, activities, interactions and goals, managers and admins by `papel_atual()` (a profile's role, a scalar), shared clients and documents for anyone signed in; six unnumbered scripts loaded by name (75 of 79 statements load: the security fixes sort before the scripts that create their tables, so their drops are not run and their creates clash with the old policies, which stay in force) | 8, 18 | 11 / — (import not fixed: the scalar role helper) | yes: `papel_atual() in ('gestor', 'admin')` as `papel(@uid, 'gestor') or papel(@uid, 'admin')` over `perfis(id, papel)` | 0 | 26 / 26 | 0 | 0 (#111) | 0 | not run (step 6 skipped) | — | steps 2–5 |
| kotizz (12-01) | drawn 45 | Supabase JWT, M, rotating savings groups (a Haitian *sòl*): organizers and members through definer helpers, contributions and payouts, a free plan limited by two quota triggers (one draft or active group per organizer, five members per group, unless the organizer's plan is 'pro'); sixteen unnumbered scripts loaded by name (147 of 170 statements load: pg_cron and a byte-order mark keep some out) | 7, 27 | 0 / 0 | partly, then yes: every policy as imported, the CHECKs on two `smallint` columns after a schema change (`integer`) and on two unscaled `numeric` ones after another (`numeric(p, s)`), and the two quotas after one language change (a limit exempting the groups a set names: `not pro_users(organizer_id)`, and through `groups` for the members) | 1 (#127) | 41 / 43 (43 / 43 after it) | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| science.beach (12-01) | drawn 49 | Supabase JWT, S, a science forum: authors' own posts, comments, reactions and votes, published posts and their comments for anyone (signed out too), profiles and topic coves public; six migrations (187 of 249 statements load: a backfill and a later migration name `posts` and `reactions` outside the search path) | 9, 21 | 1 / 0 | yes: every policy as imported but one, the comment read (`exists` over posts whose `or` reads a status and the author), as `published_posts(post_id) or authored_posts(@uid, post_id)` with two relations on `posts`; the CHECK on the nullable `image_status` as `image_status is null or image_status in (..)` | 0 | 26 / 26 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| jogo-futebol-completo (12-01) | drawn 51 | Supabase JWT, S, a football management game: each user's own team and item draws, shared NPC tournament state (one row, id 'global'), winners written only by the administrator (an email claim compared with a constant); four unnumbered scripts loaded by name (all 66 statements load) | 6, 22 | 0 / 0 | partly: every policy as imported (the email claim a context value), six of seven CHECKs; the seventh, `char_length(trim(name))` between 1 and 80, calls `trim`, declined (#128, with LIKE and regular expressions) | 0 | 28 / 29 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| landlord-compliance (12-01) | drawn 52 | Supabase JWT, M, a UK lettings-compliance app: organisations and their members, landlords (a member's organisation's, or the landlord's own account), their properties, certificates and transactions through definer helpers that chain them, owners editing their organisation, a public waitlist; nine migrations (all 116 statements load) | 11, 16 | 4 / 0 | partly: every policy, the four helpers as composed relations (`memberships . landlords(organisation_id, id) . "properties"(landlord_id, id)`, and from `landlords(user_id, id)`), so all 16; 11 of 15 CHECKs (`bedrooms` after a schema change, `smallint` to `integer`; a one-letter regex as an `in` list; a `CASE` as an `or` of two `and`s); four call `trim` or a regex, declined (#128, #125) | 0 | 27 / 31 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| Brave (12-01) | drawn 53 | Supabase JWT, S, a cyber-incident reporting portal: complainants' own incidents, evidence and notifications, responders and admins by a role read from `profiles` with a scalar subquery; one migration (all 38 statements load) | 7, 16 | 3 / 0 | yes: every policy as imported but three, where the scalar role subquery is compared with `= any(array['responder', 'admin'])`, as `profiles(@uid, 'responder') or profiles(@uid, 'admin')` (the evidence read also through `own_incidents` and the set `incident_ids`); every CHECK as imported | 0 | 23 / 23 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| PRAXA (12-01) | drawn 54 | Supabase JWT, L, a marketing-analytics service for companies: members of a company (a plpgsql definer helper) read its context versions, objectives, reports and the data of its live Meta, GA4 and Tiendanube connections; snapshots immutable, a context-version state machine, provider checks on connections; a `private` schema of 55 CHECKs; 32 migrations (all 917 statements load) | 196, 18 | 50 / 0 | partly: 30 of 31 policies (the helper as `company_member(@uid, company_id)`, each live-connection `EXISTS` as a set of connections, `live_ga4(connection_id)`, sound because the tables carry `(company_id, connection_id)` keys onto `integration_connections(company_id, id)`, after adding that key to `diagnostic_reports.connection_id`); the generation-matching read needs a membership keyed by a row column (refused by design, #131); 135 of 196 CHECKs (unscaled `numeric` after a schema change to `numeric(p, s)`, `num_nonnulls` and equalities of two tests as `or`s of `and`s, a sum of two non-negative counts as an `or`); 61 not: 33 regex (#125), 5 `trim` (#128), 17 JSON (#129), 5 date arithmetic (#130), 1 `octet_length` sum (#129); 12 of 18 triggers (six snapshot tables refusing every update as `transition .. : false`, the company's identity as a transition, five provider checks as inclusions into filtered relations on `integration_connections`, whose `provider` only the owner may change); six check another row when a row is written (#131) | 0 | 177 / 245 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| IS401byustudyspots (12-01) | drawn 56 | Supabase JWT, S, a campus study-spot finder: anyone reads buildings, spots and their reports, guests and users file reports on unreservable spots, an admin edits the catalogue while an admin session they unlocked with a code has not expired; floors locked; 23 migrations on the repo's local fixture `tools/dev/schema.sql` (which creates `User`), 224 of 274 statements load | 21, 3 | 24 / 0 | partly: 24 of 24 policies, the seven admin ones (`is_admin_unlocked()`: an 'admin' role claim and an unexpired `admin_sessions` row) after a relation's condition may say when (#132, `admin_sessions(user_id) where now_between(-, expires_at)`); 18 of 21 CHECKs (`double precision` after a schema change to `numeric(p, s)`, `smallint` to `int`, equalities of two NULL tests as `or`s of `and`s); 3 not: 1 regex (#125), 2 `trim` (#128); 1 of 3 triggers (the floor lock as a transition, deletes granted to no app role; its session-setting switch is the owner's); two hourly rate limits are date arithmetic (#130); value clamps and the auth-users triggers out of scope | 1 | 43 / 48 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| kalkulator (12-01) | drawn 57 | Supabase JWT, S, a removals firm's price calculator: staff (a definer helper over `auth.users`: a confirmed, unbanned, undeleted account of the firm's mail domain) read and write offers and read their events and the client-lookup log; the migrations' base tables (`calculations`, `calc_params`, `catalog_items`) are not in the repo; 14 migrations and `offers.sql`, 107 of 150 statements load | 1, 0 | 3 / 0 | yes: 9 of 9 policies (`private.is_staff()` as a trusted-function context value, `@staff = true`, as draws 31 and 42 read their helpers), 1 of 1 CHECK; the sign-up domain triggers on `auth.users` and an `offer_events` webhook are out of scope | 0 | 10 / 10 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| 10x-notes (12-01) | drawn 58 | Supabase JWT, S, meeting notes summarized by an LLM: owners keep their notes, tags and public links; a tag shared with a recipient shows them its notes, and the tag itself when it has notes; anyone reads a note through an enabled public link; 21 migrations (all 251 statements load) | 5, 4 | 5 / 0 | yes: 28 of 28 policies (the shared tag's `id in (select distinct notes.tag_id from notes where tag_id in (tag_access ..))` as a chain down to the tag's notes and back up, `tag_access . notes(tag_id, id) . notes(id, tag_id)`), 5 of 5 CHECKs (nullable ones with `is null or`); four touch triggers out of scope | 0 | 33 / 33 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| SEVIMLI (12-01) | drawn 60 | Supabase JWT, M, a marketplace with a community feed: shop owners run their shops, products, orders and payments; buyers their orders, reviews of what they bought and shared carts in circles; anyone reads the feed, reports posts but their own; admins (`profiles.role`) moderate; 19 migrations (all 555 statements load) | 32, 26 | 58 / 0 | partly: 57 of 58 policies (an order's items through `shops . orders(shop_id, id)`, a review of a product bought in a done order through `done_orders . order_items(order_id, id) . order_items(id, product_id)`, not one's own post after a policy's check may negate a membership of a column, #133); expired products hidden by the Tashkent calendar day of now (#130); 20 of 32 CHECKs (unscaled `numeric` after a schema change); 12 not: 7 regex (#125), 2 LIKE (#125), 1 `btrim` (#128), 1 `pg_column_size` (#129), 1 day-of-month (#130); 12 of 21 triggers in scope (author and owner stamps as `default @uid` with the policies' checks, protected columns as column guards for non-admins, the shop flags a non-admin inserts as the insert check, an append-only log as `transition .. : false`); 9 not: five hourly or daily rate limits and a plan's product quota with a lapsing plan (#130), an expired-product refusal on an order item, a product delete refused while it has orders or reviews, and the order trigger's value rules that bind callers but not `complete_order()` (#131); counters, logs and expiry stamps out of scope | 1 | 89 / 111 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| gympro (12-01) | drawn 62 | Supabase JWT, S, a workout log with an AI coach: users keep their day and period notes and coach conversations, and propose coach actions only as pending; the base tables (`exercises`, `workout_sets`, `training_cycles` and the rest) predate the migrations in the repo; 50 migrations, 37 of 68 statements load | 22, 1 | 6 / 0 | partly: 6 of 6 policies, 19 of 22 CHECKs (a `CASE` over `kind` as an `or` of `and`s, nullable ones with `is null or`); 3 regex (#125: push endpoints and keys, a memory's subject id); the trace flag trigger out of scope | 0 | 25 / 28 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| tomato-tab (12-01) | drawn 63 | Supabase JWT, S, a browser new-tab page: users keep their profile, settings, stats, websites, search log and Notion token; admins (a definer `is_admin()` over `user_profiles.role`) manage announcements, bans and default websites; anyone reads active, unexpired announcements and their replies; the repo's `supabase_deploy.sql` creates the tables, then 4 migrations (all 173 statements load) | 4, 0 | 13 / 0 | yes: 34 of 34 policies (`is_admin()` as a set, `expires_at > now()` as `now_between`, `auth.role() = 'service_role'` per role), 4 of 4 CHECKs; five touch triggers out of scope | 0 | 38 / 38 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| instant-date-arena (12-01) | drawn 64 | Supabase JWT, L, a dating app with chats, matchmaking, interest groups, stories, posts and an arena game: a profile is visible to its owner, a chat partner, a co-member of a group, a compatibility match or another waiting user (a plpgsql definer `can_view_user_profile`); users keep their own answers, follows, stories, reports and limits; 72 migrations, 423 of 482 statements load (seed rows for missing users and realtime publications fail) | 29, 24 | 124 / 0 | yes: 124 of 124 policies (the helper as an `or` of a chat partner both ways through the chat's key, `chats(user1_id, chat_id) . chats(chat_id, user2_id)`, group co-members `user_connections_groups . user_connections_groups(group_id, user_id)`, a match both ways, and `queue_waiting(@uid) and queue_waiting(id)`; `auth.uid()::text = user_id::text` as `user_id = @uid`), 29 of 29 CHECKs (nullable ones with `is null or`); every trigger is a counter, audit log, notification, score or touch, out of scope | 0 | 153 / 153 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| robinshop (12-01) | drawn 65 | Supabase JWT, S, a food bank's points shop: households read their own advances, members, scans and visits (a definer `my_household_id()`), admins (a definer `is_admin()` over `admins`) manage everything; 6 migrations (all 79 statements load) | 24, 0 | 9 / 0 | partly: 16 of 16 policies (both helpers as trusted-function context values, as draws 31, 42 and 57 read theirs), 13 of 24 CHECKs; 11 not: 4 `trim` (#128), 5 regex (#125), 2 first-of-month dates (#130) | 0 | 29 / 40 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| millennial-reign-app (12-01) | drawn 69 | Supabase JWT, M, a congregation's ministry records: members read their congregation, active business-witnessing participants write its calls, establishments and householders, elders read their congregation's records (definer helpers `is_elder`, `same_congregation`, `my_congregation_id`); 54 migrations (390 of 404 statements load) | 17, 1 | 42 / 0 | partly: 42 of 42 policies (memberships through calls, establishments and to-dos as composed relations, a to-do's own or its call's congregation as two chains), 11 of 17 CHECKs (5 after `smallint` to `int`); 7 not: 4 single-privilege tests with `@>` (a NULL element makes `= any` UNKNOWN under a NOT) and `<@` allowed values, a regex (#125), the profile self-update trigger (compares privilege sets less two pioneer kinds) | 0 | 53 / 60 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| pokescan (12-01) | drawn 70 | Supabase JWT, S, a trading-card collector's app: everyone reads profiles, collections, wishlists and prices; users write their own, and the two sides of a friendship or a trade read it; `schema.sql` then `rls.sql` (all 44 statements load) | 6, 0 | 15 / 0 | yes: 19 of 19 policies, 6 of 6 CHECKs (`is null or`) | 0 | 25 / 25 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| vision-coders (12-01) | drawn 71 | Supabase JWT, L, a civic-innovation hub: citizens file problems, government officers verify and allocate them, universities, faculty and student teams work the projects, industry funds and pilots them (definer helpers `auth_is_*()`, `auth_user_university_id()`, `auth_faculty_member_id()`, `auth_user_company_id()`); `docs/backend/schema/*.sql` by name, less the deprecated `01_phase0` and the test scripts (2,269 of 2,282 statements load) | 25, 35 | 153 / 0 | partly: 159 of 159 policies (helpers as trusted-function context values, the boolean ones `@auth_is_university = true`; project, milestone and pilot access as composed relations; a team member's teams through the row key, `team_members(student_id, id) . team_members(id, team_id)`; two insert checks keyed by a column after #134), 25 of 25 CHECKs (after `smallint` to `int`), 6 of 7 guard triggers (five affiliation guards and the users escalation guard as column guards and a restrictive insert check); 1 not: the problems tamper guard compares the nullable `citizen_id` with `<>` (a NULL edge) | 1 | 190 / 191 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| THIX-ID (12-01) | drawn 73 | Supabase JWT, M, an identity, chat and emergency-alert app: users read and write their own alerts, evidence and access requests (text user ids compared with `auth.uid()::text`), enterprise members their company's vault and delegations, admins (free-text role, compared lower-cased) manage the training catalogue; 24 migrations (242 of 251 statements load; `profiles` lives only in the project's database) | 1, 0 | 42 / 0 | yes: 54 of 54 policies (text ids as the `sub` claim, `@sub`, as draw 30 read them; an alert's evidence through `thix_emergency_alerts(user_id, id)`; the admins as `thix_admin_memberships(user_id) where lower(role) in (...)` after #135), 1 of 1 CHECK | 1 | 55 / 55 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| Event-Meal-Management-System (12-01) | drawn 74 | Supabase JWT, S, multi-tenant event catering: a super admin sees everything, an organizer their tenant's events, sessions, participants and check-ins, staff (registration, catering, finance) their own event within it; roles, tenant and event read by definer helpers from `users` | 2, 0 | 13 / 0 | yes: 13 of 13 policies (the helpers as trusted-function context values, the role an enum one, as draws 42 and 65); the override-reason CHECK is not (`length(btrim(..)) > 0`, trim declined) | 0 | 13 / 14 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| stimergie-image-hub (12-01) | drawn 75 | Supabase JWT, S as loaded, an image library for clients: users request their own zip downloads, admins (a `user_roles` row) manage roles and the legal pages; 53 migrations, of which only these three tables load (`profiles`, `projets`, `images`, `clients` and the rest live only in the project's database) | 1, 0 | 10 / 0 | yes: 12 of 12 policies, 2 of 2 CHECKs, as imported | 0 | 14 / 14 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| new-kandy-essence (12-01) | drawn 76 | Supabase JWT, M, a shop's stock, purchases and invoicing: every signed-in user reads the catalogue and the issued invoices (their lines and payments through a subquery over invoices, read as the caller), the owner (an active `profiles` row of role 'owner', a definer helper) manages everything; 36 migrations | 1, 0 | 42 / 0 | yes: 52 of 52 policies (the owner as `profiles(id) where role = 'owner' and active = true`, the issued invoices as a set relation); 59 of 70 CHECKs (unscaled numeric columns as `numeric(p, s)`); not: 7 with a regex (printable ASCII, digits, no line breaks), 3 with column arithmetic (paid plus credit equals the total, page width less margins times characters per inch), 1 with trim; the code and timestamp triggers derive data | 0 | 111 / 122 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| Tarsy (12-01) | drawn 77 | Supabase JWT, S, a remote coding-agent app: users own their machines, workspaces, agent tasks and push tokens, a free user has one workspace (a trigger reading `is_pro`); 37 migrations (195 of 205 statements load; the vault and the encryption keys do not) | 1, 0 | 31 / 0 | yes: 31 of 31 policies (the user's choice: the profile policy keeping the subscription columns, which reads the old row through a scalar subquery, admits nothing the blanket update policy left by a misnamed DROP does not, so it is written `check id = @uid`); 5 of 6 CHECKs; the workspace limit as `max 1 where not pro_users(user_id)`; not: the secret-pattern regex CHECK on `ai_context`, the push rate limit (10 a minute); the notification and timestamp triggers are out of scope | 0 | 37 / 39 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| AtlasPortal (12-01) | drawn 79 | Supabase JWT, S, a property-listing portal: owners manage their listings, users their favorites and messages, admins (an enum `role` on `profiles`) everything; a user may not change their own role; 5 migrations | 1, 0 | 20 / 0 | yes: 21 of 21 policies (the role kept, `role = (select role from profiles where id = auth.uid())`, as one membership per label of the enum, `profiles(@uid, 'user') and role = 'user' or ...`, since a membership's value may not be an enum column); 13 of 16 CHECKs; not: a phone regex, a non-blank trim, `array_length(images, 1) <= 20`; the counter, score, coordinate, date and plan triggers derive data | 0 | 34 / 37 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| FCU-Sigmaboy/backend (12-01) | drawn 81 | Supabase JWT, M, a second-hand exchange with points: users own their items, locations and profiles, a conversation's buyer and seller read and send its messages, a completed transaction's two parties rate it; 79 migrations (502 of 504 statements load), the last of which turns row-level security off on every table for a demo (the user's choice: taken over as written, the throwaway database's tables given RLS back for the import) | 1, 0 | 25 / 0 | yes: 28 of 28 policies (the conversation and transaction parties as relations, the completed ones filtered); 20 of 21 CHECKs (`smallint` as `int`); not: the six-digit code regex; the timestamp, statistics and reward triggers derive data | 0 | 48 / 49 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| cloud-flush-website (12-01) | drawn 82 | Supabase JWT, M, a hackathon site with a betting game: admins, judges and core volunteers (one-column role tables) run sessions, attendance and registrations, a team's leader and members see its bets and transactions, a team's chosen problem may not change; a schema and eight updates (147 of 148 statements load: a leading byte-order mark spoils the first DROP) | 1, 0 | 38 / 0 | yes: 48 of 48 policies (a team's actors as `teams(@uid, team_id) or team_member_of(@uid, team_id)`, the membership chained through the row key as its pair is not unique; `get_my_team_id()` as a trusted-function context value); 18 of 18 CHECKs; the problem-reselection trigger as a transition | 0 | 67 / 67 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| skybet (12-01) | drawn 83 | Supabase JWT, S, a betting site: users read and write their own profile, wallets, bets, transactions and withdrawal requests, everyone reads matches, games and promotions; one migration | 1, 0 | 19 / 0 | yes: 24 of 24 policies, 11 of 11 CHECKs, as imported | 0 | 35 / 35 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| chATS (12-01) | drawn 84 | Supabase JWT, S, a resume and cover-letter tool: users own their resumes, job descriptions, cover letters and preferences, profiles are public; one migration and a storage script (its bucket policies are out of scope) | 1, 0 | 17 / 0 | yes: 18 of 18 policies, as imported | 0 | 18 / 18 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| Lekichep/invoice (12-01) | drawn 85 | Supabase JWT, S, a customer portal for a firm's orders, invoices and tickets: users see their firm's rows (the firm read from their profile), the firm's admins manage it and its payment methods; one migration | 1, 0 | 20 / 0 | yes: 20 of 20 policies (the firm as `profiles(@uid, firm_id)`, routed through a lookup helper: the `profiles` policy reads `profiles`, which Postgres refuses as infinite recursion when a user reads it; the order history through `profiles . orders(firm_id, id)`) | 0 | 20 / 20 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| cairo-verre-workshop (12-01) | drawn 86 | Supabase JWT, M, a glazier's workshop (orders, documents, payroll, suppliers): admins of the application, two `app_metadata` claims (`role` and `application`), manage everything; 49 migrations (321 of 327 statements load; a cutover script's backup tables partly fail) | 1, 0 | 26 / 0 | yes: 26 of 26 policies (the claims as nested-claim context values, which import does not read under `(select auth.jwt())`; the three `workshop_state` policies import leaves out, as `authenticated` has no privilege on the table); 21 of 22 CHECKs (`smallint` as `int`); not: the JSON shape of the workshop payload; the line trigger derives data | 0 | 47 / 48 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |
| energy-insights-hub (12-01) | drawn 87 | Supabase JWT, M, a distributed-solar billing dashboard: admins (a `user_roles` row) manage everything, a user sees their clients' consumer units, bills and the remote plants linked to those clients; 13 migrations | 1, 0 | 29 / 0 | yes: 31 of 31 policies (a client's plants through `user_cliente_vinculo . cliente_usina_vinculo(cliente_id, id) . cliente_usina_vinculo(id, usina_id)`, the link's row key as the pair is not unique); 5 of 5 CHECKs (an unscaled numeric as `numeric(p, s)`); the timestamp triggers are out of scope | 0 | 36 / 36 | 0 | 0 | 0 | not run (step 6 skipped) | — | steps 2–5 |

Draws (seed `6e1c869`): every draw, eligible or not, and every skip.

| k | Repository (commit) | Tries | Outcome |
|---|---|---|---|
| 1 | Nasalciuc/BBC-AI-Chatbot-Admin-Panel (760ad7f) | 2 | ineligible under the amended rule: 13 policies, all `to service_role using (true)` |
| 2 | ThaCheesyMen/tokenqube (e7abeba) | 3 | taken over (rule 1 as amended: 1,973 of 2,024 statements load) |
| 3 | Akshat19244/dinevibe-flavor-find (1e80d1e) | 17 | taken over (rule 1 as amended: 78 of 87 statements load) |
| 4 | carosellagiuliano-max/ClaudeDesktop (be067f4) | 2 | taken over (rule 1 as amended: 842 of 898 statements load) |
| 5 | bahriddin-af/progprep (8d4723c) | 2 | ineligible: 3 policies, on 1 table |
| 6 | devp7477/Gear-Guard (6abcd22) | 3 | taken over (rule 1 as amended: all 201 statements load; 6 eligible policies on 3 tables stay in force) |
| 7 | jlozanodelgado/electoapp (6c94ae5) | 3 | taken over (rule 1 as amended: 177 of 232 statements load; 17 eligible policies on 14 tables) |
| 8 | lucazolvr/mango-money-whisper (7212247) | 6 | taken over (all 110 statements load; 25 eligible policies on 7 tables) |
| 9 | Cobs03/Egie-Ecommerce (a50e0fa) | 1 | taken over (rule 1 as amended: 518 of 636 statements load; 38 eligible policies on 19 tables) |
| 10 | Fir3fliesss/xmas-invitations (d7d0cbc) | 1 | ineligible: 6 policies, all `true` |
| 11 | saif0177/toy-shopBD (4b80ab6) | 6 | taken over (all 183 statements load; 51 eligible policies on 36 tables) |
| 12 | Xhenzouu/lead-intel-engine (252897e) | 6 | ineligible: 1 policy, `true` |
| 13 | ayankonji/chis (d6f8f12) | 1 | ineligible: 7 policies, all `true` |
| 14 | JosueChaves01/tripflow-cr (68ffa10) | 3 | taken over (rule 1 as amended: 82 of 89 statements load; 18 eligible policies on 10 tables) |
| 15 | arfanana/jarvis-operator (9e5043c) | 6 | taken over (all 136 statements load; 32 eligible policies on 16 tables) |
| 16 | Mirabiles/mirabile-career-roadmap (3784fed) | 4 | taken over (rule 1 as amended: 35 of 76 statements load; 14 eligible policies on 5 tables) |
| 17 | NikitaKuydin08/SabaiApply (e9051ed) | 13 | taken over (rule 1 as amended: 273 of 277 statements load; 65 eligible policies on 18 tables) |
| 18 | anshiwang8/codespaceleetcode (2224635) | 7 | ineligible: 10 policies, 4 conditional on 4 tables (the rest `true`) |
| 19 | ceprunsa/ceprunsa-page (0d06f9c) | 9 | ineligible: 10 policies, the 4 conditional ones bucket tests on `storage.objects` (1 table; the rest `true`) |
| 20 | shivanirm17/my-projects (a301cac) | 1 | ineligible: 5 policies, all `true` |
| 21 | 1806prabh-jpg/prabhjot-portfolio (14fff76) | 6 | ineligible: 4 policies, all `true`, on 1 table |
| 22 | Sabari-Vijayan/smartplace (913fe02) | 11 | ineligible: 3 policies, on 1 table |
| 23 | backupfadlan-afk/V.6-BKPOS (d234ff5) | 6 | taken over (rule 1 as amended: 155 of 238 statements load; 12 eligible policies on 4 tables) |
| 24 | AbhiramDhanvi/arceus-digital-hub (3ab7af2) | 26 | ineligible: 8 conditional policies, on 2 tables |
| 25 | bhupender-andpayments/andpay-platform (ce61413) | 4 | taken over (the first draw from the saved table, with the pre-check; all 580 statements load; 29 eligible policies on 15 tables) |
| 26 | BayTech-CSUMB/What-Can-We-Play-Today (c740e9a) | 1 | ineligible: 8 policies, all `true` |
| 27 | anshvarshney20/ai-marketing-agent (9a4840a) | 1 | taken over (92 of 111 statements load; 12 eligible policies on 12 tables) |
| 28 | knzexe/p023 (3307396) | 1 | taken over (all 54 statements load; 16 eligible policies on 5 tables) |
| 29 | DevloperAnuj/kalpana_latwade_ai_edu_tablet (dea4a23) | 13 | taken over (168 of 169 statements load; 25 eligible policies on 10 tables) |
| 30 | wendrick1998/alexia-cognitive-core (785da88) | 2 | taken over (79 of 86 statements load; 27 eligible policies on 9 tables) |
| 31 | WeWatchWall/stark-os (2d71afc) | 9 | taken over (all 578 statements load; 43 eligible policies on 18 tables) |
| 32 | thesamarpan-in/cabjnu-website (8ca58be) | 4 | taken over (all 46 statements load; 13 eligible policies on 9 tables) |
| 33 | Islandyout/lifetrack (11ec113) | 4 | ineligible: 8 policies, all `true` |
| 34 | Raamizkn/cs308-team9-ecommerce-app (32ad1a5) | 6 | taken over (rule 1 as amended: 104 of 179 statements load; 17 eligible policies on 9 tables) |
| 35 | PhilipTheBackendDeveloper/Klin-Ghana (ca98447) | 2 | taken over (all 120 statements load; 12 eligible policies on 11 tables) |
| 36 | ar-conseil/studio-lili (da7a6f2) | 7 | taken over (329 of 330 statements load; 77 eligible policies on 43 tables) |
| 37 | wesleialvessantos39/Maven-AI (28d9cbb) | 3 | taken over (all 22 statements load; 6 eligible policies on 3 tables) |
| 38 | Tijana0/luck-journal (edeaf24) | 4 | taken over (all 28 statements load; 5 eligible policies on 5 tables) |
| 39 | NIrmalpat3l/LeetLoop-DSA-MATE (1ddf866) | 4 | taken over (all 50 statements load; 18 eligible policies on 5 tables) |
| 40 | Exploit-009/Agriconnect-Liberia (234a5e4) | 4 | taken over (all 203 statements load; 19 eligible policies on 6 tables) |
| 41 | Simhateja17/Carryon_Backend (7797071) | 1 | skipped (rule 1: no policy loads; 180 of 270 statements load, the Prisma migrations never create the tables the 16 policies govern, `ChatMessage` and the support tickets among them, nor the columns a chat helper reads) |
| 42 | elofavoritos-glitch/owner (d6b87be) | 3 | taken over (75 of 79 statements load; 18 eligible policies on 8 tables) |
| 43 | 1st-Petaling-Jaya-Boys-Brigade/1stPetalingJayaBoys-Brigade- (d7bf7be) | 2 | skipped (rule 1: one eligible policy loads; 324 of 462 statements load, the migrations never create `bb_members`, `bb_config`, `bb_orders`, `bb_tasks` and the other tables their policies govern; what loads is four `false` policies and `active = true` on stories) |
| 44 | kazumasaxx/pg (fa958eb) | 4 | skipped (rule 1: three eligible policies load, on one table; 37 of 40 statements load, the rest restate policies an earlier migration made; the other six policies are `true`) |
| 45 | LlMrc/kotizz (c97a3b7) | 3 | taken over (147 of 170 statements load; 26 eligible policies on 7 tables) |
| 46 | Libbyjane35/Triqu (d34139b) | 5 | skipped (rule 1: no policy loads; 97 of 223 statements load, the migrations never create `schools`, `classes`, `user_profiles`, `questions` or the other tables their policies govern) |
| 47 | shekar2280/dispatch-ai (94ff75d) | 13 | skipped (rule 1: no eligible policy loads; the documented baseline `schemas/schema.sql` loads 176 of 178 statements, its 14 policies give `service_role` every row, and the two with a condition call `private.current_org_id()`, a schema it never creates) |
| 48 | Armib20/ram (c4c81a5) | 22 | skipped (rule 1: no eligible policy; its three scripts' policies are all `using (true) with check (true)`, so none was loaded) |
| 49 | moleculeprotocol/science.beach (6b5d2a1) | 7 | taken over (21 policies on 6 tables, 16 eligible on 5) |
| 50 | YongilChoi/care.todak.ai.kr (7be8760) | 9 | skipped (rule 1: 30 of 30 statements load, but the eight conditional policies are on one table, `audio_files`; the other two are `true`) |
| 51 | victorpru/jogo-futebol-completo (57c327f) | 3 | taken over (all 66 statements load; 16 eligible policies on 5 tables) |
| 52 | sailenceresw/landlord-compliance (b8b0975) | 2 | taken over (all 116 statements load; 15 eligible policies on 10 tables) |
| 53 | 2514-Aditi/Brave (fead573) | 6 | taken over (all 38 statements load; 13 eligible policies on 5 tables) |
| 54 | horaciococodrilo-alt/PRAXA (704933f) | 21 | taken over (all 917 statements load; 31 eligible policies on 26 tables) |
| 55 | The-AI-Aces/LocalPulse (005b597) | 1 | skipped (rule 1: 122 of 131 statements load, the draft `db/schema.sql` then the dump `schema.sql`; of 17 policies only two have a condition, both on `profiles`) |
| 56 | crehks/IS401byustudyspots (e608175) | 5 | taken over (224 of 274 statements load on the repo's local fixture; 14 eligible policies on 10 tables) |
| 57 | dmehov-max/kalkulator (c950c2a) | 2 | taken over (107 of 150 statements load; 5 eligible policies on 3 tables; the loader's `auth.users` gained the columns GoTrue's own migrations add on stock Supabase, `email_confirmed_at`, `banned_until`, `deleted_at` and the rest, which the helper reads) |
| 58 | abialobrodzki/10x-notes (2240e38) | 5 | taken over (all 251 statements load; 26 eligible policies on 5 tables) |
| 59 | syaifulizhan/syaifulizhan (14c9da9) | 1 | skipped (rule 1: five policies in the repo, three `true`; the two with a condition are on two tables) |
| 60 | TERMINATOOOOOOOr/SEVIMLI (371f356) | 1 | taken over (all 555 statements load; 50 eligible policies on 23 tables) |
| 61 | manojsingh/ace-manager (7f148dc) | 8 | skipped (rule 1: 43 of 110 statements load by name; no script creates `profiles`, `leagues` or their sessions, so the two conditional policies left are both on `notifications`) |
| 62 | Yung-Chi-Wu/gympro (14ff287) | 4 | taken over (37 of 68 statements load; 5 eligible policies on 4 tables) |
| 63 | jiangjianghong/tomato-tab (e25dcf6) | 5 | taken over (all 173 statements load, the root `supabase_deploy.sql` first; 33 eligible policies on 12 tables) |
| 64 | SpaceCowBoy-89/instant-date-arena (b4d4e58) | 11 | taken over (423 of 482 statements load; 99 eligible policies on 36 tables) |
| 65 | svdockum/robinshop (e31beb8) | 9 | taken over (all 79 statements load; 14 eligible policies on 9 tables) |
| 66 | serband1995-hue/Fahrlehrer-Kompass- (1298b49) | 1 | skipped (rule 1: 286 of 695 statements load; the base tables live only in the project's database, and the sampled `supabase/schema/rechte-abzug.sql` is a read-only dump of its policies, marked not to run; one `true` policy loads) |
| 67 | iZzIbRaHiM/ALFazalMarque (414984e) | 8 | skipped (rule 1: eight policies on four tables, each `true` or `auth.role() = 'authenticated'`, which is a constant for each role) |
| 68 | harihartosuryaangestiono/Time-Travel-Design (d94a14a) | 2 | skipped (rule 1: 200 of 565 statements load; no script creates `organizations`, `expenses` or the other base tables, and no policy loads) |
| 69 | franznean14/millennial-reign-app (563174e) | 15 | taken over (390 of 404 statements load; 41 eligible policies on 13 tables) |
| 70 | Steveibbo1986/pokescan (8bbe650) | 7 | taken over (all 44 statements load; 15 eligible policies on 6 tables) |
| 71 | uvpraveenkumar0-cmd/vision-coders (75be116) | 17 | taken over (2,269 of 2,282 statements load; 153 eligible policies on 36 tables) |
| 72 | alexdpgroup/Personal-DP-CRM-Code (52a0ed6) | 5 | skipped (rule 1: eleven policies on five tables, every one `true`) |
| 73 | sonathixgroup-ai/THIX-ID (f1aed84) | 8 | taken over (242 of 251 statements load; 42 eligible policies on 22 tables) |
| 74 | killiansarsah/Event-Meal-Management-System (61f7dee) | 6 | taken over (47 of 47 statements load; 13 eligible policies on 9 tables) |
| 75 | EruditioFR/stimergie-image-hub (94b39ac) | 1 | taken over (125 of 257 statements load; 10 eligible policies on 3 tables) |
| 76 | david9644/new-kandy-essence (8e231b1) | 14 | taken over (631 of 631 statements load; 42 eligible policies on 23 tables) |
| 77 | LeddoEngano/Tarsy (977affe) | 1 | taken over (195 of 205 statements load; 31 eligible policies on 9 tables) |
| 78 | 082Tech/hubfrete-main (8fe5908) | 1 | skipped (rule 1: 68 of 194 statements load; no script creates `financeiro_entregas`, `carga_eventos` or the other base tables, and no policy loads) |
| 79 | axistrafficstudio/AtlasPortal (aebc8a9) | 2 | taken over (176 of 176 statements load; 20 eligible policies on 5 tables) |
| 80 | hishamalzilai/faqeed (2590bcb) | 11 | skipped (rule 1: eleven policies on three tables, one conditional, the rest `true`) |
| 81 | FCU-Sigmaboy/backend (6e8b76d) | 3 | taken over (502 of 504 statements load; 25 eligible policies on 11 tables, row-level security off on all) |
| 82 | AWS-Cloud-Club-VITC/cloud-flush-website (45bd9da) | 5 | taken over (147 of 148 statements load; 38 eligible policies on 18 tables) |
| 83 | holamoniess-pixel/skybet (7026844) | 4 | taken over (63 of 63 statements load; 19 eligible policies on 8 tables) |
| 84 | Sarthakischill/chATS (d041fdd) | 3 | taken over (45 of 45 statements load; 17 eligible policies on 5 tables) |
| 85 | Lekichep/invoice (74474dd) | 2 | taken over (52 of 52 statements load; 20 eligible policies on 11 tables) |
| 86 | souify993-create/cairo-verre-workshop (97fd455) | 12 | taken over (321 of 327 statements load; 26 eligible policies on 24 tables) |
| 87 | EugenioEvo/energy-insights-hub (bb7c3ca) | 17 | taken over (263 of 263 statements load; 29 eligible policies on 14 tables) |

Language closure after draw 87: **met, provisionally**.  Over the last 20 drawn takeovers (draws 62
to 87), 1,048 / 1,089 objects are expressible as loaded (96.2%, 95% lower bound 93.4%); 2 of the 20
needed a language change (95% upper bound on the chance, 28%).  The 41 objects not expressible are
CHECKs and triggers the language declines: a regular expression (19), trim (7), arrays compared as
sets or measured (`@>`, `<@`, an array's length; 7), arithmetic between columns (3), date arithmetic
(2), a NULL edge of a nullable column's `<>` (1), a time-window rate limit (1) and a JSON shape (1);
every policy of the 20 is expressible.  Pooled share
over every drawn takeover, with the language as each found it: 3,062 / 3,348 (91.5%: 438 / 442,
47 / 47, 83 / 125, 41 / 41, 37 / 37, 33 / 40, 87 / 87, 53 / 97, 31 / 31, 36 / 36, 15 / 15, 66 / 66,
34 / 34, 85 / 95, 14 / 14, 16 / 16, 31 / 32, 34 / 34, 55 / 80, 23 / 23, 16 / 23, 29 / 29, 125 / 128,
9 / 9, 6 / 6, 22 / 22, 25 / 25, 26 / 26, 41 / 43, 26 / 26, 28 / 29, 27 / 31, 23 / 23, 177 / 245, 43 / 48, 10 / 10, 33 / 33, 89 / 111, 25 / 28, 38 / 38, 153 / 153, 29 / 40, 53 / 60, 25 / 25, 190 / 191, 55 / 55, 13 / 14, 14 / 14, 111 / 122, 37 / 39, 34 / 37, 48 / 49, 67 / 67, 35 / 35, 18 / 18, 20 / 20, 47 / 48, 36 / 36).  Draws 9 to 16 had
been loaded without the stock image's `extensions` and `storage`; re-run with them, only
Egie-Ecommerce's schema changed (12 more policies load), and its row is the re-run's.

postgrest-starter-kit, the first row chosen by the program (empty identity cell, unexercised
pattern), loaded unchanged as the superuser its Docker setup uses.  Its claims come through helper
functions, so the existing trusted-function identity read them with no new construct.  The wrong
answer was in the bypass paths: the callers are roles the spec never names, because the policies
bind only the view owner.  Today's policy let a signed-in user delete or take over another user's
public todo; the deployed rules refuse both through the real API (checked as `webuser` on
`api.todos`).

neutree was chosen for session settings at size L and turned out not to fill that cell: its
policies read the user through GoTrue's `auth.uid()`, which import takes as the Supabase identity,
and read `request.jwt.claims` directly only inside triggers.  It was loaded unchanged (GoTrue's
own migrations run by its image, then 141 migrations and the seed, as superuser).  The first import
failed at every composite field (`(metadata).workspace`); after #94 it reads them, and after #95 it
reads plpgsql helpers of guards and one return, but every permission check ends in
`user_role_assignments()`, a set-returning UNION over groups, teams, org units and service
accounts, so the policies stay opaque, now in finer parts (147 blocks for 119).  Rewriting the RBAC
in MLS needed relations over composite fields (#97).  A second import after #97 reads the
composite-field keys but still leaves 147 blocks: 145 reach `user_role_assignments()`, whose
`UNION ALL` of four subject paths import does not split, one arm reading org-unit ancestors from a
materialized path and one synthesizing rows from unnested role arrays.  Import now reads a union of
membership subqueries as the or of its arms (#100), but neutree's arms still stay opaque: its helper
is a row-returning function in FROM, under a definer plpgsql caller, with arms built from CTEs,
`unnest` in FROM and synthesized rows.  The row stays
import-only and does not count toward convergence.

Step 5 on neutree, by hand against the skeleton (`mls check` only: the seed holds one role
assignment and no teams, org units or service accounts, too little to compare on), for
`has_permission`, which 106 of the blocks call.  It reads only global assignments, through four arms:

- **Direct assignments**: expressible after two schema changes.  No hop may read a field (hop columns
  must be NOT NULL and a field never is), so the RBAC tables lose their composites; and the role's
  permissions, an `enum[]`, become a join table `role_permissions(role, permission)`.  Then
  `global_perm = role_assignments(user_id, name) where global and deletion_timestamp is null .
  role_assignments(name, role) . role_permissions(role, permission)`, read as
  `global_perm(@uid, 'endpoint:read')`, checks (keyed by the assignment's name, since a user may hold a
  role twice and a relation's pair must be unique).
- **Teams**: not expressible.  Four hops (team, assignment by subject, role, permission; at most
  three), conditions on intermediate tables (team active, subject kind `Team`, global, not deleted;
  only a base relation has `where`), and "the caller is not a service account", a negated membership.
- **Org units**: the hierarchy is expressible after adding a parent id and a depth column, but roles
  flow down from an ancestor's assignments, so the check is "the assignment's unit is above the
  user's", and `in_group` reaches only downward from the caller's groups, to a column of the row;
  it cannot continue into assignments and permissions.
- **Service accounts**: not expressible.  Rows from an array's elements, a default when the team has
  no row, and a filter that is a negated array test.

The language gaps, in order of reach: a hop over a field; a condition on a hop; a membership that
ends in a set or a hierarchy (continuing a chain); more than three hops; upward hierarchy reach (#101).

After four of them (11-28: nullable hop columns, hop conditions, a membership with some value, up to
six hops), written again by hand against the unchanged skeleton, both arms check and compile:

- **Direct**: `global_assignment = role_assignments("spec.user_id", "metadata.name") where "spec.global"
  = true and "metadata.deletion_timestamp" is null`, then `reads_endpoints = global_assignment .
  role_assignments("metadata.name", "spec.role") . roles("metadata.name", id) where 'endpoint:read' =
  any("spec.permissions")`, read as `reads_endpoints(@uid, _)`: no composite flattened, the `enum[]`
  kept.
- **Teams**: `team_members(user_id, team_id) . teams(id, "metadata.name") where "status.phase" =
  'Active' . role_assignments("spec.subject_name", "metadata.name") where "spec.subject_kind" = 'Team'
  and "spec.global" = true and "metadata.deletion_timestamp" is null . role_assignments("metadata.name",
  "spec.role") . roles("metadata.name", id) where 'endpoint:read' = any("spec.permissions")`, four hops,
  read with `(@uid, _)`.  Left out: "the caller is not a service account", a negated membership.

- **Org units** (11-28, after a chain may go up a hierarchy): `org_member . up org_tree .
  org_units(id, "metadata.name") where "status.phase" = 'Active' . role_assignments(..) where
  "spec.subject_kind" = 'OrgUnit' and .. . role_assignments("metadata.name", "spec.role") . roles(..)`,
  checks and compiles after one schema change: `org_units` gets a `parent_id` and a `depth` column
  (a hierarchy needs an id-typed parent and a depth bound; neutree has the parent's name and a
  materialized path).  Left out: the member's own unit must be active, which gates every ancestor.

The rest (11-28, after a policy may negate a membership that reads no column, and a hop may step to
an array's elements), all four arms in one spec (`mls check` and `mls compile` pass):

- **Teams, complete**: `... and not is_service_account(@uid, _)`, with `is_service_account =
  service_accounts(id, kind)`.
- **Org units, complete**: `... and own_unit_active(@uid, _)`, with `own_unit_active = org_member .
  org_units(id, path) where "status.phase" = 'Active'`.  Exact because `org_unit_members.user_id` is
  the primary key: a user is in one unit, so "my unit is active" is a fact of the caller alone.
- **Service accounts**: two policies.  With a permissions row: `service_account_team_active(@uid, _)
  and service_account_reads_endpoints(@uid, _)`, where the second is `enabled_service_account .
  team_application_permissions(team_id, "roles"[]) where workspaces is null . roles("metadata.name",
  id) where 'endpoint:read' = any("spec.permissions") and not (<24 management permissions>)`.  Without
  one, the default role: `service_account_team_active(@uid, _) and not
  service_account_team_has_permissions(@uid, _) and role_reads_endpoints('model-invoker', _)`.  The
  team's activity is a separate conjunct (a hop's key and value must differ, so `teams(id, id) where
  active` is no step), exact because a service account has one team.

Two differences remain, both NULLs inside arrays: a `workspaces` array holding a NULL element is
global in neutree (`unnest` yields a NULL workspace) and not in the spec, and a role whose
permissions hold a NULL element is never a management role in neutree (`&&` ignores NULLs) but its
`not ('x' = any(..) or ..)` is UNKNOWN in the spec, so it grants nothing.  Neither has been run against
data: the seed holds one role assignment and no teams, org units or service accounts.  Import still
reads none of it: the helper is one SECURITY DEFINER call (#100).

logto-io/logto, chosen for the empty database-roles cell at size L: each tenant connects as its own
login role (`logto_tenant_logto_default`, `..._admin`, members of the group `logto_tenant_logto`), and
every tenant table has a restrictive `tenant_id = (select id from tenants where db_user = current_user)`
and a permissive `using (true)`.  Loaded unchanged with the official image's `npm run cli db seed --
--swe` (v1.46.0) on postgres:17.  Baseline: 79 tables, 153 policies (three distinct expressions), 76
opaque blocks, every one the tenant restriction: a column compared with a scalar subquery (#104).

Step 5, by hand against the skeleton: `relation tenant_of = tenants(db_user, id)`, a restrictive
`tenant_of(@role, tenant_id)` on every table with the column (a selector), the permissive `true` on
all of them but `service_logs` (closed to tenants; selectors have no negation, #108, so a named
list), the tenants row by `db_user = @role` for select, and its four-column read grant.  The twelve
cross-table CHECKs (`check_role_type(role_id, 'User')`: the referenced role is of that type) are
inclusions into filtered relations keyed by `(tenant_id, id)`, which is stricter than Logto's: its
helpers are plpgsql invoker functions, so their subquery runs under the caller's RLS, and a role of
another tenant is invisible, the comparison NULL, and the CHECK passes (the key is on `role_id`
alone).  Deployed in a clone of the loaded database and compared as both tenant login roles: reads
identical on 237 role and table pairs, writes on 318 of 322 probes, the four others the stricter
rule (another tenant's role refused) and an error code.  Not stated: the `set_tenant_id` trigger,
which fills a NULL `tenant_id` with the caller's tenant (#106); it stays foreign, enforcement is
unchanged, and only a lower bound for an insert that leaves the column out cannot be proved.

The hand-written spec could not deploy at first: generated names on 46-character tables ran past
Postgres's 63 bytes and collided (#102; first thought to be a silent wrong answer, checked: every
path fails loudly), and an inclusion named like the CHECK it replaces clashed with it, which
preflight did not report (#107).  The wrong answer was in import: `tenants`'s `for all` policy was
imported as `all`, so `before.mls` let a tenant write the tenant row that its grants refuse (#103).
After the fixes import reads all 155 expressions with no opaque block, and `before.mls`, deployed in a
clone, matches the live database on every read and write probed.

Step 6.  Requirements in Logto's words (own tenant's rows on every `tenant_id` table but
`service_logs`; `service_logs` and `systems` closed; the tenant row's four columns, read only; the
twelve type facts within one tenant).  Run 1 proved after one repair round with 764 properties,
but two sentences read two ways: "a row whose tenant_id is empty" became `tenant_id <> ''` on every
rule (the column is NOT NULL: the sentence meant a state that cannot occur), and "never moves a
row to another tenant" became transitions that bind the service's own roles too.  Run 2, with the
first sentence dropped and the second stated for tenants only, proved first try: 9 relations (the
type facts as filtered `(tenant_id, id)` relations, the same as by hand), 90 rules, 396
properties.  The properties pass reported that the facts have no property template (inclusions
into filtered relations are refused in `invariant_preserved`) and neither has a read column limit;
both are rules, checked by inspection.  `diff before.mls spec.mls`: 0 access changes, 12 integrity
changes (the facts, `true` before because import cannot read a CHECK whose helper reads another
table).  check and preflight OK; deployed in a clone with Logto's CHECKs kept: reads identical on
237 role and table pairs, writes on 320 of 322 probes, the two others another tenant's role refused;
drift none (91 assumed, 426 foreign), status 79 proved.  What the project taught: a tenant model on
database roles needs nothing new, the work was in import (a policy narrowed to the role's grants, a
scalar subquery as a membership) and in names Postgres bounds; and a requirement sentence about a
state the schema rules out is not harmless, the model writes a rule for it.

An open question for a later takeover on plain PostgREST: the
anonymous role there is `anonymous`, which the Supabase identity does not know is signed out
(it knows `anon`), so the proofs would let it carry a user id.

What the backfill shows: class B and C fixes fall over the last four rows (8, 6, 4, 3), but those
projects also got smaller.  Class A did not fall steadily: midday had three.  Five of the six class
A fixes concern callers without a full identity (signed-out visitors, `to public` policies, the
anonymous role), which is where the next takeovers should press.  The provisional count stands at
0: postgrest-starter-kit (class A, #91) reset it after slack-clone.  Its class A fix is of a new
kind: roles outside the spec.

## Coverage

The axes a project is placed on.  A cell is a combination that matters; the next project should
fill one no row has filled.

- **Platform and identity**: Supabase JWT (`auth.uid()`, claims); plain Postgres with a trusted
  function; session settings (`current_setting(..)`, as PostgREST's `request.jwt.claims`);
  database roles per user (`current_user`).
- **Size**: S (under 10 tables), M (10–30), L (over 30).
- **Patterns**: ownership through parents; tenants and teams; RBAC (tables, arrays, claims);
  sharing by flag or by grant; hierarchies (folders, org trees); signed-out reads; schemas other
  than `public`; enums, arrays, citext; views and SECURITY DEFINER functions as the API.

| Identity | S | M | L |
|---|---|---|---|
| Supabase JWT | rbac, nextbase, slack-clone | scarpar, aural-oss, basejump | chatbot-ui, midday, neutree (plain PG, import only) |
| Trusted function | | graphile/starter | |
| Session settings | postgrest-starter-kit | | |
| Database roles | | | logto |

Logto's share counts each of its 76 `set_tenant_id` triggers (#106, the caller's tenant filled in as
a column default) as not expressible: 168 of 244 objects in scope (153 policies, 15 CHECKs, 76
triggers), 69%, though every policy and CHECK is expressible.  Its 11 other triggers maintain data
and are out of scope.

Patterns not yet exercised by any row: hierarchies, signed-out reads of public content at scale,
session settings read directly in policies (not through helpers).
Exercised at import only: composite columns, plpgsql permission helpers (neutree).

## Drawing a project

The population is the public GitHub repositories with SQL files containing `create policy` (code
search, `"create policy" language:SQL`: some 930,000 files on 2026-11-29; forks only where search
indexes them, when they have more stars than their parent).  Search returns at most 1000 results
per query, so the population is never listed: `docs/design/takeover_draw.py SEED k` draws the k-th
project, every repository equally likely.  It picks a matching file uniformly (an index into all
matches, then halves of the size range, counted, down to a slice search can page through), and keeps
its repository with probability one over the repository's matching files, so a project with many
migration files is not favoured.  GitHub's counts are estimates, which skews the pick slightly; the
log of every try (`--log`) is kept with the row.

From draw 25 on, three changes make a try cheap, since search answers this account about two to
four requests a minute and bisecting anew took about a dozen a try (draw 24: 26 tries, four hours).
The slices are counted once into a table (`--build-table`, committed as `takeover_slices.jsonl` with
its build date) and the index is drawn from its total (`--table`); the pick is uniform over the
files as counted at the build.  The table built on 2026-11-30 holds 849,627 files in 1,218 slices,
against search's own estimate of some 928,000 for the whole range (the slices' small counts are
the closer).  Each try logs its slice's live count beside the table's, at no extra search; when a
draw's slices sum more than 5% away from the table's, the table is rebuilt before the next draw.  Each
repository's count is saved across draws (`--repo-files`).  And a try is first read in a clone of
its repository, at no search (`--precheck`): one with fewer than five `create policy` statements, or
naming fewer than three tables, cannot be eligible and is rejected before its count is searched.
Rejecting such tries leaves the draw uniform over the repositories that pass, which hold every
eligible one, so the pooled draws are drawn as before; what changes is that those repositories are
no longer logged as ineligible draws.  Checked against draws 1 to 24: every eligible draw passes,
and six of the eleven ineligible ones fail.  The count itself stays search's: a clone
holds more matching files than search indexes (19 of draw 24's 21 repositories, up to 11 against 3),
and the pick is among the files search indexes.

- **Seed**: `6e1c86900d8e979c8dac6dc21122d538f9a383d0`, the commit that fixed this protocol, chosen before any draw.  It is never
  changed; a new seed starts a new series, and draws from two series are not pooled.
- **Eligible**: at least five policies, on at least three tables, that give a role without BYPASSRLS
  some rows under a condition other than `true` (read in a shallow clone at the commit drawn).  A
  project whose policies only restate what a trusted role already has (`to service_role using
  (true)`) or open a table wholesale says nothing about what the language can express.  An
  ineligible draw is logged as such and the next k is drawn; eligibility is part of the population,
  not a skip.  This rule was amended after draw 1, which the first rule (five policies on three
  tables) admitted with only `to service_role using (true)` policies; draws are pooled from draw 2.
- **The claim** is about this population, which is mostly small projects; the log states the size
  mix (S, M, L) of the draws it pools.

A drawn project is skipped only for a reason fixed in advance, and the skip is logged (draw number,
repository, reason) under the log's table, since dropping the hard ones would bias the share
upward:

1. fewer than five eligible policies load.  The migrations are run on a stock image (`postgres`, or
   `supabase/postgres` with what a new Supabase project has before its migrations: the
   `extensions` schema on the search path with `uuid-ossp` and `pgcrypto`, the `storage` schema's
   tables and the `supabase_realtime` publication), in order, statement by statement, each in its
   own transaction; the statements that fail are run again, in order, in later passes until a pass
   loads none, except a `DROP`: one that fails where it stands dropped nothing there, and run again
   after the later migrations it would remove what they made (a script that clears old policies
   before its tables exist), so it is reported and never run again.  What still fails was never in force and is not scored: the row lists how many
   statements, and the policies among them.  The takeover is of the database the migrations build.
   (Amended twice during draws 1–4: three of the first four eligible draws had migrations out of
   order, and none was complete, its tables partly made outside the migrations.  The rule applies
   to every draw, earlier ones re-run under it.  The `DROP` exception was added at draw 29, whose
   loader had otherwise removed 11 of its 25 policies; re-run under it, draw 9 gained one policy and
   draw 23 two, all expressible, and draw 7's policies were unchanged.)
2. its policies are dead: no role the application connects as is granted the tables;
3. it is a copy of a project already run (same policies up to names).

A project is never skipped because its policies look hard to express.

## Choosing the next project

Chosen takeovers go on alongside drawn ones: they look for class A faults where MLS is weakest,
which a random draw finds slowly.  They count toward the class A test above, not toward language
closure: they have no line in `takeover_scores.jsonl`.

1. Prefer an empty identity cell; then an empty size within a filled identity; then patterns no row
   has exercised.
2. Within that, prefer the project that exercises the most unexercised patterns, and one whose
   policies are its own (not generated by a framework MLS already reads).
3. Every third takeover goes back to the most-covered cell (Supabase JWT) with a large project, as a
   regression check: it should need no class A or B fix.
4. Record the choice and the reason in the row before loading.

## Candidates

To vet before choosing: each must have RLS policies in its migrations and load on a stock image.

- **A project whose policies read `current_setting(..)` directly** (newer PostgREST apps read
  `current_setting('request.jwt.claims', true)::json ->> 'sub'`): session settings, M or L; not the
  `app.*` shape the session-setting identity reads, so expect a class B finding.  Vet the policies
  themselves, not the docs: neutree's guide shows this shape, but its policies call `auth.uid()`.
- **An application with per-user database roles**: fills database roles.
- **A Supabase project with folders or nested organizations**: exercises hierarchies.
- **A large Supabase project as the regression check** (rule 3).
