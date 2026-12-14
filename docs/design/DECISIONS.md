# Decisions (settled 2026-11-01)

Each decision is final for v1 unless marked *implementation default*, which Claude Code may revise
with a written rationale in this file.

## Foundations

**D1. Identity: pluggable adapters, Supabase first.**
The spec declares an identity provider. v1 ships two adapters:
- `supabase`: context comes from `auth.uid()` and `auth.jwt()` claims (always wrapped as
  `(select auth.uid())` for InitPlan evaluation). Trust assumption, stated in every proof report:
  clients reach the database only through Supabase's API layer, which verifies the JWT before
  setting the request claims; direct database connections by untrusted clients are out of scope.
- `pg_roles`: identity is `current_user` / role membership. No external trust assumption.
Rejected: raw `current_setting('app.*')` as identity (any client can `SET` it). *Amended (D47):* a third
adapter, `session_setting`, with its trust assumption stated in every report; the rejection
stands for a direct connection.

**D2. v1 scope adds four constructs** to the existing fragment (comparisons, membership,
and/or/not, CHECK, inclusion/FK, row transitions):
- group hierarchies (D5), cardinality limits (D4), time-bounded access, column-level rules.

**D3. Escape hatch: explicit `opaque` blocks.** A named block of raw SQL with a declared signature
(columns and context it reads). Modeled as an uninterpreted predicate. Every proof that depends on
one reports "conditional on: <names>". Opaque blocks are excluded from performance guarantees and
flagged in access diffs.

**D4. Cardinality limits lock a parent row.** The generated trigger runs
`SELECT ... FOR UPDATE` on the parent (group/tenant) row before counting. Serializes writers per
group only; correct under READ COMMITTED. A cardinality rule requires a declared parent table.
Proof side: counts are integer-valued uninterpreted functions with per-transition axioms (LIA + UF).

**D5. Hierarchies use a declared maximum depth.** The solver unrolls to that depth. The bound is
also enforced in the data (stored `depth` column = parent depth + 1, `CHECK (depth <= d)`).
Policies compile to an uncorrelated array InitPlan built by a recursive CTE, so they stay index-driven.
*Implementation default:* `parent_id` is immutable in v1 (a Transition rule), which rules out cycles
and subtree depth recomputation. Reparenting is v2.

**D6. Evaluation set: real patterns + synthetic.** Seed 30–50 cases from anonymized real-world RLS
patterns David has seen in the field; expand with solver-graded synthetic mutations.
Built in Milestone 4, but the case format is defined in Milestone 1 (see `docs/design/archive/ROADMAP.md`).

## Change over time

**D7. All four evolution features are v1:** access diff between versions, migration generation
(online-safe ordering, `NOT VALID` then `VALIDATE`), pre-flight data check for new invariants,
drift detection against the live catalog.

**D8. Greenfield only in v1.** MLS owns the schemas it creates. No import of existing hand-written
policies. (Drift detection still reports foreign objects on MLS-owned tables.) *Amended (D45):* greenfield
is the `owned` mode; `adopted` and `observed` exist, and a policy MLS did not write is lifted
(D46) or an opaque block.

## Intent and trust

**D9. Properties: template library + custom.** Templates: tenant isolation, monotonicity in
membership, write ⊆ read, column immutability, least privilege (no role sees more than declared),
invariant preservation (inductive). Custom properties use the MLS predicate language.  (D40 adds
`must_allow`, the lower bound; everything else here is an upper bound.)

**D10. Humans approve properties + scenarios.** The approval artifact is the plain-English property
list plus generated scenarios: allowed and denied examples, every counterexample, every access-diff
change. Humans never need to read MLS or DDL.

**D11. Compiler correctness: two parallel tracks.**
- Ship on translation validation + per-template differential tests + mutation checks in CI.
- Separately, a Lean 4 formalization of the core semantics (3VL, policy combination, templates).
  Not on the critical path of any milestone.

**D12. Postgres 15, 16, 17, 18** in the semantic model and the CI matrix.

## Enforcement and performance

**D13. Bypass paths: emit hardening and verify it.** The compiler emits: app roles are not table
owners, no `BYPASSRLS`, `ALTER TABLE ... FORCE ROW LEVEL SECURITY`, `REVOKE TRUNCATE`, no grant of
`SET` on `session_replication_role`. Drift detection verifies these. Proof reports list the remaining
trusted roles (owner, superuser) explicitly. *Amended (D45):* on `adopted` tables hardening is
verified or assumed, never silently emitted.

**D14. Performance is checked three ways:** generated indexes for every membership/comparison atom;
EXPLAIN checks in CI asserting each policy atom appears as an index condition at realistic scale;
a leakproof lint for operators commonly used against protected tables.

**D15. IR: JSON + JSON Schema** (generated from the pydantic models), enabling constrained decoding.
A generated English rendering is the human view. *Amended (D50):* the JSON Schema
constrains the canonical serialization, not the only input; terse is a second concrete syntax
of the same model.

**D16. LLM loop (Milestone 4): separate passes + bounded repair.** Pass 1 requirements → properties.
Pass 2 requirements → rules, without seeing pass 1. The solver checks rules against properties;
counterexamples feed back for a bounded number of repair rounds; unresolved conflicts go to the
human as scenarios.

## Practical

**D17. Ownership: personal open-source project, Apache-2.0.** (David to confirm compatibility with
his employment agreement before publishing.)
**D18. Python.** **D19. Z3 primary behind a solver-agnostic layer, cvc5 cross-check in CI.**
**D20. Milestone 1 = core loop without the LLM.** See `docs/design/archive/ROADMAP.md`.

## Implementation defaults recorded during Milestone 1 (2026-11-02)

Each may be revised with a written rationale here.

**D21. Membership subqueries read the relation table through an implicit policy.** RLS is forced on
every MLS table, and a policy's `array(select value from rel where key = k)` runs as the app role.
So for every relation a role's policies use with key `k`, the compiler emits a permissive SELECT
policy on the relation's table for that role: `key = k` (named `mls_rel_<relation>_<role>_<n>`),
plus `GRANT SELECT (key, value)`. This is the least grant under which the atom means
"(k, col) ∈ relation". Restrictive policies the spec puts on the relation table still apply; the
compiler proves (relation-visibility obligation) that they keep every row with `key = k` visible,
and refuses otherwise with the JSON path of the policy and a fix.
Rejected: a SECURITY DEFINER helper returning the array (slower per FINDINGS, and another trusted
object); disabling RLS on relation tables (exposes every membership row).

**D22. Inclusion FKs are `ON UPDATE RESTRICT ON DELETE RESTRICT`.** Changing a referenced pair is
modeled as delete+insert, so the update case needs the same guard as the delete case.
*Amended 2026-11-22 by D79 (#60):* the delete side may be `CASCADE`; the update side stays RESTRICT. *Amended 2026-11-23 by D81 (#62):* or `SET NULL` of the first column.

**D23. Spec JSON shape (ROADMAP open detail).** Single-key objects for terms and predicates
(`{"col"}`, `{"ctx"}`, `{"const"}`, `{"old"}`, `{"new"}`; `{"cmp"}`, `{"member"}`, `{"now_between"}`,
`{"is_null"}`, `{"opaque"}`, `{"and"}`, `{"or"}`, `{"not"}`, `{"lit"}`), rules discriminated by
`kind`, properties by `template`. `mode` and `command` are mandatory on policies. The only default is
Postgres's own: an UPDATE/ALL policy without `check` uses `using` for WITH CHECK, and the compiler
always emits the WITH CHECK clause explicitly so the DDL is self-describing. Context values are
declared with a `source` (`auth.uid`, `jwt.claims.<name>`, `current_user`) and a `type`; `now` is
built in. Opaque SQL references context values as `{ctx:name}` and declares the `relations` it
reads (they become state arguments of the uninterpreted predicate, so a monotonicity proof cannot
be satisfied vacuously). A top-level `$comment` is allowed.

**D24. Column rules are column privileges, derived together with grants.** Per (role, table), each
permissive policy grants its command; a `read` column rule restricts SELECT to a column list, a
`write` rule restricts INSERT and UPDATE; DELETE is table-level; TRUNCATE is never granted. The
`least_privilege` property compares the derived grants (including D21's) with a declared allowance.
Security-invoker views for row-filtered column masking were the v2 question of this decision; D42
settled it: no masking construct, the column is its own table with its own policies.

**D25. Proof assumptions.** Stored rows satisfy every CHECK and FK (constraints are created
validated). Enforced inclusions between relation tables become EPR axioms (`admin_of ⊆ member_of`).
Invariant preservation assumes no policy (trusted roles bypass them) and uses only CHECKs, FKs
(including RESTRICT guards) and transition triggers as guards. `write_subset_read` is the strong
form: the policies alone guarantee that an insertable or updatable new image is visible, without
relying on the statement reading columns.

**D26. The differential oracle models** policy combination (§5 incl. SELECT policies on UPDATE/DELETE
when the WHERE reads columns), CHECK normalization, MATCH SIMPLE FKs with RESTRICT on both delete and
update, transition triggers, PK/UNIQUE, NOT NULL, and table/column privileges. Expected error
classes are SQLSTATE 23xxx, 22xxx and 42501; anything else is a harness bug.

**D27. Supabase on plain Postgres.** The test harness installs Supabase's own `auth.uid()` and
`auth.jwt()` definitions (reading `request.jwt.claims`) so the compiled DDL is tested unchanged.

## Implementation defaults recorded during Milestone 2 (2026-11-02)

**D28. Migrations are seven ordered phases; enforcement is never weaker than v1 nor stricter than
v2 in between.** (1) additive schema in one transaction; (2) new and changed CHECKs/FKs as
`NOT VALID` plus new triggers, one transaction; (3) `CREATE INDEX CONCURRENTLY`, autocommit;
(4) `VALIDATE CONSTRAINT`, one statement per transaction; (5) the swap, one transaction: policies
dropped and created, grants and revokes, changed constraints renamed into place, removed
constraints and triggers dropped; (6) `DROP INDEX CONCURRENTLY`; (7) destructive drops, only
with `--allow-destructive`.  Validation precedes the policy swap because the proofs assume stored
rows satisfy the constraints.  A changed CHECK/FK keeps its name through `<name>_mls_new` →
validate → drop old → rename.  Column type changes, primary-key changes and identity-adapter
changes are refused with a JSON path and a fix (the data migration is not MLS's to generate).
New NOT NULL columns get no default; pre-flight reports the row count that would make
`ADD COLUMN` fail.  Rejected: a single-transaction migration (holds ACCESS EXCLUSIVE across the
validation scans); `CREATE INDEX` without CONCURRENTLY (SHARE lock blocks writes for the build).

**D29. Lock levels are observed, not assumed.** `compile/migrate.py` documents the lock mode each
statement kind holds on its table until the end of the transaction, and
`tests/templates/test_locks.py` reads them from `pg_locks` on Postgres 15–18 for every kind
(CONCURRENTLY statements are observed as waiting requests behind a SHARE lock held by another
session).  Finding: GRANT/REVOKE hold no relation lock past the statement; CREATE/DROP POLICY,
ADD CONSTRAINT (CHECK), DROP/RENAME CONSTRAINT, ADD/DROP COLUMN, SET/DROP NOT NULL, ADD UNIQUE,
DROP TRIGGER and RLS changes hold ACCESS EXCLUSIVE; ADD FOREIGN KEY NOT VALID and CREATE TRIGGER
hold SHARE ROW EXCLUSIVE; VALIDATE CONSTRAINT and the CONCURRENTLY index statements hold
SHARE UPDATE EXCLUSIVE.  The table is `LOCKS` in `src/mls/compile/migrate.py`.

**D30. Drift compares catalog output of a shadow deploy on the same server.** `mls drift` creates
a throwaway schema inside one transaction, runs the compiled script into it (roles excepted:
they are global and their attributes are compared directly), snapshots both schemas with
`pg_get_expr`, `pg_get_constraintdef`, `pg_get_triggerdef`, `pg_get_indexdef`, `prosrc` and
`aclexplode`, then rolls back; the server is left untouched.  Reported: missing, differing and
foreign objects on MLS tables (D8), un-validated constraints, privileges, and the D13 hardening
(RLS enabled and forced, owner not an app role, no BYPASSRLS/superuser, no SET on
session_replication_role).  Tables the spec does not mention are notes, not drift.  Rejected:
comparing generated strings with the catalog (deparsing differs across versions and settings).

**D31. Pre-flight evaluates the compiled `IS TRUE` predicates, negated, in a READ ONLY
transaction.** Columns the new spec adds are substituted by NULL (what every row holds after
`ADD COLUMN`), relation tables that do not exist yet count as empty, and NOT NULL / UNIQUE
additions are checked too.  Only constraints that are new or changed relative to the deployed
spec (`--old`) are evaluated.  Samples are capped (`--samples`).

**D32. Access diff semantics.** Symbols shared between versions: columns by name, context values
by name, relations with an identical definition, opaque blocks with identical SQL; a relation or
opaque block whose definition changed is a different symbol in v2.  Rows are assumed to satisfy
the stored-row constraints of *both* versions, so a constraint change is reported once, by the
integrity diff, and not again as an access change.  Each (table, role, command, side) yields two
obligations (granted: `v2 ∧ ¬v1`; denied: `v1 ∧ ¬v2`); a model is rendered as a scenario in
English.  Every obligation that depends on an opaque block is flagged (D3).  A table absent from
one version has no access in that version.

**D34. Helpers run as an internal role, not as the owner (M3).** Hierarchy reachability, the
depth trigger and the counting trigger must read rows the calling role's policies would hide.
Rather than `SECURITY DEFINER` as the schema owner (D21 forces RLS on the owner, and the owner
may be a superuser in development), the compiler creates `mls_internal` (NOLOGIN, NOBYPASSRLS,
NOINHERIT, no app role a member), transfers ownership of every generated helper to it, and gives it
explicit `USING (true)` policies on exactly the tables the helpers read (`FOR ALL` on cardinality
parents it locks).  Its privileges are visible in the catalog and drift checks them (login,
membership, helper bodies, owners and EXECUTE grants).  `grant mls_internal to current_user` is
emitted so the deploying role may transfer ownership; it is harmless for the owner (NOINHERIT).

**D35. Hierarchy template (M3, refines D5).** The spec declares the depth column and the bound;
the compiler maintains the depth (BEFORE INSERT OR UPDATE trigger, SECURITY DEFINER), bounds it
(`CHECK ((0 <= depth and depth <= d) IS TRUE)`), fixes the parent (implicit NULL-aware transition
rule `mls_h_<h>_parent_immutable`) and adds the two FKs (parent → id, members value → id).
`in_group` compiles to `col = any ((select mls_reach_<h>(key))::type[])` — the cast is required,
`any ((select f()))` parses as a subquery-ANY — where `mls_reach_<h>` is a STABLE SQL function
with a recursive CTE descending from the user's groups, bounded by the level counter (mutation
HIERARCHY_SHALLOW stops one level short; HIERARCHY_NO_DEPTH_CHECK drops the CHECK).  The proof
unrolls exactly `max_depth` parents.  Reparenting stays v2.  The EXPLAIN loader builds the tree
level by level (node i has parent i / 10), because BEFORE triggers cannot see rows of the same
statement.

**D36. Cardinality template (M3, refines D4).** NULL groups are not counted; an UPDATE that keeps
the group skips the check; the trigger locks the parent row `FOR UPDATE`, then counts; proofs and
reports assume READ COMMITTED (under REPEATABLE READ the count after the lock reads a stale
snapshot).  Mutations: CARDINALITY_OFF_BY_ONE (`count > max`) is caught by the differential test;
CARDINALITY_NO_LOCK is caught only by the parallel-writer test (`tests/templates/test_cardinality.py`:
8 writers × 6 attempts against max 5 end with exactly 5 rows with the lock and more without it).
Pre-flight counts the rows of over-full groups; the differential oracle (`pg/model.py`) implements
the same rules.

**D37. The LLM loop is two independent passes judged by the solver (M4, refines D16).** Pass 1
(requirements → properties) and pass 2 (requirements → rules) share the system prompt material
(language reference, the fixed skeleton: identity, roles, tables, relations, hierarchies, opaques,
and the JSON Schema of the answer) but neither sees the other's answer.  Decoding is *not*
constrained (a deviation from D15's intent, forced by the API): structured outputs reject recursive
schemas and the predicate grammar is recursive; constraining only a free-form envelope is worse,
because nested values are then forced to scalars.  So the schema is in the prompt, the answer is
parsed tolerantly (bare JSON, a ```json``` block, or the first JSON object in prose) and validated
locally with the pydantic models; `AnthropicClient(use_schema=True)` sends the schema anyway for an
API that accepts it.
Repair is bounded (`--max-repairs`, default 3, counted over every kind of repair): structural
errors and checker errors (JSON path + fix, invariant 7) go back to the pass that produced them;
compile-time soundness errors and refuted properties go to the rules pass, as the property in
English plus the counterexample scenario in English (D10) — never as MLS or SMT.  Properties are
never repaired after a refutation: they are the approved artifact.  Whatever is still refuted when
the budget is spent — or when the rules pass returns its rules unchanged, i.e. stands by them
against the property (in the first live run it correctly argued the property was wrong) — is
escalated to a human as (property, verdict, scenario, the rules pass's notes).  Status is
`proved | escalated | invalid | failed`.

**D38. Evaluation grades the generated rules by net-effect equivalence (M4, refines D6).** A case
is requirements + expected properties (English) + reference spec + expected verdicts.  Every
case's requirements are self-consistent, so the loop is expected to prove its own properties; a
"bad" seed case (e.g. a requirement that lets closed tickets be reopened) is one whose *reference*
properties are REFUTED by design, and the generated rules must reproduce exactly those verdicts.
A generated spec is correct when (1) the loop ends `proved`, (2) the reference properties (rule
references replaced by their predicates, FKs included) have their expected verdicts on the
generated rules, and (3) every role can do exactly what the reference lets it do: the net-effect
diff (`props/diff.py:behaviour_diff`: policies, stored-row constraints, transition rules and
column privileges taken together, per table × role × command, both directions) plus the grant
diff finds nothing.  The layer-by-layer access/integrity diff of Milestone 2 is reported but does
not decide: enforcing "closed tickets are never modified" as a transition rule instead of a
restrictive policy is not a mistake (the first live run showed the model doing this routinely),
although filtered-vs-error outcomes differ.  Other metrics: repair rounds, human escalation rate.
The 33 seed cases (`evals/make_cases.py`, 11 schema families) are the author's rendering of common
field patterns, not David's anonymized corpus yet; every intended verdict is confirmed by the
solver when the generator runs, and a test reproduces the committed files.  The first live run
showed that this grading measures the requirement text as much as the model: every sentence that
admits two readings (does "update within clearance" bound the old row or the new one?) must be
made precise before a mismatch counts against the model.

**D39. Synthetic mutations are solver-graded and double as a coverage score.** Each rule of a
reference spec is dropped, loosened (one conjunct removed), made permissive or given a higher
limit; a mutant the checker rejects is discarded; a mutant on which a property the base proves no
longer proves is a new case (a weakening the property set detects); the rest — including a
mutant that only makes a refuted property prove, i.e. drops a planted leak, which leaves nothing
to repair — are reported as undetected.  The share detected is a mutation score of the property set.
Properties are re-based on predicates before mutating (as in D38), so dropping a CHECK or FK whose
invariant a property names is detected rather than silently removed from the property.  A synthetic
case is a repair benchmark: it keeps its base case's requirements, reference and verdicts, carries
the mutant rules as `start_rules`, and `mls eval --llm --repair` starts the loop from them; the
loop must end `proved` and net-equivalent to the base reference.  Without `--repair` synthetic
cases are skipped (they would repeat their base case).  Current corpus: 75 % (213/283) with
`must_allow` properties in every reference (D40); 38 % before them, when the templates were all
safety properties (upper bounds on access) and removing a grant was rarely caught.  Measured live
over the 100 cases that existed before D40: 99 proved and net-equivalent after 1.02 repair rounds
on average, none escalated (`docs/design/LLM.md`).

**D40. `must_allow`: the lower bound on access (liveness).** Every other template is a safety
property, an upper bound on what a role can do, so a rule set that denies too much proves
everything: a dropped grant, or the help-desk reference whose restrictive "closed tickets are
frozen" policy lacked WITH CHECK and so made closing a ticket impossible (found only by diffing
against the model's output).  `must_allow {table, role, command, when}` states that every row —
for update, every pair of images — that satisfies `when` and the stored-row constraints is admitted
by the command's access layers: the effective policies, the transition rules and the column
privileges, so a policy, a transition rule and a column rule that forbid the same change refute it
the same way.  *Amended the same day after the first live run:* the written image is assumed valid
(it satisfies the table's CHECKs and FKs) rather than proved valid.  With the constraints in the
goal, a lower bound had to restate every CHECK of the table in its condition; the model never did,
its natural "a member can insert a document in their tenant" was refuted by the level-range CHECK,
and the rules pass either stood by its rules and escalated or dropped the CHECK to satisfy the
bound — four of thirty seed cases.  Now the condition states what the role can do; an
over-restrictive CHECK surfaces as vacuity in the witness obligation, with its message.  The net
effect the behaviour diff compares (D38) keeps the constraints; only the lower bound drops them.
It is universal, hence decidable in the same fragment as `custom` (same encoding, implication
reversed).  The existential part — that `when` is satisfiable — is a witness obligation whose model
is reported as an example (the "allowed" scenarios D10 asks for come from here); a condition no row
can meet refutes the property, because a liveness property that requires nothing is a mistake
(usually a NULL-unsafe condition).  `when` on update ranges over `old`/`new`, a bare column is the
new image, and the author states the whole change (what changes, what stays).  The properties
prompt asks for one `must_allow` per grant the requirements state.  Mutation score of the seed
corpus: 38 % → 75 % (213/283).  What stays undetected is now mostly a mutation that does not change
behaviour (a rule redundant with another policy, with the implicit relation grant of D21 or with an
FK), a cardinality rule reference (not re-based by `portable`), or a grant the author's property
set does not state.

**D41. The Lean track lives in `lean/` and mirrors the Python by hand.** A Lake project in this
repository (core Lean 4 pinned in `lean/lean-toolchain`, no Mathlib: the objects are finite truth
tables, booleans, integers and an inductive syntax, and the proofs are case analysis), built by
its own CI job.  Keeping it next to the code is what makes the structural match enforceable:
`lean/MLS/Pred.lean` defines the encoder clause for clause after `logic/tvl.py` (the `FALSE` null
flag of a non-nullable column, `(ok ∧ core, ok ∧ ¬core)` for comparisons, the two-valued
`now_between`, the `(T, F)` pair of an opaque block) and proves it sound against the reference
meaning of SEMANTICS §1–2 (`Pred.eval`) under exactly the assumptions the toolchain makes: the
schema (a non-nullable column holds no NULL) and the opaque side condition (`¬(T ∧ F)`).  That
theorem is the universal form of `tests/logic/test_tvl.py`, which samples the same statement
against the concrete evaluator.  `lean/MLS/Policy.lean` does the same for `props/effective.py`
(policy combination), for the statement outcomes of `pg/model.py` and for the assumption
builders of `props/obligations.py`: the outcome model is transcribed, and the theorems say that
every executed statement satisfies the proof assumptions and that, without column reads,
"executed" is "admitted by the net-effect predicate" (D38).  `lean/MLS/Normalize.lean` states how
each target decides on a three-valued result and proves the normalization of SEMANTICS §4: with
`IS TRUE` every target admits what the admission rule admits, without it they disagree exactly
on UNKNOWN (the `*_NAIVE` mutations).  `lean/MLS/Relational.lean` is the "small model of
Postgres" D11 asked for: states, backed relations, one-row statements, and the CHECK and FK
templates proved to keep their invariants under every statement, with the FK RESTRICT guard and
the relation-change axioms of the invariant-preservation obligations derived from it.  The Lean
and the Python are two artifacts whose only mechanical link is the shared test vectors of D43;
a change to the encoder is carried to the transcription by hand, or the gap is recorded in
`lean/CLAUDE.md` ("Known gaps").  What the track cannot do: say anything about Postgres itself — the "small model of
Postgres" of the later steps is our own axiomatization, and the differential tests remain the only
link to the real thing (D11).  *Amended (issue #4):* the transition trigger
(`lean/MLS/Transition.lean`), the compiled hierarchy helper and depth trigger
(`lean/MLS/Reach.lean`) and the cardinality trigger over a bag of rows
(`lean/MLS/Cardinality.lean`) are in the track since step 5 (`docs/design/archive/ROADMAP.md`).  What stays outside it,
by nature: that `FOR UPDATE` under READ COMMITTED serializes the writers of a group (the model
takes the serial schedule as the assumption the proof report states) and that the
`SECURITY DEFINER` helper sees every row (D34) — the concurrency test and the Postgres
differential tests remain their evidence.

**D42. Row-dependent column visibility is modelled by normalization; there is no masking
construct (settles the v2 question of D24, GitHub issue #3).** A column rule is per (role, table);
"staff see their own salary but only the titles of their colleagues" is per row.  MLS adds no
construct for it: a column whose visibility depends on the row is its own table — one row per
parent row, the parent's key as primary key, the columns the row predicate needs (`user_id`,
`tenant_id`) and, when a property needs the link, an inclusion rule onto the parent's relation —
with its own row policies; the parent table keeps the columns everyone may see.  Every existing
layer then covers it with its one meaning: the row predicate is a policy `using`, a column rule on
the child says who may write it, `custom` and `tenant_isolation` are the upper bound ("staff see no
salary but their own"), `must_allow` the lower bound, and the net-effect diff, drift and migration
need nothing new.  Evidence: `cr_own_salary` and `cr_salary_leak` in the eval corpus (every verdict
confirmed by the solver, the leak refuted with a counterexample, the compiled spec at 0 mismatches
in the differential test on PG 16); the rules prompt states the modelling rule.
Rejected: a `security_invoker` view per (role, table) with `CASE WHEN (p) IS TRUE THEN col END`,
and its filtered variant (`WHERE (p) IS TRUE ... WITH CHECK OPTION`).  Each reason is a conflict
with a settled decision, not a cost: (1) a masked value is a NULL in a NOT NULL column, and "a
non-nullable column holds no NULL" is an assumption of the encoder (D41: the FALSE null flag),
of the Lean soundness theorem, of the differential oracle's value domain and of every proof;
reads through the view would need a second value domain ("masked") in every predicate a client
evaluates, and `write_subset_read` / `must_allow` a second meaning of "can read" (invariants 1
and 2 demand one).  (2) Two relations per table for one role: the role must lose SELECT on the
base column (or the view is bypassed), so reads go to the view and writes to the table (a CASE
column is not updatable; an INSERT or UPDATE through the view that assigns it errors), and the
spec's `tables` would no longer be what the application addresses — grants, drift, migration lock
modes, `explain` and the harness would all acquire "the relation a role reads", a change to the
meaning of a table (D15), not a template.  (3) Decidability is not the obstacle (the row
predicate is a policy predicate); soundness of the filter reading is: Postgres cannot deny a
column per row, so "no SELECT on the column unless p" has no target but two relations, which is
the normalization again.  Cost of the decision: the schema is designed for it (D8: MLS owns the
schema; the language reference tells the model) and a client reads the salary with a join.  If a
later version needs masking for a schema MLS does not own, it is a new kind of relation ("the view
a role reads"), to be decided against D15 and D26, not an option on a column rule.

**D43. Shared test vectors are the mechanical link between the Lean transcription and the
Python (amends D41).** `tests/lean/vectors.py` generates `lean/MLS/Vectors.lean` from a fixed
seed: random predicates over the harness spec of `tests/logic/test_tvl.py`, rows, contexts and
relation facts; random forests for `in_group`; random policy sets with a check and a transition
rule for the statement outcomes.  For each vector the generator records what the Python computed
— the evaluator's truth value (`pg/model.py:eval_pred`), the encoder's pair under the harness
valuation (`logic/tvl.py:Encoder.tf`, evaluated as the sampling test does), the oracle's outcome
(`pg/model.py:Oracle`) — and emits a `#guard` on the Lean transcription (`Pred.eval`, `Pred.tf`,
`Rules.visible/insert/update/delete`).  The generator asserts, while generating, that evaluator
and encoder agree (the universal form of that agreement is `Pred.tf_sound`); the fast suite
asserts the committed file is what the generator produces; the Lean build asserts the guards.
Why vectors and not a generated Lean term per spec: the theorems of the track are about the
*definitions* (`Pred.tf` transcribes `Encoder.tf`), so what needs checking is that the two
definitions compute the same function, and sampled agreement on the same inputs is the test
that a definition-by-definition transcription can be given without a Lean toolchain on the
Python side or a Python interpreter on the Lean side.  Limits: sampled, not universal; the
outcome vectors keep to the layers the Lean models (every policy set has a permissive policy
for the command and for select, so the oracle's grants are table level; no FKs, uniqueness or
cardinality on the harness table); constants are integers (text and uuid values are interned
to integers as the encoder does).  A new construct in `Pred` or a new outcome rule gets its
vectors in the same generator.

**D44. A terse rendering of the JSON syntax, for reading only (issue #2; D10, D15, D33
stand).** `mls/terse.py` renders predicates, rules, properties and scenarios one line per item:
`member_of(@uid, tenant_id) and now_between(-, expires_at)`, `R9 transition docs: new.tenant_id =
old.tenant_id`, `P1 tenant_isolation docs: tenant_id in member_of(@uid) for select, insert,
update`.  Grammar: a term is `column`, `old.column`, `new.column`, `@context`, a quoted text
constant or a number; atoms are `term op term` (the JSON operators), `term is null`,
`relation(key, value)`, `in_group(hierarchy, key, value)`, `now_between(from, until)` with `-`
for an open bound, `opaque(name)`, `true`/`false`; `not` binds tighter than `and`, `and` than
`or`, and parentheses appear only where needed.  Rules read `ID kind table: ...` (a policy adds
role, command, mode and the `using`/`check` clauses it has), properties `ID template [table role
command which]: ...`, a scenario `@uid = uuid#1; old: docs {tenant_id = 1}; member_of = {(uuid#1,
1)}`.  Where it is used: `mls explain --terse`; the `before`/`after` lines of every access and
integrity change in `mls diff` (the effective predicate, the stored-row constraints or the
transition rules of each version — the English says *that* access changed, the terse lines say
*what* changed); and `spec_terse` in the transcripts of `mls generate` and `mls eval --llm`, so a
transcript can be read without expanding the JSON.  It is rendering only: nothing parses it, the
JSON stays the only input (D15) and the English stays the approval artifact (D10).  Why one
more rendering: the English is written for a product owner and deliberately verbose; a reviewer
reading a diff or a transcript wants the predicate at a glance, and the JSON is three lines per
atom.  The golden test (`tests/test_terse.py`) pins every construct of the verified fragment. *Amended
(D50):* terse is a concrete syntax as well as a rendering; the JSON stays canonical.

**D33. English rendering is a fixed function of the spec (D10, D15).** `mls explain` and the diff
and proof reports use `mls/english.py`; the same construct always reads the same way, so a
reviewer can compare the rendering with the requirement text, and the Milestone 4 loop can check
an LLM's property statements against it.

## Milestone 5 — brownfield (2026-11-04)

**D45. Ownership is per table; D8 is split (amends D8).** D8 bundled two claims: MLS owns the
schema it creates, and MLS imports no hand-written policies. The first is what makes the
compiler sound (constraints created validated, FKs RESTRICT, owner not an app role,
`mls_internal` present) and stays, scoped to the tables it is true of. The second is dropped
through D3: a policy MLS did not write is an opaque block, which the proofs were built to
tolerate. Each table declares `"mode": "owned" | "adopted" | "observed"` (default `owned`, so
every existing spec is unchanged):
- `owned` — as today. Foreign objects are drift; hardening is emitted and verified.
- `adopted` — the table exists. `columns`, `primary_key`, `unique` and inclusion FKs are read
  from the catalog by `mls import` and checked against the catalog by `drift` (a column the
  spec declares that the table lacks is an error at `check --dsn` and drift otherwise). MLS adds
  rules to it; every policy, trigger, CHECK and FK already on it is either lifted (D46), declared
  as an opaque block with its catalog signature, or listed as *foreign and unmodelled* in the
  proof report's assumptions. Hardening the compiler cannot establish without changing something
  it does not own — the owner is an app role, a role has `BYPASSRLS`, RLS is not forced — is not
  emitted; it is recorded in the spec as `"assume": [...]` on the table, repeated in every proof
  report as a trusted-role assumption (D13's list grows by it), and reported by `drift` under a
  new kind `assumed`, so that a hardening fix later shows up as the assumption going away.
  Refused: a table-level `assume` that the proofs cannot state (there is no assumption under
  which a policy on a table without RLS enabled means anything; `adopted` without RLS enabled
  is `observed`).
- `observed` — in the schema, mentioned so that coverage (D49) and `status` can speak about it.
  No rules may name it.
`mls import --dsn DSN [--schema public]` writes a spec in which every table is `adopted`, the
identity adapter is guessed from the policies (`auth.uid()` → `supabase`, `current_user` →
`pg_roles`, `current_setting('app.*')` → `session_setting`, D47) and reported when ambiguous,
relations are proposed for every table whose policies read it as `(key, value)`, and every policy
is first lifted (D46) and otherwise an opaque block. The import is a starting point the human
or the loop edits; the spec, not the catalog, remains the source of truth from then on (D15),
and `drift` is what says whether they still agree. Rejected: a third mode "managed by MLS but
not owned" (every example collapsed to `adopted` plus an assumption); importing into the
compiler's object model instead of the spec (the LLM loop and the English need the spec).

**D46. The lifter: catalog expressions → the verified fragment, else opaque.** `pg/lift.py`
parses the `pg_get_expr` text of a policy's `using`/`with check` (and of a CHECK's
`pg_get_constraintdef`) into a predicate when the expression is built from the shapes the
compiler emits — `col op (select <ctx>)`, `col = any ((select …)::t[])`, `col = any (array
(select value from rel where key = (select <ctx>)))`, `col is null`, `(p) is true`, `and`/`or`/
`not` of these — and from a fixed list of hand-written idioms: a bare `auth.uid()` or
`current_setting('…')` without the InitPlan wrapper (lifted, and a lint says the index-friendly
form is `(select …)`), `col in (c1, c2, …)`, `col = any (array[…])`, `exists (select 1 from rel
where rel.key = <ctx> and rel.value = t.col)` (the correlated form, lifted to `member` and
flagged by the EXPLAIN lint as the 332 ms shape), `col like 'const%'`. The lifter is total: an
expression it cannot read becomes an opaque block whose signature is the set of columns and
context sources the expression references (read from the catalog's dependency information and a
conservative scan of the text), so a lifted spec always `check`s. Evidence it must carry: a
round-trip test per template (`tests/templates/test_lift.py`): compile a fixture, deploy,
import, lift; the lifted rules and the source rules must be net-equivalent per
`props/diff.py:behaviour_diff`, and `mls drift` of the lifted spec against the deployment must
be clean, on PG 15–18; plus one fixture per hand-written idiom with the expected lifted
predicate pinned in a golden test. Deparsing differs across versions (D30), so the parser works
on the deparsed text of each version in the matrix and the golden files are per-shape, not
per-string. Why lift at all, given D3: a proof conditional on an opaque block says nothing a
reviewer can act on; a lifted policy is proved, diffed and explained like one MLS wrote, which is
the whole value of adopting. Limits: a policy that calls a user function stays opaque even when
the function is a one-line SQL wrapper — the lifter reads `pg_proc` only to build the signature,
never to inline (a SECURITY DEFINER body is exactly the object D34 says must be visible, not
trusted).  *Amended by D73:* a one-statement boolean SQL helper is inlined, and the spec assumes
its body. Rejected: lifting through `pg_node_tree` (`polqual`) instead of the deparsed text —
version-specific and undocumented; a `--lift-functions` option — reopens D3.
*Implementation defaults (2026-11-05):* the lifter works at the boolean connectives — a
conjunct, disjunct or negand it cannot read becomes an opaque block of its own text, so a
single user function does not hide the rest of the policy; every lifted atom is validated with
the spec checker before it is kept. The compiler's own transition trigger (`mls_tr_<table>_
<name>`, the fixed body of `compile/transition.py`) is read back as a transition rule, because
the acceptance criterion (an empty `behaviour_diff` against the source) needs the transition
layer; any other trigger is listed. A CHECK is a check rule when it is the template's `(p) IS
TRUE` or when it is bare over NOT NULL columns only (then the two forms mean the same; drift
reports `differs` until a deploy rewrites it); a bare CHECK over a nullable column is listed,
since it passes on NULL where a check rule rejects. The compiler's relation-visibility
policies give an imported relation its name back, and those policies and the relation grants
are not imported as rules (the compiler regenerates them). A membership proposes its relation
only when the pair is a key of a governed table. `NOT IN (c1, ...)` deparses as `<> ALL`, read
as the negated `in`. The generated index set is made order-independent (a key that is a prefix
of another wanted key is dropped) so that an imported spec, whose rules are in catalog order,
compiles to the indexes of the source.
*Notes that say why (2026-11-22, #45):* on collect, a CHECK calling `position` or `char_length` was
reported as a user function never inlined, `TRIM(BOTH FROM name)` failed to parse, and a key of two
uuid columns referring to `devices` and `projects` was said to "refer to the user table" (the
fallback by type matched both).  The tokenizer's parser reads the SQL-standard special forms
(`TRIM`, `POSITION`, `SUBSTRING`, `EXTRACT`, `OVERLAY`) as calls, the import reads pg_catalog's
function names (`Env.builtins`) so a call of one is named a built-in, and the membership note says
which test failed and what each column refers to.  The CHECKs stay listed, not imported: the
fragment has no functions.

**D47. `session_setting` identity adapter (amends D1).** `current_setting('app.<name>', true)`
as a context source, typed by the spec, wrapped `(select … ::t)` for InitPlan evaluation, NULL
or missing setting → every comparison UNKNOWN → denied (3VL does the right thing without a
special case; the English says "no context set: denied"). D1 rejected this as identity because
any client can `SET` it; the rejection stands for a direct connection and the adapter states the
trust assumption D1 already accepts for Supabase, in its own words: *clients cannot execute `SET`
on `app.*`; the setting is established by a trusted path (a pooler, a `SET LOCAL` inside a
SECURITY DEFINER entry point, or the application's connection layer) that no untrusted client
reaches.* Hardening (D13) adds, for this adapter only, a drift check that no app role has
`EXECUTE` on a function that sets the namespace and that `app.*` has no `ALTER ROLE … SET`
default for an app role. The harness sets the value with `set local` inside the transaction, as
the `pg_roles` harness sets the role. Why now: every pre-Supabase schema `mls import` meets uses
it, and without the adapter every such policy is opaque and brownfield is a listing exercise.
Rejected: treating `current_setting` as an opaque context value with no adapter — the proofs
need to know it is constant within a statement and typed.

**D48. Selectors are checker-time expansion (`applies_to`), not a construct (D15 stands).**
A rule may carry `"applies_to": {"has_column": [name] | [name, type], "in_schema": s,
"named": [t, …], "tagged": tag, "all": true, "and": […], "or": […]}` in place of `"table"`.
`spec/check.py` expands it, before typechecking, into one rule per matching table (`owned` or
`adopted`; `observed` tables are matched for coverage, D49, but no rule is generated), with ids
`R1.docs`, `R1.files`, and a `"from": "R1"` back-reference; everything downstream — the solver,
every template, `diff`, `migrate`, `drift`, `english.py`, `terse.py`, `lean/` — sees only
concrete rules, so nothing in them changes and the Lean track is untouched by construction.
Tables gain `"tags": [...]` (strings, no semantics) for `tagged`. A selector that matches no
table is an error at `check` ("R1 applies to no table"), because a silent empty expansion is
how a renamed column disables a tenant policy. Late binding, the property `pg_more_ls` wanted
from selectors (a new table with `tenant_id` is covered without a new policy), becomes: re-run
`mls import` (or `check --dsn`, which refreshes `adopted` tables), the expansion picks the table
up, and `mls lint` names any `observed` table the selector would have matched. `explain` renders
the selector once and the expansion as a list; `diff` reports changes per concrete rule. The
LLM loop may emit selectors (the schema allows it); the eval corpus gains cases where the
reference uses one and the generated rules may use either form, since grading is by net effect
(D38). Rejected: selectors as a solver-visible quantifier over tables (the fragment would need a
sort of tables; nothing is gained, since the set of tables is finite and declared); selectors
resolved against the catalog at compile time rather than against the spec (the compiled DDL
would depend on something the spec does not say; D15).
*Implementation defaults (2026-11-05):* an expanded rule keeps `applies_to` next to `table` and
`from`, so that `explain` can print the selector once without a side table; nothing else reads
it. Errors inside an expanded rule report under the selector rule's JSON path. `in_schema` is
not implemented: a table of the spec carries no schema (the schema is a deployment argument,
`--schema`), so the selector would have nothing to match against; it returns when tables do.
An `invariant_preserved` reference to a selector rule becomes one reference per expansion; the
eval mutants operate on the unexpanded reference, so a mutation of a selector rule is one
mutant for all its tables.

**D49. Policy-set hygiene is lint, not proof.** `pg_more_ls` had nine proofs; four already exist
here as templates or as `diff` (tenant isolation, write ⊆ read, policy equivalence, role
separation as `custom`), and the remaining four are facts about the shape of a policy set that
do not change what any role can do. They are `mls lint` findings, each with a positive and a
negative fixture:
- *coverage* — an `owned`/`adopted` table and command with no permissive policy for a role that
  has a grant, and an `observed` table a selector would match (D48), or that has a column
  another table's `tenant_isolation` property names;
- *contradiction* — a policy whose `using` (or `check`) is unsatisfiable under the stored-row
  constraints, i.e. the witness obligation of D40 applied to every policy; the English says
  "this policy never admits a row";
- *subsumption* — permissive `p1`, `p2` on the same (table, role, command) with
  `T(p2) → T(p1)` valid over the (T, F) encoding; the two-valued check `pg_more_ls` ran
  (`p2 ∧ ¬p1` UNSAT) is wrong where `p1` is UNKNOWN on a row `p2` admits — `tests/logic` keeps
  such a case;
- *redundancy* — a policy whose removal leaves the effective predicate (`props/effective.py`)
  equivalent for every (table, role, command, side); an opaque block in either policy makes the
  finding conditional, as proofs are.
`role_separation {table, roles: [a, b], command}` joins the templates as the English form of
the `custom` property it already was (no row admitted for both). None of these enters the
proof report's verdicts or the eval grading (D38 grades net effect, which they do not change);
the LLM loop sees them as hints in the repair prompt, never as refutations. Why lint: a
redundant policy is not a defect of the spec's meaning, and `pg_more_ls` conflating hygiene with
safety made its exit code mean two things.
*Implementation defaults (2026-11-05):* `props/lint.py`; `mls lint` prints the findings after
the leakproof warnings and still exits 0. Coverage's "grant without a policy" is, in MLS terms,
a column rule whose role has no permissive policy for the access it limits (every other grant
is derived from a permissive policy); a governed table with no permissive policy at all is
reported too. Subsumption compares policies whose commands lie within the other's, on every
side the commands evaluate; two policies that admit the same rows are one finding, as a pair.
A contradictory policy is within anything and trivially redundant, a subsumed one is redundant:
each policy is reported once, under the most specific kind. `role_separation` evaluates both
roles with the same context values (one user, either role). Hints reach the LLM loop only in a
proof-driven repair request.

## Syntax (2026-11-04)

**D50. The terse rendering becomes a concrete syntax; JSON stays canonical (amends D44, D15
stands).** D44 made `mls/terse.py` a rendering only, because D15 wanted one input and JSON Schema
was to constrain the LLM's decoding. D37 then recorded that constrained decoding is impossible
(recursive schema), so today the schema is pasted into the prompt, the answer is free text,
parsed tolerantly and validated locally — the pipeline a text syntax would use, with a longer
grammar in the prompt. Meanwhile D44 exists because the JSON was unreadable in diffs and
transcripts, and every construct of the fragment already has a terse form pinned by a golden
test. The remaining distance is a parser. So:

- **Two concrete syntaxes, one model.** The pydantic model (`spec/model.py`) is the language;
  `SEMANTICS.md` gives it meaning; JSON and terse are both views of it. `mls` reads either by
  extension (`.mls.json`, `.mls`) and `mls fmt` converts between them. JSON remains the
  canonical serialization: `mls schema`, the eval cases, the synthetic mutator, the Lean vectors
  generator and every program that manipulates a spec keep working on the model or its JSON and
  need no change. The terse grammar is not the definition of the language; a construct exists
  when the model has it, and the same change adds it to both syntaxes (CLAUDE.md's rule for
  GUIDE and REFERENCE applies).
- **The grammar** is D44's, completed to the whole spec. A file is a sequence of sections:
  `identity supabase { uid: auth.uid uuid; org: jwt.claims.org_id int }`, `roles authenticated,
  staff`, `table docs owned { id uuid not null, tenant_id int not null, …; primary_key (id);
  unique (tenant_id, slug); tags (pii) }` (D45's mode and tags, `assume` as a list of quoted
  strings), `relation member_of = memberships(user_id, tenant_id)`, `hierarchy org_tree = orgs
  id id parent parent_id depth depth max_depth 6 members member_of`, `opaque legacy_flag on docs
  (archived, @uid) relations () sql $$ archived = 0 $$` (dollar-quoted raw SQL, as Postgres
  does), then `rules` and `properties` blocks with D44's one-line forms, `applies_to
  has_column(tenant_id uuid)` in place of a table name for D48, and `# comments`. Terms,
  atoms, precedence and parenthesization are D44's; `in (c1, c2)` is the Milestone 5 sugar.
  Keywords are reserved; a column or table named like one is written `"quoted"`. Every item is
  one line unless it holds a parenthesized list, so `git diff` shows one changed rule as one
  changed line.
- **Round trip is the correctness evidence.** `parse(render(spec)) == spec` for every example,
  every eval case (seed and synthetic) and hypothesis-generated specs (`tests/test_terse.py`
  grows the parse direction; `tests/spec/test_syntax.py` the generator); `render(parse(text))`
  is idempotent on the committed `.mls` examples (the formatter is the renderer). A construct
  with no terse form fails the fast suite, as a construct with no golden line does today.
- **Errors keep invariant 7.** The parser records a source span per node; the checker's errors
  carry the JSON path as today *and*, when the input was terse, `file:line:col` and the
  offending line, so the LLM and the human see where in the text they wrote. Internally the
  JSON path is the key; the span is looked up from it.
- **The LLM loop gets a syntax flag, and the corpus decides the default.** `mls generate
  --syntax json|terse` and `mls eval --llm --syntax …` choose what the rules pass and the
  properties pass emit (the prompt carries the grammar and three examples instead of the JSON
  Schema; the skeleton is rendered in the same syntax; repair feedback is unchanged — English
  and scenarios, D10/D37). The answer is parsed with the same tolerance (a fenced block, or the
  first section keyword in prose). Acceptance for changing the default: the full corpus (30 seed
  cases, 194 repair benchmarks) run with both syntaxes on the same model, reporting proved rate,
  net-equivalence, repair rounds, escalations and prompt/completion tokens, written into
  `docs/design/LLM.md`. The default becomes terse only if proved and net-equivalent rates are not worse
  by more than the run-to-run spread already recorded there; token reduction alone does not
  decide. Transcripts keep `spec_terse` either way.
  *Amended 2026-11-05:* the corpus was run with both syntaxes (`docs/design/LLM.md`, "The two
  syntaxes"): the same rates on the seed cases, better on the repair benchmark, a third fewer
  output tokens, no repair round spent on syntax. **The default syntax of `mls generate` and
  `mls eval --llm` is `terse`** (`llm/loop.py:DEFAULT_SYNTAX`); `--syntax json` keeps the JSON
  Schema prompt.
- **What does not change.** D10: the English is the approval artifact; nobody is asked to read
  terse to approve anything. D15: the JSON Schema is still exported and still what tools
  constrain against. D33/D44: the renderers are fixed functions of the model. The Lean track
  sees neither syntax.

*Implementation defaults (2026-11-05, the renderer):* `terse.render` is the whole-spec form
and `spec_listing` its D44 name. A rule line carries everything the model holds, so that the
round trip can hold: `ID kind name on table: body requirement '...'`, the name between the kind
and `on` (`R1 policy member_read on docs:`; a column rule may have none), `applies_to sel` in
place of `on table` on a selector rule, `on table from ID` on its expansions (the selector is
not repeated: a checked spec is not an input), `requirement` and a property's `description`
as trailing quoted clauses. The file starts `mls 0.1`; `$comment` is `comment '...'` (a
`# comment` is discarded by the parser, the author's note is data). Tables are the one
multi-line item (one column or option per line, `,` between columns, `;` before each option).
`id`, `parent`, `depth`, `members` are positional in a hierarchy and not reserved, so the
common column names stay bare; the reserved words are the section, clause, kind, template,
command, mode and predicate words (`terse.RESERVED`). `in` renders as written on an unchecked
spec and as its expansion after `check`. `tests/test_terse.py` compares the model's fields and
union members with what the renderer declares it covers (`RENDERED_FIELDS`, `RENDERED_CLASSES`),
which is how a construct without a terse form fails the fast suite.
*Implementation defaults (2026-11-05, the parser):* `spec/syntax.py` builds the JSON shape and
validates it with the model, so a schema error from a `.mls` input has the same JSON path as
from JSON; a syntax error is `syntax at <partial path>: file:line:col: expected ..., found
...` with the offending line. Spans are recorded per JSON path (`parse_data`) for the
source-span errors. Sections may come in any order; the formatter (`mls fmt --to terse`, the
renderer) writes the fixed order. The round trip is exact except for a one-element `and`/`or`
(it reads back as its element; nothing in the corpus has one), and a nested group of the same
connective keeps its parentheses so that it does. `mls fmt` to JSON writes the model's dump
(aliases, no nulls, defaults spelled out). Every example has a committed `.mls` twin, checked
against the renderer by the fast suite.
*Implementation defaults (2026-11-05, source spans):* `MlsError.span` (`errors.Span`: file,
line, col, the source line) is optional and never part of the key; `__str__` prints it after
the path and quotes the line, `--json` has `span` (`null` for JSON input). The parser records
positions per node (predicate and selector nodes by identity, assigned a path once the tree
is built) and `syntax.Source.locate` attaches the span of the longest recorded path an error
lies under; `spec.load_checked` is `load_spec` + `check_spec` with that, `spec.locate(path,
errors)` re-parses a terse file for errors raised later (the compiler's soundness
obligations). The checker never sees the text: `tests/spec/test_check.py` runs every error
fixture through both syntaxes and requires the same errors, each located.

Why not JSON alone: the schema in the prompt is several times the grammar; a spec is three
lines per atom, resent on every repair round; structural slips in nested single-key objects
are repair rounds spent on brackets; and `git diff` of a JSON spec does not show a reviewer
which rule changed. Why not terse alone: the eval cases, the mutator, the vectors and the
schema export are programs over the model, and a serialization with a schema is what programs
want; a parser is a second thing to keep sound, and the round trip is what keeps it so. Why not
`pg_more_ls`'s ordering (grammar first, AST after): the grammar would become the language, the
model its shadow, and every proof in `lean/` and every template test would be about the shadow.
Rejected: YAML (indentation-significant, every quoting rule a surprise, no gain over terse);
an s-expression form (one syntax for machines and humans, but no better in a diff than terse
and worse to read); making terse the only input and generating JSON from it (reopens D15 for
the tools for no reader's benefit). Cost: a recursive-descent parser over about twenty
productions with spans, a formatter that is the renderer, and the two-syntax discipline on
every construct — paid once, checked by the round trip forever.

## Milestone 6 — takeover (2026-11-05)

The common real case is neither greenfield nor adoption of existing policies. The schema, the
tables and the data model exist and stay: foreign keys are likely, functions common, triggers
occasional, CHECK constraints rare, custom types and transition rules absent. The RLS policies
either do not exist or are a half-hearted attempt nobody is attached to. The user keeps the data
model and hands the policies to MLS. D51–D55 make that path first-class. D51 and D55 are settled
(2026-11-05), D53 and D56 (2026-11-06), D52 and D54 (2026-11-10).

**D51. The spec owns the whole policy set of every governed table (amends D45).** D45 already
says this for drift: on an `adopted` table an undeclared policy is `unexpected`, not `foreign`,
because it changes what a role can do. The deployment did not say it: `mls compile` on an
adopted table creates the spec's policies next to whatever is there, and since Postgres ORs
permissive policies, a leftover `using (true)` keeps granting what every proof says is denied.
That is invariant 4 broken by omission. So the policies section of the compiled script begins,
for each adopted table, with a fixed template that drops every policy on the table, by name
read from `pg_policy` at run time, with a `raise notice` naming each dropped policy the spec does
not declare; the spec's policies are then created as on any table. Dropping all of them, not
only the undeclared ones, is what lets the script run again on a deployed database (a policy of
the spec's name already there would make `create policy` fail) and replaces a same-named
hand-written policy instead of keeping it. Owned tables need none (MLS created them). It runs
in the deploy's transaction (`psql --single-transaction`), so no statement sees the table with
neither policy set. `mls migrate` is unchanged: it starts from a database the v1 script
deployed, which has no foreign policy to drop. The template gets a differential test
with a pre-existing permissive `using (true)` and restrictive `using (false)` policy, and a
mutation (`REPLACE_KEEPS_FOREIGN`) that skips the drop. `mls drift` before a deploy lists
exactly the policies the deploy will drop (they are its `unexpected` policies), so the preview
needs no new command. Rejected: `mls compile --dsn` emitting a `DROP POLICY` per policy it sees
(the script would be stale by the time it runs, and the compiler would read the catalog);
keeping foreign permissive policies and stating them as an assumption (an assumption that some
rows are visible to everyone is not one a proof can use); a per-table opt-in (every reading of
the spec already assumes the policy set is the spec's).

**D52. `mls import --policies keep|discard` (amends D45's import).** `keep` (the default) is
today's import: lift what can be read, opaque for the rest. `discard` writes a skeleton:
identity, roles, tables, relations, the inclusion rules read from FKs and the readable CHECKs,
and no policy, column grant or opaque block; the notes list every discarded policy with its
text, so nothing disappears unseen. In `discard` mode every table of the schema is `adopted`,
with or without RLS enabled today: D45's "adopted without RLS is observed" is about the live
state, and the deploy enables RLS (`--observe t1,t2` keeps tables out). Relations are proposed
from the schema alone, because there is no policy text to find them in: a table with a
two-column primary key or unique key whose columns both carry foreign keys is a membership
table, the column that references the user table (`auth.users`, or the column the identity
adapter's `uid` type matches) is the key, the other the value. The skeleton is the input of
`mls generate` and of the takeover runbook. Rejected: a separate `mls skeleton` command (the
catalog reading is import's); proposing relations from column names alone (`user_id` is a
convention, an FK is a fact).
*Implementation defaults (2026-11-10, #20):* the membership columns' foreign keys are
single-column ones; the user table is `auth.users` or a table whose single-column primary key
refers to it (`profiles`), and failing both the column of the `uid` context's type; neither or
both qualifying is a note, not a guess.  The identity is still read from the discarded policies'
text; with none, a foreign key to `auth.users` means `supabase`.  The adapter's trusted roles
(D55's `service_role`) are not app roles in a discard import (`keep` is unchanged).  `--observe`
without `discard` is an error.  **Existing constraints:** a takeover deploy meets the CHECKs and
FKs it imported under their own names, and `add constraint` fails on them, so on an adopted
table each check and inclusion rule compiles to a fixed `do` block (`compile/adopted.py`): add
it when the name is free; otherwise add the spec's definition `NOT VALID` under a probe name,
compare the two `pg_get_constraintdef` texts (Postgres's own deparse, so the comparison holds on
every version), drop the probe, keep an equal constraint untouched (no validation scan) and
replace a different one (a `NOT VALID` one included) with a notice; the replacement validates
the rows and fails the deploy on a violation.  Replacing rather than refusing follows D51 (the
spec owns what it names) and is what makes the import's bare-form CHECKs (`status in (...)` on
NOT NULL columns) deployable, which the import's note already promised.  Differential test: the
harness seeds each adopted table's check rules as `check (true)`; mutation
`ADOPTED_KEEPS_CONSTRAINT` keeps them.  Rejected: comparing in the compiler (it cannot know
Postgres's deparse without a database); refusing a differing constraint (every imported
bare-form CHECK would then block the deploy).  Triggers and indexes of a redeploy over adopted
tables are not covered (a first takeover deploy meets none of MLS's).

**D53. `bigint`, and catalog types that compare like a modelled one.** `id bigint generated by
default as identity` is what Supabase creates for every new table, so a tenant key is usually
`bigint` and today's import drops it. `bigint` becomes a column type with `int`'s operators and
the same SMT sort: the fragment has no arithmetic, so the only difference between the two is
range, which bounds constants (a constant outside the type's range is a check error) and
nothing else. `int` and `bigint` compare with each other (Postgres does, and an FK may join
them); context values may be declared `bigint` (`jwt.claims.org_id bigint`). The terse type is
`bigint`; the harness draws values beyond 2³¹. `character varying(n)` is read as `text` on
adopted tables (Postgres compares it as text; drift accepts it for a `text` column); owned
tables are still created `text`. Every other unmodelled type is still left out with a note
(`numeric`, `jsonb`, `date`, arrays, `timestamp without time zone`, whose comparison with
`now()` depends on the session time zone). Lean: the column type enumeration gains `bigint`
with `int`'s semantics. Rejected: reading every integer type as `int` (a `bigint` constant
would overflow the compiled `::integer` cast).
*Implementation defaults (2026-11-06, #19):* the comparison rule is `model.comparable` (equal
types, or both integer types), used for comparisons, memberships, `in_group` keys and values,
inclusions and cardinality groups; a hierarchy's own columns (id, parent, members value) keep
one type, and its depth stays `int`.  A constant takes the type of the other side and is
bounded by `model.INT_RANGE`.  The encoder is unchanged: column values were already unbounded
integers, so an `int` column is over-approximated as before (a counterexample may use a value
Postgres cannot store; a proof is not weakened).  Lean needs no change: `lean/MLS` has no column
type enumeration (every value is an `Int`), and the regenerated vectors are identical.  The
harness draws `bigint` from the `int` values plus 2³¹ and 2⁴⁰+1 (bigint keys likewise), so int
and bigint columns meet and an `integer` left in the script fails the load; a value copied
into an `int` column that does not fit is redrawn; `session_setting` user ids of type bigint
start at 2³²+1.  Drift gives an adopted table's stand-in the live `varchar(n)` type of a
column declared `text`, so constraints over it deparse as the live ones.  The lifter reads
`(col)::text` of a text column as the column and `(ARRAY['a'::character varying, ...])::text[]`
as an IN list, so a CHECK or policy over a varchar column lifts; a bigint constant deparses as
`'3000000000'::bigint`.  `mls migrate` still refuses a type change (int → bigint included).

**D54. Bypass paths on adopted tables are reported (amends D13).** On an existing database the
holes are rarely BYPASSRLS; they are views and functions. A view runs with its owner's
privileges unless it is `security_invoker` (PG 15+), and the owner of an adopted table is
usually the role that created the view, which RLS does not bind unless forced; a `SECURITY
DEFINER` function runs as its owner. `mls import`, `mls drift` and `mls status` list, per
governed table, every view over it that is not `security_invoker` and that an app role may
select from, and every `SECURITY DEFINER` function an app role may execute whose owner bypasses
the table's policies and whose body names the table (a conservative text match, as for D47's
setters). Drift reports each as `hardening` with the fix (`alter view ... set (security_invoker =
true)`, or revoke the app role's privilege); a table may assume one instead
(`{"bypass": "view v"}`, `{"bypass": "function f(int)"}`), which every proof report then states
as a trusted path, the way D45 states an app-role owner. Rejected: rewriting views (the view is
the user's object, not MLS's); ignoring functions because their bodies are unreadable (their
existence and grants are in the catalog, which is what the report needs).
*Implementation defaults (2026-11-10, #22):* reported on every governed table, owned ones
included (only an adopted table may assume one, as for every assumption).  Views are found
through `pg_depend` on their rewrite rules, transitively, so a non-invoker view over an invoker
view over the table is found; a materialized view counts with any app-role privilege (its rows
were read by its owner; the fix is the revoke).  "May use" is any of SELECT, INSERT, UPDATE,
DELETE on the view and EXECUTE on the function, through PUBLIC and role membership included.
A function's owner bypasses the table's policies when it is a superuser, has BYPASSRLS, or has
the privileges of the table's owner while RLS is not forced; `mls_internal`'s helpers never
qualify (no BYPASSRLS, not an owner; drift compares them already).  Functions are looked for in
every schema but `pg_catalog` and `information_schema`; the path is `view <v>` / `function
<f>(<argument types>)` as `oidvectortypes` prints them, qualified outside the governed schema,
compared ignoring whitespace.  `mls status --dsn` fails on an unassumed path whatever the proofs
say, and the import lists paths but never assumes one (a takeover should see them as drift).
*Reachability (2026-11-22, #44):* "may use" also needs USAGE on the view's or function's schema;
without it a function is still a path when the body of another SECURITY DEFINER function the
role reaches names it (that call runs as the other's owner; one level, by the same text match).
A function returning `trigger` or `event_trigger` is never a path: Postgres refuses to call it
outside a trigger.  Found in the collect takeover, whose 21 reported paths were all helpers in
`private` (no USAGE for `anon`/`authenticated`) or trigger functions.  A policy calling a
`private` helper is no path either (schema USAGE is checked when the policy is created).

**D55. Supabase is a target platform, not only an identity adapter.** Every test so far ran on
`postgres:15..18` as a true superuser with `auth.uid()` defined by the fixture. On a Supabase
project the deploying role, `postgres`, is not a superuser, `authenticated`/`anon`/
`service_role` are owned by `supabase_admin`, `service_role` has BYPASSRLS, and default
privileges grant every new table to the API roles. The `supabase/postgres` image joins the
matrix for the takeover tests (one major version). Each statement of the compiled script that
`postgres` cannot run there is recorded in FINDINGS and becomes, case by case, a template that
works there or a hardening that drift verifies and the spec assumes; never a statement that is
dropped silently. The runbook is tested on this image, not on vanilla Postgres.
*Implementation defaults (2026-11-05, #18; FINDINGS "Supabase as a platform"):* the image is
`supabase/postgres:17.6.1.043`, marker `supabase` (selected by `-m pg` too). Role hardening is
one `ALTER ROLE` per attribute the role has, because Supabase refuses any `ALTER ROLE` on its
reserved API roles and `NOSUPERUSER` needs a superuser; the deployer joins `mls_internal` by
name (`grant ... to current_user` crashes that server); ownership of the helpers moves to
`mls_internal` with CREATE on the schema granted for the transfer only (needed by every
non-superuser deployer on PG 15+). An identity adapter declares its platform's roles: the
deploy revokes every privilege on governed tables and MLS functions from the untrusted ones the
spec does not use (Supabase's default privileges grant them everything), and the trusted ones —
on Supabase `service_role`, whose BYPASSRLS is the platform's design — are kept, named among the
trusted roles of every proof report, and not compared by drift; this replaces "recorded as an
assumed BYPASSRLS role by import". Rejected: revoking from every role the spec does not name
(breaks every Supabase backend that uses the service key); reporting the default grants without
revoking them (`anon` would hold every privilege on every table, inert only while no policy
names it).

**D56. Composed relations through a key, up to three hops (settles the open question of Milestone
6, #23; settled 2026-11-06, built in #25).**  Real schemas nest
(`tasks.project_id → projects.team_id → team_members`), and membership is one table deep, so a
task policy needs `team_id` copied onto `tasks`: a schema change, which takeover users resist,
and one whose composite FK also freezes `projects.team_id`.  A relation may instead be composed:
`relation in_project = member_of . projects(team_id, id)` (JSON: `{"of": "member_of", "through":
[{"table": "projects", "key": "team_id", "value": "id"}]}`) means `(k, v) ∈ in_project ⇔ ∃t. (k,
t) ∈ member_of ∧ projects(team_id = t, id = v)`, and `member(in_project, key=@uid,
value=project_id)` is used like any membership.  Each hop's `value` must be the table's primary
key or a NOT NULL unique column, and its `key` NOT NULL; a chain has at most three hops.  The key
condition is what keeps the fragment: the hop is a function, so the ∃ disappears and the
encoding is `exists_projects(v) ∧ member_of(k, team_of(v))`, quantifier-free with uninterpreted
functions, the way `in_group` unrolls `parent` (an obligation that also reads a `projects` row
adds `row.id = v → team_of(v) = row.team_id`).  The bound keeps the compiled nesting and the
unrolling finite (invariant 6).  A hop through a non-unique column is refused with the JSON path,
naming the two ways out (a membership table, or the denormalized column with an inclusion rule).
NULL handling matches SQL by construction: a NULL `project_id` is UNKNOWN as for any membership,
and the NOT NULL hop columns leave no other NULL.  Compiled to one InitPlan per level,
`project_id = any(array(select id from projects where team_id = any(array(select team_id from
team_members where user_id = ..))))`, which FINDINGS "Ownership two tables away" measures at the
cost of the denormalized column on PG 15–18 (the hand-written `IN` and `EXISTS` forms are seq
scans, 30–165 ms at 1M rows).  D21 extends to every hop: the hop table is read as the app role,
so the compiler gives it a `mls_rel_*` SELECT policy (`key` in the previous level's array) and a
column grant on `(key, value)`, the relation-visibility obligation covers restrictive policies on
it, and the hop key is indexed (owned) or required by the EXPLAIN check (adopted).  Changing
`projects.team_id` moves the project's tasks with it; that is the schema's meaning, and a spec
that wants it fixed says so with a transition on `projects`.  Cost: model and both syntaxes, the
checker, the encoder, the compiler (nested template, hop policies, a mutation that drops the
hop's visibility policy), the harness's evaluator and data generator, `english`, the lifter
(the nested `IN` form most takeover schemas already have lifts to a composed relation, and its
deploy is then index-driven), Lean (`Member` over a composed relation, vectors regenerated),
GUIDE/REFERENCE.  Rejected: denormalization as the only answer (a schema change, and a freeze on
the parent's key the user did not ask for; it stays a recipe for whoever prefers it); hops
through any column (∃ over a many-to-many join, which leaves the quantifier-free fragment for no
case met so far); a SECURITY DEFINER helper per composed relation (D21's reasons, and FINDINGS
shows it no faster).

Implementation defaults (#25, 2026-11-10).  (1) First version, refused with the alternative: a
composed relation in an invariant (a hop-table write would change it and the induction step
does not model that), as an inclusion target, as a hierarchy's members, in an opaque block's
relations and in `monotone_in`; allowed in policies, goals, `must_allow` and
`tenant_isolation`.  Lifting a refusal is additive.  (2) A hop's visibility policy is named after
the shortest composed relation through it (then by name): `mls_rel_<R>_h<i>_<role>_<n>`, so the
name does not depend on rule order and two relations sharing a prefix share one policy; its
`using` is the hop key's membership in the prefix, written internally as the relation name `R/i`
(never a spec name: `/` is not an identifier character).  (3) The stored-row axiom ties the hop
functions to every row of a hop table an obligation reads except `new`: the written row is not
yet stored when the policies read the hop table (a task's own insert does not make it its own
hop).  (4) The scenario renders the hop rows the counterexample reads (`tasks(project_id, id)`
lines), following the encoder's uses up to three passes.  (5) The lifter recognizes the nested
`= any(array(...))` and `IN (select ...)` shapes; it proposes a composed relation only when every
hop is a governed table, its value a key and both columns NOT NULL, reuses an identical chain,
and otherwise keeps the policy opaque.  (6) Lean: `Pred.memberVia` over the hops' lookups, sound
by `chainPy_eq`; 60 generated vectors cover one and two hops.

Implementation defaults (#24, the takeover runbook, 2026-11-13).  (1) A policy on a relation's
own table cannot read the relation, nor a composed relation with a hop through the table
(amends D21): the policy's subquery would apply the table's policies again, Postgres refuses
every query on the table ("infinite recursion detected in policy", FINDINGS), and the checker
refuses the rule at its `member.relation` with the fix (the user's own rows, `key = @ctx`).  It
retires the eval case `st_self_grant`, whose reference had exactly that shape.  (2) The relation
row axiom (SEMANTICS §7): a stored row of a relation's table the obligation reads is in the
relation, as D56's stored-row axiom does for hops; the Lean transcription does not state it yet
(`lean/CLAUDE.md`, "Known gaps").  (3) The compiler's indexes on an adopted table are `create index if not exists`, so
a deploy runs again after a rollback that kept them (D51's script already drops and recreates
its own policies); owned tables keep the bare form.  (4) `mls diff` does not compare a table
observed in either version and says so in a note: an observed table's access is not modelled
(row-level security off), so "before: false" there would be a false report.  (5) `mls import
--out x.mls` writes the terse syntax, and `mls generate --skeleton` reads one; the runbook works
in `.mls` throughout.  (6) The differential harness runs on a deployed brownfield database
(`Harness(..., foreign=pg/catalog.py:foreign_keys(...))`): the generated data satisfies the
schema's own foreign keys (a parent outside the spec such as `auth.users` is seeded with the
values the data uses), and a statement only such a foreign key rejects is counted, not compared:
Postgres checks it after the privileges, the policies and the CHECKs, so the model's verdict
up to that point is already compared on the statements that pass.

Implementation defaults (#26, 2026-11-13).  `mls generate --skeleton` keeps the skeleton's own
rules as *fixed rules* (`llm/loop.py:Loop(fixed_rules=...)`): both passes are shown them with the
first free id; the spec checked and proved is the model's rules followed by the fixed ones not
restated verbatim; a model rule that takes a fixed id, or a fixed name on the same table, is a
structural error at the model's own path (the fixed rules come last so the paths into the answer
are unchanged).  The result's rules include them, and `--out` writes the spec as written, not as
the checker expanded it (an imported `in` list stays one).  Rejected: refusing an answer that
drops a skeleton rule (a repair round spent on restating what is already known, and a restatement
could still change it); letting the model edit the imported rules (they describe the data as it
is, and changing them is a migration, not a generation step).

Implementation defaults (#27, 2026-11-13).  "Conditional on an opaque block" was every block the
obligation's encoders had encoded (an encoder shared between a lower bound and its witness
included); it is now the blocks the proof needs, as REFERENCE §8 promised: of the blocks whose
symbols occur in the obligation's own terms (the block's `¬(T ∧ F)` side condition is not a
use), those for which the obligation, re-encoded with every occurrence of the block an
independent unconstrained (T, F) pair (`logic/tvl.py:free_opaques`), is no longer UNSAT.  That
is the question a reviewer has: does the proof rely on the block being a deterministic function
of its declared inputs?  Freeing over-approximates every block, so dropping the marker is sound;
the re-check runs only for PROVED obligations that read a block, one solver call per block.  The
lint's findings use the same re-check; the diff keeps the occurrence filter only (an unchanged
verdict over the same block in both versions does rely on the block being one function).
Verdicts are unchanged, so the Lean transcription is not affected.  Rejected: Z3's UNSAT core
over tracked assumptions (the block's uses are inside the policy terms, not separate
assumptions, and a core is not minimal).

Implementation defaults (#28, 2026-11-15; amends D37).  `mls generate` has a third pass, run
first: the *relations* pass, which completes the skeleton with the relations the requirements
need and the skeleton lacks (an import reads a membership table as a base relation, never a path
through keys, so on the Supabase starter the takeover needed one hand-written composed relation
before the loop could prove).  Its answer is a `relations { relation ... }` section (an answer
envelope over the spec's own `relation` lines, not a spec section) or `{"relations": {...}}`.  A
verbatim restatement of a skeleton relation is dropped; the same name with another definition is
an error at its path; the skeleton plus the new relations must pass `check_spec`; errors go back
to that pass within the shared repair budget, and the loop ends `invalid` if they remain.  The
properties and rules passes are both shown the skeleton with the new relations, and still never
see each other's answer: D37's independence is between the two answers that are graded against
each other, and the relations are their shared vocabulary.  `mls generate` lists the added
relations in English before the properties, for approval (a property is stated in a relation's
terms, so a wrong relation makes a right-sounding property wrong).  The pass is skipped when the
loop starts from given rules or properties (the repair benchmark).  The grader matches relations
by definition, not name.  Rejected: letting the properties pass propose relations (no extra call,
but the rules pass would then be shown part of the properties pass's answer); letting either pass
propose them (two names for one path, merged after the fact); and leaving the relation to the
human (the hand-written line was the one step of the takeover an LLM-first user could not hand
off).  Cost: one more model call per run, usually with an empty answer.

Implementation defaults (2026-11-18).  MLS is for PostgreSQL; an identity provider is one
adapter.  The README and the explainer page name no provider, and the guide's tour, whose spec
(`examples/team_notes.mls`) both quote, runs on `session_setting`; the provider-specific material
stays where a reader looks for it (GUIDE §3's takeover of the Supabase starter, §9, the
reference, `tests/platform`).  The English rendering calls a context value "the current user"
when the adapter names it as the user (`Adapter.user_context_name`: `auth.uid`, `current_user`,
or on `session_setting` the policies' one membership key), not by a list of sources that left
`session_setting` specs saying "the user's uid's member_of".  The explainer's green is its own,
no longer a provider's brand colour.  Rejected: keeping the tour on `supabase` and removing only
the prose mentions (the quoted code would still name the provider).

## After Milestone 6 (2026-11-20)

**D57. The Claude Code skill is a front end to `mls generate`, not a replacement for it.**
`.claude/skills/mls-spec/SKILL.md` runs the import, the requirements interview, the loop and the
approval as a conversation, and stops before anything changes the database.  The loop stays in
code because what makes it trustworthy is enforced there: the properties and rules passes never
see each other (D37), properties are never repaired after a refutation, repair is bounded with a
defined outcome, and `mls eval --llm` measures exactly that loop.  An agent in one context sees
both answers and can be talked into making a property fit the rules; a skill can only ask it not
to.  What an agent adds is what the loop lacks: it asks about an ambiguous requirement before the
run instead of escalating after it (ambiguous sentences cause as many failed cases as the model,
docs/design/LLM.md), and it reads the import's notes and today's policies with the user.  So the
skill never edits what the loop wrote, never writes rules or properties itself, and turns an
escalation into the question of GUIDE §8 for the user.  It is a prompt, so
`tests/test_no_dev_artefacts.py` scans it.  Rejected: a skill that runs the two passes as separate
subagents (independent, but neither bounded nor measurable by `mls eval`); calling the skill from
`mls generate` (the CLI must run in CI and without Claude Code).

**D58. Table, column and role names are case-sensitive, as the catalog keeps them (#29).**  MLS
accepted only `[a-z_][a-z0-9_]*`, and the first real schema it was pointed at (aural-oss, quoted
camelCase columns, the shape Prisma generates by default) could not be imported at all.  A
catalog name (table, column, role) now matches `[A-Za-z_][A-Za-z0-9_]*`, at most 63 bytes, and
is the catalog's name exactly: every identifier MLS emits is double-quoted (`sqltext.q`, which
the identity adapters now use for `set local role` and `grant ... to`), so `userId` and `userid`
are two columns and neither is folded.  The terse syntax already kept a bare name's case and
quoted the rest, so it needs no change.  MLS's own names (relations, hierarchies, opaque
blocks, context values, rule names) stay lower-case: they become parts of generated object
names and SMT symbols, and the import derives them with `adopt.ident`, which is also how it now
matches the compiler's `mls_rel_*` policies for a mixed-case role.  Bypass paths are spelled as
SQL spells them (`view "DocTitles"`), so the drift fix runs as printed.  The fixture
`specs.mixed_case_spec` (PascalCase tables, camelCase columns, the role `DocReader`, and a
lower-case twin of every mixed-case column a predicate reads) runs the differential and lift
round trip; mutation `IDENT_UNQUOTED` emits a predicate's columns bare, which Postgres folds onto
the twins.  Rejected: `$` in names (Postgres allows it after the first character, but a name
containing `$mls$` would close the compiler's dollar quoting, and Prisma never generates it);
non-ASCII letters, spaces and dots (they would need escaping in literals, `raise` messages,
JSON paths and SMT symbols, for names no schema we have seen uses); lower-casing names on import
(the spec would name columns the database does not have).

**D59. Enum columns: a Postgres enum type of an adopted table, compared with its labels (#30).**
The import left every enum column out, and on aural-oss that dropped `organization_members.role`
(`"MemberRole"`), the column its most important requirement ("only an org's owners manage its
members") is about.  A spec now declares `enums` (type name, a catalog name, and its labels in
the type's order) and a column `{"type": "enum", "enum": T}`.  An enum column compares with
constants that are labels of its type, by `=`, `<>` and `in` (the checker's label check is
load-bearing: Postgres raises on a string that is not a label); never with a column or a context
value, never by order, never as a membership, inclusion, cardinality or hierarchy column, and
a context value is never an enum.  Enum columns exist only on adopted tables: MLS creates no
types, and a fixed set of values on an owned table is a `text` column with a check rule, which
MLS creates and proves alike.  The constants compile as bare literals (`role = 'OWNER'`,
`role in (...)`), which Postgres resolves to the enum, so no compiler template changed; the
lifter reads the deparsed `'OWNER'::"MemberRole"` casts and arrays of them.  The encoding is
text's (interned constants) plus a domain axiom per row an obligation reads
(`obligations.enum_row_axioms`, also in the lint's base): the column is NULL or one of the labels.
Without it `role <> 'VIEWER'` and `role in ('OWNER', 'ADMIN', 'MEMBER')` differ to the solver,
and the two independent passes of the loop write exactly such pairs; with it the counterexample
of a refuted property is a state the database can be in.  The diff takes the union of the two
versions' labels, so a changed type never hides a row.  The harness creates the types before
the adopted stand-ins and draws values from the labels; drift's shadow creates its own copy of
each type (a type in `public` is not on the shadow's search path, and a qualified one would print
qualified) and compares labels with the catalog's, as `check --dsn` does.  The fixture
`specs.enum_spec` (`"DocStatus"`, labels with a space and a quote) runs the differential, the
mutation `IN_DROP_LAST` over an enum `in`, and the lift round trip.  The axiom is an assumption
of `props/obligations.py` the Lean transcription does not state (lean/CLAUDE.md, Known gaps).
Rejected: ordering (`<` by declaration order; nothing needs it yet, and it would tie the proofs
to the label order); enums on owned tables (MLS would have to create, migrate and drop types);
reading an enum as plain `text` without the axiom (spurious refutations, above).
*Same-type comparisons (2026-11-22, #39):* "never with a column" was broader than the reason for
it.  Two references of one enum type (`new.role = old.role` in a transition or an update
condition) compare by `=` and `<>`: Postgres accepts
them, and the encoding, labels interned as constants of one sort, makes them the equality it
already is for text.  The aural-oss loop had stated "a member's role stays the same" one label at a
time, which goes stale when a label is added.  Two different enum types still do not compare
(Postgres has no such operator), and the message says so; a policy still compares a column only
with a context value or constant.  `model.comparable` keeps refusing enums, so a relation's key or
value still never matches one; `check._cmp` handles both enum cases.  The fixture's transition T1
(only a draft changes state; a NULL status makes it UNKNOWN, which the mutation lets through) and P10's `new.status = old.status` exercise it, with the case
`enum_transition` (mutation `TRANSITION_NAIVE`).

**D60. A relation's pair is unique when one of its columns is a key: the owner of a parent row
(#31).**  The most common hand-written Supabase policy is "the user owns the parent row",
`exists (select 1 from interviews where interviews.id = candidates."interviewId" and
interviews."userId" = (select auth.uid()))`.  It is a membership in `interviews(userId, id)`,
but the checker asked for a key on exactly the pair, so the import kept every such policy
opaque: 12 of aural-oss's 21 blocks.  A base relation now needs only that the table holds each
pair at most once, i.e. some key set (primary key or unique) lies within `{key, value}`
(`model.pair_unique`, shared by the checker and the lifter).  Its meaning does not change (the
pairs of the stored rows), nor does any template: the membership subquery, D21's visibility
policy (`"userId" = uid` on `interviews`, a grant of `(userId, id)` to the owner) and the
EXPLAIN requirement are the ones every relation has.  An inclusion rule into such a relation is
refused with the fix (a unique constraint on exactly the pair), because a foreign key
references nothing else.  An enum key column (D59) is read with a label as the key, so
"the sessions in progress" is `sessions(status, id)` with key `'IN_PROGRESS'`.  The lifter
also reads an `exists` over inner joins (`from sessions join interviews on interviews.id =
sessions."interviewId" where sessions.id = messages."sessionId" and interviews."userId" =
uid`) as the composed relation of the chain, when the join conditions, the key filter and the
correlation are its only conditions and the tables form one chain of key lookups from the
key's table to the row's (D56's hop rule); anything else stays opaque.  On aural-oss the
import goes from 21 opaque blocks to 7; the rest need a condition on the relation's own table
(#32) or call a function.  Implementation default: the encoding keeps `rel.<name>` an
uninterpreted set of pairs and does not assert that the value determines the key (a quantified
axiom, or a switch to D56's hop functions for such relations); proofs are sound without it, and
the cost would be a counterexample with two owners of one row, which no case has produced.  The
fixture `specs.owner_spec` (team_tasks plus `projects.owner_id`, a relation and a chain from it)
runs the differential, `POLICY_ALL_RESTRICTIVE`, and the lift round trip.  Rejected: requiring
the user to add a unique constraint on the pair (a schema change for a fact the key already
states).
*Amended 2026-11-23 by D82 (#59):* an inclusion into such a relation no longer needs the declared
key; the compiler adds `mls_key_<table>_<key>_<value>`.

**D61. A relation with a condition on its own table (#32).**  A relation was a table's whole
`(key, value)` projection, so "an OWNER or ADMIN member of the organization" had no name, and
aural-oss's project policies (`exists (select 1 from organization_members where ... and role =
any (array['OWNER', 'ADMIN']))`) stayed opaque.  A base relation now takes `where`, a predicate
over its own table's columns and constants (`spec/check.py:relation_scope`: comparisons, `in`,
`is null`, connectives; no context value, membership, group, time or opaque block, since a
relation does not depend on who asks).  Meaning: `(k, v) ∈ R` iff a stored row with that key and
value exists and the condition is TRUE for it (UNKNOWN leaves it out, as `WHERE` does).
Because the table holds each pair at most once, the stored-row axiom becomes exact,
`rel(row.key, row.value) ⇔ T(cond(row))`, still quantifier-free, and the relation symbol stays
uninterpreted elsewhere.  The membership subquery conjoins the condition (`where key = k and
(cond)`, mutation `RELATION_CONDITION_DROPPED`), at the base of a composed relation too, so the
hop visibility policies carry it.  D21's visibility policy for such a relation is its own,
`key = k and (cond)`, named after it: the least grant (only the rows the subquery reads), the
relation-visibility obligation asks only those rows to stay visible, and the import gets the
relation's name and condition back from the policy (one policy per (table, key) would carry
only the first relation's name).  The column grant adds the condition's columns.  Refused with
the alternative: an inclusion target (a foreign key references every row), a hierarchy's
members, and an invariant (an update of a non-key column would change the relation, which the
induction step's change axioms do not model; those axioms also skip such relations, so the
symbol is never constrained wrongly).  A relation with a condition is the `of` of a composed
relation, and it appears in `monotone_in` and opaque signatures like any relation (both are
about the set of pairs, however it arises).  The lifter reads, in each membership shape
(correlated `exists`, the array subquery, an `exists` over joins at the key's table), what the
WHERE says besides the key and the correlation as the condition (`Lifter.condition`, a lifter
that makes no opaque part: the condition is read whole or the membership stays opaque).  The
key is the comparison with a context value, else the only comparison with a constant (D60's
constant key); two constants and no context value are ambiguous and stay opaque.  The import
names a relation with a condition `<table>_by_<columns>` unless a compiler policy names it.
The harness evaluates the condition three-valued on the rows it derives facts from, and sorts
the rows it compares NULL-first (a granted column list on a relation table can now start with
a nullable column).  Fixture `specs.condition_spec`: team_tasks with a nullable
`team_members.role` and `lead_of ... where role in ('a', 'b')`, so a NULL role is not a lead
(the `in` also caught that `spec/expand.py` did not walk dicts: a relation's condition is
expanded like any predicate now).  With D60, aural-oss's import keeps 2 of its 21 opaque blocks:
a call to `is_org_member()` and an `or` inside an `exists`.  Lean:
the condition is a known gap (lean/CLAUDE.md).  Rejected: a role column on the policy instead
(`member_of(@uid, team_id) and <the member row's role>` needs a column of another table, a
correlated subquery outside the fragment); one relation per role value (no `in`, and the enum
case needs the labels); a condition on a hop (the hop is a function of its value; a condition
would make it partial, which no case needs yet).

## D62 — A filtered relation lies within its unfiltered twin (#37)

When relations A and B are over the same table, key and value, A has a `where` and B has none,
every obligation assumes `∀x,y: A(x,y) → B(x,y)` (`obligations.subset_axioms`, added with the
inclusion axioms in `relation_axioms`, so the lint and the diff get it too).  It is true of every
database: a fact of A comes from a stored row whose condition is TRUE, and that row is a fact of
B.  Without it the relations were independent uninterpreted functions, so a policy granting
through `org_admin_of` refuted a bound stated with `organization_members` (an admin who is no
member), and a rule that asked for both refuted the `must_allow` for every admin.  The aural-oss
takeover's second run escalated on ten such refutations.  Composed relations over A and B follow
through the shared hop functions; the fixture (`tests/props/test_properties.py`, `SUBSET`) checks a
hop too.  The axiom is EPR, like the inclusion axioms (invariant 6).  Not done: two filtered
relations where one condition implies the other (needs a validity check on the conditions; no
case yet).  Lean: a known gap, with the relation conditions.

## D63 — At most one least_privilege property (#36)

`least_privilege` compares the whole derived grant set with its allowance, and a role it does not
list is allowed nothing (REFERENCE §12.5).  Two of them, one per role, refute each other: each
reports the other role's grants as excess, although together they hold.  The aural-oss takeover's
properties pass wrote exactly that (one for `anon`, one for `authenticated`) in two of three runs,
and the rules pass could only escalate.  The checker refuses a second one, at its path, naming the
first and telling the model to merge them; the loop routes the error to the properties pass.  Both
prompts say "at most one per spec, listing every role".  Rejected: scoping the template to the
roles it names (a silent change of meaning for every existing spec, and "every other role gets
nothing" is the useful default); merging them in the checker (the model's statements are what the
human approves, so the checker does not rewrite them).

## D64 — Update obligations assume the column privileges

`update_assumptions` (the upper bounds, `column_immutable`, custom update properties, the
invariant step's app-role side) now conjoins `unwritable_unchanged`: a column the role may not
write keeps its value.  `net_terms` (the behaviour diff, `must_allow`) already did, so the upper
and lower bounds disagreed about what an update can do.  Sound: Postgres refuses an UPDATE that
sets a column the role has no UPDATE privilege on, so every executed update leaves such a column
as it was (the model only admits fewer updates than before, never more).  Found in the aural-oss
takeover: "a signed-in user never changes the role on a profile" compiled to a column rule, and
`column_immutable profiles: role` was refuted by an update that sets the role, a statement
Postgres would refuse.  Test `test_an_unwritable_column_is_immutable`.  Lean: the column layer is
outside `Policy.lean` (its module note), unchanged.

## D65 — The diff ties relations across versions by definition, not by name

`diff.both_axioms`: for base relations A (v1) and B (v2) over the same table, key and value,
`∀x,y: A(x,y) ⇔ B(x,y)` when their conditions are equal (structurally, after `in` expansion) and
the names differ, and the D62 implication when exactly one has a condition.  Used by the access,
integrity and behaviour diffs.  Both are projections of the one database the diff ranges over, so
the axioms are true of it.  Before, only a relation with the same name and definition was a shared
symbol: the aural-oss takeover's import names relations after their tables (`interviews`,
`organization_members_by_role`) and the loop after their meaning (`owns_interview`,
`org_admin_of`), and the diff reported a grant and a denial for every policy over a renamed
relation (614 lines; 478 after).  Composed relations follow through their base and the shared hop
functions.  Not done: conditions that are equivalent but not equal (`interviews(isActive, id)
where not publicSlug is null` read with key `true` versus the same with `isActive = true` in the
condition; needs a validity check, and stays a reported change).  Test
`test_a_renamed_relation_is_no_change`.

## D66 — Policy cycles through several tables are refused (#38; amended by D67)

`Checker.check_recursion`, after the rules check: per role, a lookup in a policy on `T` (any
command, `using` or `check`) whose relation's tables reach `T` again through the SELECT and FOR
ALL policies' lookups, and through the hop visibility policies D56 adds (the policy on hop table
i reads the levels before it), is refused at its `member.relation`, naming the cycle and each
step.  The one-table case stays the atom check of #24.  The rule is measured (FINDINGS, "Policies
that read each other's tables"): Postgres refuses a table that comes back while its policies are
expanded if they contain a subquery, which every compiled policy does, so a write policy closes a
cycle as well as a SELECT policy does.  `tests/templates/test_recursion.py` compiles ten shapes
(seven refused, three accepted: a chain, a back edge for another role, a back edge that is a
comparison), deploys each on PG 15–18, and asserts that the checker refuses exactly the ones
Postgres refuses.  Found in the aural-oss takeover: runs 2 and 3 had "members read their
organizations" and "the owner manages (or reads) the memberships" through `organizations`,
which passed `check`, `prove` and `compile`.  No compiler template changed, so no mutation.
Opaque blocks and hierarchy helpers are not edges: a block's SQL is not read, and the helpers are
SECURITY DEFINER (their queries do not apply the caller's policies).  The way out for the
membership case, a lookup through a helper, is #34.

## D67 — A lookup that would recurse goes through a helper (#34; amends D66 and #24's default 1)

The refusals of #24 (a policy on a relation's own table reading it) and D66 (a cycle through
several tables) are replaced by compilation: exactly the lookups whose plain subquery Postgres
would refuse are compiled to `col = any ((select mls_lookup_<R>(<key>))::t[])`, a stable
SECURITY DEFINER function owned by `mls_internal` (D34) whose body is the subquery (base level,
D61's condition, D56's hops), read through `mls_internal_<table>`.  The checker no longer refuses
either shape.  Chosen by the user over two alternatives: an explicit `via helper` on the
relation (the checker would keep refusing until it is marked) and a helper for every lookup
(changes every compiled spec, and loses the planner's view of the subquery on the common path).

(1) Which lookups: `spec/recursion.py:routed`, (policy table, relation) pairs: every lookup whose
relation's levels include the policy's table, then, in order of (policy table, relation, role), the first lookup that still
closes a cycle in D66's per-role graph with the routed ones removed, repeated until none does.
A helper means the same for every role, so the choice is per (table, relation), not per role:
another role's lookup of the same relation from the same table goes through it too, which is
correct and only costs the plain subquery.  (2) A routed lookup has no D21 visibility policy, no
hop visibility policies, no column grant and no relation-visibility obligation: the helper reads
every row, which is what the encoding's atom already means (the stored rows), so the proofs are
unchanged and nothing in `logic/` or `props/obligations.py` beyond skipping that obligation; the
Lean transcription models the atom, not the SQL, and needs no change.  (3) Import
(`pg/adopt.py`): the catalog's `mls_lookup_*` bodies (SECURITY DEFINER, owned by `mls_internal`)
are inlined into the policy text before lifting (`lift.inline_lookups`), so the call reads as the
membership it stands for; the helper's name gives the relation (or the composed relation) its
name back, as the visibility policies' names do.  (4) Bypass detection (D54) does not report the
helpers: their owner does not bypass the policies.  (5) Template and tests:
`compile/lookup.py`; mutation `LOOKUP_KEY_DROPPED` (the body without `key = k`) on fixture
`specs.lookup_spec` (team_tasks where members read every membership of their teams, leads add
and remove members through a filtered relation, projects are read through a composed relation
whose hop is `projects` itself), which also runs `RELATION_CONDITION_DROPPED` against the
helper's condition; `tests/templates/test_recursion.py` deploys D66's ten shapes on PG 15–18 and
checks every one runs, and that compiled with plain subqueries exactly the routed ones recurse;
`test_lift.py` and `test_migrate.py` (into and out of the helpers) carry the fixture.  A
`security invoker` mutation was tried and dropped: on this fixture it is equivalent (FINDINGS).

## D68 — A membership's value column may be nullable in a policy (#42)

The checker refused a nullable `member` or `in_group` value column in any policy, a restriction
carried over from the prototype with no recorded reason; its fix text suggested a NULL guard
that the check never accepted.  The encoding (`ok = ¬(key null ∨ value null)`), the oracle and the
Lean `liftCmp` already read a NULL value as UNKNOWN, which a policy denies, and the compiled
`v = any(array(...))` is NULL in Postgres, so the refusal guarded nothing: it is dropped.  A row
whose value is NULL is nobody's (the collect takeover's audit events without an organization;
aural-oss's sessions before `participantId` became NOT NULL).  Fixture
`specs.nullable_member_spec` (the example with `docs.tenant_id` nullable; every property still
proves), mutation `MEMBER_NULL_PASSES` (`v is null or ...`); the lift round trip carries it.
Hop columns of a composed relation stay NOT NULL (D56): a NULL hop column breaks the lookup
function the encoding uses.

## D69 — A composed relation may go up a foreign key (#43)

A hop's `value` had to be a key of its table (D56), which fits a step down a tree (team → its
projects) and refuses a step up one (project → its organization), where the `key` is the table's
key and the value is not.  Such a hop is accepted.  Chosen by the user over an exact encoding
(`∃ row: prefix(k, row.key) ∧ row.value = v`, which under negation becomes a ∀ over a function of
the same sort and leaves the decidable fragment, invariant 6) and over keeping the refusal.
(1) Encoding (`tvl.Encoder.chain_fact`): walking back from the value, a downward hop stays the
`hop.T.v`/`hop.T.v.k` lookup; at the last upward hop the chain so far is an uninterpreted
`up.<chain>` (named after the definition, so two relations with the same chain share it;
tagged like its base relation in state copies).  (2) Axioms (`obligations.up_row_axioms`): each
stored row of an upward hop's table that the obligation reads (not `new`) adds
`∀k: prefix(k, x.key) → up(k, x.value)`, the prefix encoded the same way (its own hops and chains
add their axioms in turn).  One direction only: the chain over-approximates the relation, sound,
EPR, and a scenario may show a pair no row produces.  Upward hops never enter `hops_used`: their
lookup axiom (`hop.T.v.k(row.v) = row.k`) would assert one key per value, which two projects of
one organization contradict, and every proof would hold vacuously.  (3) Compile, the visibility
policies, routing and the oracle are unchanged (the nested subquery and the oracle's join do not
care about the direction).  `monotone_in` encodes the base relation twice; the `up` symbol is
tagged per copy and the copies' order is stated for it too (`∀k,v: up@small → up@big`): no row
of the hop table is read there, so without it the two chains were unrelated and the collect
takeover's "removing project memberships never grants" was refuted.  (4) The harness draws an upward hop's previous value from the hop's
keys (a foreign key's direction), and does not draw the policy column from the chain's last values
after an upward hop (it is the parent the chain already points at); otherwise the table order is
cyclic.  (5) The lifter accepts a nested subquery whose key is a key.  (6) Fixture
`specs.up_spec` (team_tasks with task assignees reading the projects of their tasks, one hop up,
and every project of those projects' teams, two hops up through a lookup helper), mutation
`HOP_VISIBILITY_DROPPED`; `tests/spec/test_composed.py` shows the row axiom is what proves "a
project member reads the project" when the policy reads the chain (REFUTED without it).
(7) An `up` symbol is named after the chain's definition, the base relation's table, key, value
and condition included, never a relation name: the diff ties base relations across versions by
definition (D65), and an imported spec names the base relation after its table where the source
named it after its meaning, which the lift round trip of `up_spec` caught.  (8) Lean:
`Pred.memberVia` is exact; the over-approximation is not transcribed (`lean/CLAUDE.md`).

Found on the way, in D67: the routed lookups depended on the order of the rules (the first lookup in
rule order that closes a cycle), so an import, which lists policies by table, compiled the same
policies through different helpers and named a hop visibility policy after another chain.  The
order is now (policy table, relation, role).

## D70 — A lookup keyed by a constant goes through a helper (#48)

Found in the scarpar takeover.  A signed-out shopper reads a product's images when the product is
active and its shop is: `product_active('active', product_id)` over `products(status, id)`.  The
implicit visibility policy (D21) for that lookup is `status = 'active'`, so the shopper could list
the active products of every shop, inactive shops included, against the requirement; the proofs
saw it (the upper bound on `products` for anon was refuted) and the loop's only way out was to
drop the storefront reads.  Chosen by the user: such a lookup calls the D67 helper, which answers
the question and grants no row.  The rule is syntactic: a key that is a constant (never a context
value) routes the lookup, before the recursion rule.  Considered and rejected: routing every
lookup whose visibility policy reads rows the role's own SELECT policies do not (decided by the
solver).  Measured on the examples, that routes nearly every lookup, because the usual
visibility grant, `user_id = <the user>` on a membership table, is the user's own membership
rows and has no explicit policy of its own; it would turn nearly every relation into a helper,
for no leak.  A context-keyed visibility grant reads rows tied to the asker; a constant-keyed one
does not, which is the difference that matters.  Also rejected: an opt-in marker on the relation
(a new construct the loop has to learn, for a choice the compiler can make).  No example or
fixture had a constant key, so nothing else changed.  Fixture `specs.storefront_spec`.

## D71 — Relations over nullable columns (#49)

Found in the scarpar takeover: a courier row exists before the courier has an account
(`riders.user_id` nullable), and "a rider reads the deliveries assigned to their riders rows"
needs `riders(user_id, id)`, which the checker refused (relation columns NOT NULL, since D21).
Chosen by the user: a relation's key and value may be nullable, and a row with NULL in either is
no pair.  That is what the compiled lookup already reads (`key = k` never matches a NULL key; a
NULL value in the array matches nothing), so compile, the helper and the visibility policy are
unchanged; only the proofs and the oracle learn it.  (1) `relation_row_axioms`: for a nullable
column the fact is `⇔ ¬null(key) ∧ ¬null(value) [∧ T(where)]` instead of the bare fact (an
encoded row's value variable is arbitrary when its null flag is set).  (2) The
relation-visibility obligation's "rows with key = k" adds `¬null(key)`: the visibility policy
rightly hides a NULL-key row, and the obligation was refuted by it.  (3) The oracle
(`Dataset.database`) drops NULL pairs.  (4) The harness chains a membership's value column to a
base relation with a nullable key (`chained_columns`; composed relations already were), else the
comments never named an unassigned task and the mutation went unseen; limited to that case so the
other fixtures' data stays as it was.  (5) Hops keep NOT NULL columns (the hop functions are
total on stored rows), and so does a primary key, so an inclusion's key pair cannot be nullable.
(6) The lifter's refusal of a nullable relation column (#47, added the same day) is gone: the
atom is a relation.  Fixture `specs.nullable_relation_spec` (tasks assigned to a user or to
nobody), mutation `RELATION_NULL_KEY_MATCHES` (the subquery also takes NULL-key rows).  Lean:
`Relational.lean` derives a relation from all rows; the NULL filter is a known gap.

## D72 — Nested relation filters, and the one row of a unique value (#51)

Found in the scarpar takeover, whose role ladder is five filtered relations over one membership
table and whose couriers are `riders(user_id, id)` with a nullable `user_id`.  Eight properties
were refuted by scenarios no database can be in.  Two axioms, both true of every database and EPR:
(1) `subset_axioms` (D62) also relates two filtered relations when A's condition implies B's on
every row of the table, decided by the solver once per pair of conditions under the row
constraints (`_implies_on_rows`, cached per spec; a timeout means no axiom, which only weakens).
A syntactic test (B's `or` contains A's disjuncts) was considered: it misses `role in (...)`
expanded differently and conditions on two columns, and the solver call costs milliseconds.
(2) `relation_row_axioms`: when the value (or key) is a single-column primary key or unique
column, a read row is the only row with it, so `∀k: rel(k, x.value) → k = x.key ∧ held`, where
`held` is the row's own fact conditions (D61's condition, D71's NULL guards).  Before, only the
row's own pair was asserted and a second pair with the same value stayed possible.  Lean: neither
is transcribed (`lean/CLAUDE.md`); both are consequences of `Relational.lean`'s derivation of a
relation from the rows, which is where a transcription would prove them.

## D73 — Import reads one-statement SQL helpers inline (#52; amends D46)

Found in the scarpar takeover: today's policies make 115 calls to three one-line SECURITY
DEFINER helpers (`has_org_role(org_id, array[...])`, `is_org_member(org_id)`,
`shares_org_with(user_id)`), each an `exists` over `org_members`.  D46 kept every user function
opaque, so `before.mls` held 81 opaque blocks, and the diff against the new spec reported 379 of
its 388 access changes as undecidable ("conditional on unverified SQL"): it could not say what the
takeover changes.  Chosen by the user: amend D46, narrowly.  (1) The import inlines a call when
the function is `language sql`, one `select` statement, returns boolean, is not a set, is stable
or immutable, is not overloaded, and each argument is the policy row's column (qualified with the
table; the body's FROM is aliased, so SQL's scoping keeps the argument the outer row's: an
aliased table answers only to its alias, `InnerScope.classify`) or holds no column (constants,
arrays of them, `auth.uid()`).  (2) A SECURITY DEFINER function qualifies only when its owner
bypasses the policies of every table its body names (superuser, BYPASSRLS, or the owner of the
table while RLS is not forced): then its body reads every row, which is a relation's meaning, so
the inlined atom says what the call did.  An invoker function reads as the same subquery written
in the policy.  (3) D46's objection stands for what stays opaque: an opaque block runs as the
invoker, so a definer body must never be placed in one.  An opaque fragment is put back as the
call (`lift.restore_calls`); a fragment inside one helper's body means the whole expression is read
again without inlining.  (4) Visible, not trusted (D34): the import makes the body visible by
reading it and records it as a table assumption, `{"inlined": "function f(types) md5 <hex>"}` on
each table whose policies call it, rendered in every report; `mls drift` reports a changed or
dropped body as `differs` (fix: import again).  The takeover skeleton (`--policies discard`)
reads no policy and carries none.  (5) The identity adapter is detected from the inlined bodies
too (a helper may be the only place that reads `current_setting('app.uid')`).  Rejected: a
`--lift-functions` flag (D46 rejected it; a flag makes the diff's meaning depend on how the
import was run), and inlining plpgsql (its control flow is not an expression).  On scarpar:
81 opaque blocks → 2, and 388 access changes → 54, of which 3 still rest on opaque SQL.  Fixture
`tests/templates/test_adopt.py::test_one_line_sql_helpers_are_read_inline_and_drift_checks_their_bodies`.

## D74 — Import claims a membership only when the caller sees its rows (#41)

A hand-written membership subquery (`exists (select 1 from members m where m.team_id = t.team_id
and m.user_id = auth.uid())`, or the same inside an invoker helper) runs as the caller, under the
membership table's own policies, so it sees only the rows those policies show.  The lifter read it
as the relation, whose facts are every stored row: when the inner policies hide rows, `before.mls`
claimed that today's policies allow more than they do, and the diff against a new spec reported
false "no longer allowed" changes.  The compiler's own shape never had the problem (D21's
visibility policy and obligation).  Now: (1) the lifter records each membership it reads from a
subquery that runs as the caller (`Env.caller_reads`; a subquery from a SECURITY DEFINER helper's
body or from the compiler's lookup helper is aliased `mls_definer` and reads every row, so it is
not recorded).  (2) After the first pass the import runs the relation-visibility obligation for
exactly those (rule, relation) pairs against the imported policies alone, without the compiler's
implicit visibility policies (`relation_visibility_obligations(spec, only=...)`,
`effective(.., implicit=False)`): a hand-written database has none, and a database MLS deployed
has its own, imported as rules at that point, so a round trip still lifts.  (3) Refuted or unknown:
the expression is read again with that relation refused (`Env.hidden`), so only the subquery
becomes an opaque block, with a note naming the policy and the table; the opaque block is what the
proof reports and the diff flag.  Chosen over keeping the atom with a note (the proposal's other
option): a lifted atom that claims more than the policy says is exactly a silently wrong baseline,
and an opaque block is the construct that states "not modelled".  Rejected: conjoining the inner
table's select predicate into the relation's condition: that predicate reads the context
(`user_id = auth.uid()`), which a relation's condition cannot.  Two existing fixtures had a
membership table with RLS enabled and no policy (the app read no membership at all) and now say
so; they gained an own-rows policy.  Fixture
`tests/templates/test_adopt.py::test_a_membership_whose_rows_the_inner_policies_hide_is_not_claimed`.

## D75 — Deferred inclusions, and an immediate foreign-key cycle is refused (#35)

An inclusion compiles to a foreign key checked after each statement.  When it closes a cycle of
such keys (aural-oss: `organizations(ownerId, id)` into the members relation while
`organization_members.workspaceId -> organizations.id`), a row of either table needs the other's
row to exist already.  Postgres still lets one statement insert both (a writable CTE: the RI
triggers fire at the end of the whole statement, observed on PG 16), but the two-insert code an
app has (the sign-up trigger, `create_organization`, the Supabase client) fails in either order,
and nothing said so: the proofs reason about states, not about how one reaches them.

Decision: (1) `InclusionRule.deferred` (JSON `"deferred": true`, terse `on_delete restrict
deferred`) compiles the key `DEFERRABLE INITIALLY DEFERRED`, checked at commit.  RESTRICT is
never deferred by Postgres, so the delete side is unchanged.  (2) The proofs do not assume a
deferred inclusion (`row_constraints` leaves it out, `relation_axioms` skips it): a policy,
check or trigger runs mid-transaction, while the pair may be missing, so assuming it could prove
a write that is in fact allowed.  The reference model checks it as a commit would
(`row_constraints(.., at_commit=True)`), and the harness runs `set constraints all immediate`
after each statement before its rollback, so the differential test sees the commit's outcome.
(3) The checker refuses an immediate inclusion that closes a cycle of immediate keys through two
or more tables (`spec/fkcycle.py`): the spec's inclusions and the template keys in `mls check`;
plus the catalog's own keys between the spec's tables in `mls check --dsn` and `mls preflight`
(`catalog.all_foreign_keys`; a `DEFERRABLE` key counts as breakable).  One error per cycle, at
the first inclusion on it; the fix names `deferred`.  Refused whether or not a column is
nullable: a NULL-first insert also breaks the cycle, but only for code written that way, and
`deferred` serves both.  A key onto its own table is no cycle.  (4) Import reads a
`DEFERRABLE INITIALLY DEFERRED` key of the inclusion shape as a deferred inclusion; an
initially immediate deferrable key is not an inclusion (listed); a cycle of immediate
inclusion-shaped keys keeps one key per cycle foreign, with a note (the spec cannot state it).

Rejected: refusing without a flag (rejects specs that insert in one statement, and leaves the
user no way to state the requirement), and a warning only (a deploy breaks the app if nobody
reads it).  Deferred: the issue's filtered inclusion target (a constraint trigger checking the
relation's condition at commit).  Mutation `INCLUSION_NOT_DEFERRED`, caught by
`tests/templates/test_fkcycle.py` (two inserts in one transaction, child first); the
per-statement differential cannot see it, since a deferred key checked at the statement's end
behaves as an immediate one.  Lean: a known gap (the per-statement inclusion theorems cover the
immediate template).

## D76 — Hops through membership tables: co-membership (#33; amends D56, D69)

**Decision.** A composed relation's hop needs its pair unique in its table, nothing more: its
value a key (down, a lookup, D56), its key a key (up a foreign key, D69), or only the pair
(`model.pair_unique`, as D60 asks of a base relation).  The last is a hop through a membership
table.  "Users who share a team with me" is `member_of . team_members(team_id, user_id)`: the
base relation followed back through its own table, the self-join Supabase schemas use for team
directories.  The collect takeover's two cases are the same shape at the end of a chain
(`... . project_members(project_id, user_id)`, `device_project_status(project_id, device_id)`).

**Encoding.** A hop whose value is not a key has no function back from value to key, whatever its
key is, so it is read as D69 reads an upward hop: the chain up to the last such hop is its own
symbol `up.<chain>`, with one-way row axioms (`chain.is_lookup` decides; `is_up` keeps its
meaning for the harness's data, which draws an up-hop's values the other way round).  The cost
is D69's: the encoding admits a co-member pair no row produces, so a property that needs "a
co-member shares some team with me" is refuted with such a pair in its scenario; a property
stated in the relation's own terms proves.  No new quantifier shape (invariant 6).

**Routing.** A chain that reads a table twice needs a hop visibility policy on that table that
reads it (Postgres: infinite recursion), so `recursion.routed` routes it to a lookup helper (D67),
and more generally a lookup whose hop visibility policies close a cycle back to a hop table.  That
second check runs only once no lookup closes a cycle back to its policy's table, so specs without
such cycles route as before (`up_spec` included).

**Import.** The lifter accepts the pair-unique hop in nested subqueries, and `exists_join` reads a
table joined with itself under two aliases (a qualifier names a table by its alias first).  A
chain the lifter proposed whose only reader is then read again as opaque (D74) is dropped, with
its "proposed" note: on the collect and scarpar takeovers the new chains are such reads.

Rejected: a dedicated co-membership relation kind (`co of R`), which covers the self-join only and
leaves collect's chains unexpressible.  Fixture `specs.comember_spec` (the self-join, routed, and a
chain of lookups ending in a membership hop); the existing mutation `HOP_VISIBILITY_DROPPED` is
caught by it (the chain through `task_assignees` reads no assignment).  Lean: `Pred.memberVia`
reads hops relationally already; the one-way encoding is D69's known gap.

**D77. A property for every writer's update: `always_on_update` (#40).**
The aural-oss requirements "a completed session stays completed, whoever changes it" and
"nobody, the app's server included, changes which interview a session belongs to" bind the
trusted roles that bypass the policies.  The rules pass enforced them with transition rules
(triggers fire for every role), but the properties pass had nothing to state them with:
`column_immutable` and `custom` are per app role under its policies, and `invariant_preserved`
covers every writer but only one-state invariants.  So the approved properties covered signed-in
users only, and the server side was enforced without a proof.  `always_on_update <table>: p`, with
`p` in transition scope (old/new and constants), is one obligation: `row_constraints(old) ∧
row_constraints(new) ∧ transition_constraints(new) → T(p)`, plus the relation axioms, with no
policy and no column privilege (`unwritable_unchanged`) assumed, since a trusted role is bound by
neither.  It stays in the fragment (one step, no induction) and is a pure upper bound: no
witness, no lower bound.  A refutation means no transition rule or check implies it; the column
rule that proves `column_immutable` for the app role does not (the test pins that contrast).  The
trusted roles' bypass of the triggers themselves (`session_replication_role`) is the hardening's
concern and drift's report, as for every trigger template.  The properties prompts name it for
requirements that say "whoever", "the server included" or "nobody ever".  Lean: the obligation
builder is not transcribed (lean/CLAUDE.md, Known gaps); it is `invariant_preserved`'s update step
on the written row with a two-state goal.  Rejected: an `everyone` form of `column_immutable`
(`new.c = old.c`, or for a nullable column `(old.c is null and new.c is null) or new.c = old.c`, is
the same property in this template; one way to say it is enough);
extending `invariant_preserved` with two-state invariants (its induction over every table and
statement kind is meaningless for a predicate over one update).

**D78. A write column rule with a condition: a per-row column guard (#50).**
Scarpar: "a rider edits a delivery assigned to them; the edit changes only status,
proof_media_id, cod_collected and otp_code".  Riders and staff share `authenticated`, so column
privileges cannot separate them, and a transition sees only old/new.  A write `column_rule` takes
`when p` (policy scope without the index shape: columns, context values, memberships; no
column-keyed membership, whose visibility the obligation could not state).  It compiles to a fixed
BEFORE UPDATE trigger (`compile/guard.py`) whose `WHEN (current_user = role)` limits only the rule's
role, so the server and the other trusted roles, and the SECURITY DEFINER helpers, are not limited;
its function raises when `(p on old) is true` and `to_jsonb(new) - cols` differs from the old's
(columns the spec does not model are held too; a hierarchy's depth, recomputed by its own trigger,
is left out).  The antecedent is the truth of `p`: an UNKNOWN condition (a delivery with no rider)
limits nothing, the reading of "when p holds" for a restriction, which is why the proofs take it as
a term (`obligations.guard_terms`: `T(p(old)) → unchanged`, in the update assumptions, `net_terms`
and `access_terms`) and not as a transition predicate, whose IS TRUE would limit on UNKNOWN.  The
grants are untouched: the role keeps what its policies and its other column rules give.  The
condition's memberships run as the caller, so `Spec.caller_reads` (policies plus guards) feeds the
routing (`recursion.uses`, as no step of a policy expansion), the implicit visibility policies, the
relation grants, the relation-visibility obligation (its message names the column rule) and the
harness.  The oracle (`pg/model.py:Oracle.guards_ok`) applies the guard after the transitions.
Fixture `specs.guard_spec` (a document's owner who is not an admin of its tenant edits only its
level and archive flag; a context comparison and a negated membership), mutation `GUARD_ANY_ROW`
(the condition ignored).  Not an upper-bound template: `custom` cannot read old/new, so "a rider
never changes the address" is a `must_allow` refutation away, not a property; the differential
test ties the trigger to Postgres.  The import lists a deployed guard's trigger as foreign rather
than reading it back.  Lean: the guard term and the oracle check are not transcribed
(lean/CLAUDE.md).  Rejected: a transition that reads context values (each other column listed by
hand, stale when one is added, and IS TRUE would limit on UNKNOWN); applying it to every role (a
writer with no user would be refused, and the model takes context values as never NULL).  D42 is
not reopened: it is about reading a column on some rows; this limits which columns an edit changes.
*Amended 2026-11-23 (#58):* the trigger is `0_mls_cg_<name>`, not `<name>`.  Postgres fires a table's
BEFORE row triggers in byte order of their names, and a trigger of the table's own that stamps a
column outside the list (scarpar's `deliveries_touch_updated_at`) firing first makes the guard
refuse every edit it applies to; `0` sorts before letters and `_`.  No prefix sorts before every
quoted name, so `check --dsn` and `preflight` (`check.guard_order_errors` on
`catalog.before_update_triggers`) refuse a guard when one of its table's own BEFORE UPDATE row
triggers still sorts first.  The harness has no foreign triggers, so `tests/templates/test_guard.py`
ties the order to Postgres, with mutation `GUARD_SORTS_LAST`.
*Amended 2026-11-23 (#57):* import reads the guard back (`lift.guard_parts`: the trigger and body
shapes; the condition's `old.` qualifiers dropped and lifted in the guard scope, its membership
proposed as a relation like a policy's; the hierarchy depth left out of the columns), so a deployed
spec with a guard re-imports clean; `guard` is in the lift round trip.

**D79. An inclusion may cascade its deletes (#60, amends D22).**
Scarpar: "a variant or image is in its product's shop, a lesson in its course's shop", and deleting
a product deletes its variants and images, as the schema's single-column keys already do
(`ON DELETE CASCADE`).  An inclusion was RESTRICT only (D22), and next to a cascading key on the
same rows a parent delete fires both keys' RI triggers in name order, i.e. by constraint OID: tested
on PG 18, with the cascading key older the delete cascades, with it newer it is refused.  The proofs
said refused either way.  Decision: (1) `InclusionRule.on_delete` is `restrict | cascade`
(terse `on_delete cascade`); the FK stays `ON UPDATE RESTRICT`, since D22's reason (a changed pair
is delete+insert) is about updates.  (2) The invariant proofs need no change: after a delete, the
rows left are the ones that did not refer to the pair, which is the RESTRICT guard
(`obligations._restrict_guard`).  The cascade's other effect, rows of the inclusion's table that are
gone, is invisible to the proofs only if nothing reads that table, so the checker refuses `cascade`
on a table that backs a relation (an inclusion target included, so a cascade never chains), carries
a hierarchy, or is counted or grouped by a cardinality rule.  (3) RI actions run as the table owner,
past the referring table's policies, so a delete property on that table could be broken by a parent
delete.  A soundness obligation (`obligations.cascade_obligations`, run by
`compile/plan.py:soundness_errors` and so by the loop) proves for each role that can delete a parent
row that its effective delete on the referring table is TRUE of every row that refers to it: a
cascade deletes nothing the role could not delete directly.  (4) The order dependence is refused
on an existing database: `check --dsn` and `preflight` (`check.fk_action_errors` on
`catalog.all_foreign_keys`, which now reads `confdeltype` and the key's columns) refuse an inclusion
next to a foreign key of its table onto the same parent, on columns among its own, whose delete
action clashes (`restrict` with CASCADE/SET NULL/SET DEFAULT; `cascade` with RESTRICT/SET NULL/SET
DEFAULT; NO ACTION is checked at the end of the statement, after any cascade, so it never clashes).
(5) Import reads a two-column `ON UPDATE RESTRICT ON DELETE CASCADE` key onto a key pair as a
cascade inclusion, unless a relation reads its table (then foreign, with a note).  The oracle
skips a cascade inclusion's RESTRICT check on delete; the differential compares outcomes only
(statements roll back), and mutation `CASCADE_AS_RESTRICT` makes the delete of a parent with
referring rows an error that the model calls ok.  Fixture `specs.cascade_spec` (a document's
notes go with it); it is also in the lift round trip.  Lean: not transcribed (lean/CLAUDE.md).
Rejected: refusing only the clash and leaving cascade out (the business answer was "delete them
too", and the existing keys already do it, unproved); cascades that chain or touch read tables
(each would need the deleted rows in the relation axioms, a frame the induction step does not
have).

**D80. `changes_only`: the upper bound of a column guard (#56).**
Scarpar runs 7–14: the properties pass could not state "a rider changes only status, …,
updated_at of a delivery assigned to them" (a `custom` goal sees one image, `always_on_update` binds
the server and staff too, `column_immutable` every app role), wrote it as a `custom` over old/new
in three runs and lost a repair round to the refusal each time, and the guard (D78) was left
enforced but unproved.  Decision: a property template `changes_only` (table, role, columns,
optional `when` in the column guard's scope, D78: old row, context values, memberships, negation
allowed); one obligation, the role's `update_assumptions` (policies, constraints on both images,
transitions, column privileges, guard terms) and `T(when(old))` imply `unchanged_except(columns ∪
hierarchy depth)`.  UNKNOWN `when` promises nothing, matching the guard's `is true`.  English: "When
p, an edit of a row of T by role changes only the columns a, b."  Terse: `P changes_only T role: a,
b when p`.  Rejected: `custom` with old/new for one role (every kept column listed by hand, stale
when a column is added, the same reason D78 rejected a transition); an old/new `when` (the guard
cannot read the new row, so the property would promise what no rule enforces).  Lean: the
obligation is `update_assumptions → unchanged`, built from transcribed parts except the guard term
(D78's gap).

**D81. An inclusion may set its first column NULL on delete (#62, amends D79).**
Scarpar: "a delivery's rider is one of its own shop's riders", while deleting a rider unassigns its
deliveries (`deliveries_rider_id_fkey ON DELETE SET NULL`); a restrict or cascade inclusion beside
that key is refused by `check.fk_action_errors` (D79), so the fact could not be enforced.  Decision:
`on_delete set_null` compiles `ON DELETE SET NULL (<first column>)` (the column-list form, PG 15+,
our floor), so the row keeps its second column, its shop; the first column must be nullable
(checker), and the referring column comes first as in every inclusion.  The key's update runs as the
table owner, so no policy and no column guard (`WHEN current_user = role`) applies, while the CHECKs
and the transition triggers do.  Proofs: (1) the induction step gets a third case, the rows a
set_null inclusion nulls (`_nulled`: the same row with the first column NULL), so an invariant the
nulled row breaks is refuted; the restrict guard keeps covering the rows left unchanged; (2) two
soundness obligations (`_set_null_obligations`, inside `cascade_obligations`): the checks and
transitions admit the nulled row (else every such delete fails, which the oracle predicts), and each
role that can delete the referenced row would be admitted to make that update itself (`net_terms`:
policies, constraints, transitions, column privileges, guards), D79's reasoning for updates; (3) the
same limits as cascade (no relation, hierarchy or cardinality rule on the table).  Clashes: set_null
beside RESTRICT, CASCADE or SET DEFAULT.  Import reads `SET NULL (first column)` onto a key pair
when that column is nullable.  Fixture `specs.set_null_spec` (in the lift round trip), mutation
`SET_NULL_BOTH` (plain `SET NULL` nulls the NOT NULL tenant too, so the delete fails).  Rejected:
naming the nulled column (`set_null(c)`): the first column is the referring one in every inclusion
written so far, and the second is the shared scope that must survive.

**D82. The relations pass writes inclusion targets, and the compiler adds the pair's key (#59, amends D60).**
Scarpar runs 10 and 11: the relations pass wrote only access paths, used the fact "a variant is in
its product's shop" as a reason *not* to add `products(id, org_id)`, and the rules pass could not
enforce the fact (it cannot add relations); the run ended `proved` with the fact in the notes.
Even with the relation, the inclusion was refused: a foreign key references a key on exactly the
pair, and scarpar's tables have only their primary key.  The workaround was the skeleton
(`unique (org_id, id)` plus the relations).  Decision: (1) `ROLE_RELATIONS` says that a fact tying
a row to a row of another table needs that table's (key, value) as a relation, and that the fact
holding is no reason to leave it out (example on floors and buildings, outside the corpus); eval
case `sc_good` withholds its only relation, an inclusion target.  (2) When the pair is unique
through a key of its table (D60's `pair_unique`) and the table declares no key on exactly the pair,
the compiler adds `mls_key_<table>_<key>_<value>` (`compile/table.py:implied_keys`): it can fail on
no data and changes no row's fate, so the proofs and the oracle need nothing.  On an owned or an
adopted table alike (the adopted form adds it only when missing); never on an observed table, where
the checker still refuses.  It is a `TableObj.uniques` entry, so migrate adds it in the schema phase
("add unique", lock observed) and drops it after the constraints, which may reference it; import
skips `mls_key_*` and reads a foreign key onto one as an inclusion.  The differential cannot see a
key that changes nothing, so `tests/templates/test_pair_key.py` shows the mutation
`PAIR_KEY_DROPPED` fails the deploy (the foreign key cannot be created).  Rejected: a structured
"I need a relation" request from the rules pass routed back to the relations pass (a second round
trip for what one sentence in the relations prompt covers), and leaving the key to the skeleton
(the importer cannot know it is wanted).

**D83. A cardinality rule may keep a minimum and count only some rows (#61, refines D4, D36).**
Scarpar: "an owner may change or remove their own membership, but a shop always keeps at least one
owner"; both passes said MLS could not state it.  Decision: `CardinalityRule` gets optional `min`
and `where` (`max` optional too, at least one bound, `min ≤ max`), terse `g -> parent [max N]
[min M] [where p]`.  `where` (the row's own columns and constants) decides which rows count, for
both bounds; the max trigger then fires on any update.  Meaning of `min` (the business owner's
choice, 2026-11-23): no transaction that removes or changes a counted row leaves its parent row
with fewer than `M`, unless the parent row is gone by commit; a new parent may start with fewer.
It is checked at commit (a deferred constraint trigger `<name>_min`, AFTER DELETE OR UPDATE),
because the parent foreign key is RESTRICT: an immediate check would make a parent undeletable,
since its rows must go first and the last one could not (the owner chose commit over an
undeletable shop or a cascading parent key, which D79 refuses on scarpar's relation-backed
memberships).  The trigger locks the parent row at commit, so two writers each removing one of the
last two rows cannot both succeed (`test_two_writers_cannot_remove_the_last_rows_together`; the
`CARDINALITY_NO_LOCK` mutation lets both through).  Proofs: a minimum is no invariant of stored rows
(a new parent starts at zero), so `invariant_preserved` refuses a min-only rule and proves only
the maximum of a rule with both; nothing assumes a minimum, so the fragment is unchanged (the
maximum's count encoding, with `counted = group set ∧ T(where)`).  `must_allow` does not see counts
for either bound, as before.  The harness resets its data in one transaction (a reset deleting
children before parents in separate statements is exactly what the rule refuses) and forces the
deferred checks after a delete too.  Fixture `specs.min_count_spec` (min 2 = max 2 on files of
size ≥ 3, so random statements meet the bound), mutations `CARDINALITY_MIN_OFF_BY_ONE` and
`CARDINALITY_WHERE_DROPPED`.  Rejected: a ∀∃ invariant with Skolem witnesses (leaves EPR, and the
owner's flow creates a shop before its owner), a separate rule kind (one construct, one template
family).

*Amended 2026-11-23 (D83, scarpar run 21):* `mls diff` never compared cardinality rules, so a
spec adding the owner minimum diffed as "0 integrity changes … the same rows and changes are
accepted".  The diff now lists the cardinality rules only one version has (`diff.count_diff`,
compared by table, group, parent, bounds and condition, not by name) as integrity changes stated
rather than proved, counts them in the summary and the exit code, and the eval grader counts them
as differences.

**D84. A relation may have no key: a set of one table's rows that meet a condition (#63, extends D61, D70).**
chatbot-ui shares rows by a flag on their parent: `collection_id in (select id from collections
where sharing <> 'private')` on `collection_files`, and the same on `file_items`, `messages` and,
one table further, `files`.  MLS could not state it: a relation needs a key, a membership key must
be a context value or a constant (a column key is a per-row correlated subquery), and `key = value`
was refused, so import kept all four policies opaque.  Decision (the recommended option, accepted
2026-11-23): `Relation.key` and `MemberBody.key` are optional.  A relation without a key is a set,
`T(v) where p` (terse `relation s = t(v) where p`, atom `s(col)`); `v` must be a single-column key of
`T`, so the row axiom `v ∈ S ⇔ ¬null(v) ∧ T(p(row))` stays exact, and a composed relation may start
from one.  Encoding: one fixed key `κ` (`logic/tvl.py:SET_KEY`, `IntVal(0)`; the oracle's
`pg/model.py:SET_KEY`), so the row axioms, hop chains, up-hops, subset axioms and the diff's ties
are a relation's with a constant key and nothing else changes.  Compilation: a set is never a
context value's, so like a constant key (D70) its lookup always goes through a definer helper, here
without an argument, `mls_lookup_<R>()`; a visibility policy `using (p)` would open every row the
condition keeps to every reader.  Its base level is aliased `mls_definer_set` when import inlines
the helper, so the round trip reads a set back even when `p` is `col = constant`, which the lifter
otherwise reads as a constant key (D60).  The lifter reads a keyless `IN`, `= any (array(...))` and
correlated `EXISTS` over a key of the parent as a set, and nested ones as composed from it.  Refused:
a set as an inclusion target (a foreign key references a pair), as hierarchy members and in
`tenant_isolation` (both per key), and in invariants.  Considered: a parent-column atom
(`collections(collection_id).sharing`), more general but a correlated per-row lookup and a new
function per parent column; keying a relation by the flag (`collections(sharing, id)`), which cannot
say `<> 'private'` or NULL.  Template tests: fixture `specs.set_spec` (team_tasks with a nullable
`projects.public`, a set and a set composed through `tasks`), cases `set` (mutation
`SET_HELPER_INVOKER`: the helper reads as the caller, so non-members see no public task) and
`set_condition` (`RELATION_CONDITION_DROPPED`), the lift round trip `set`, the lift shapes
`test_rows_of_a_parent_that_meet_a_condition_are_a_set`.  On chatbot-ui all four policies now
import with no opaque block and the compiled script deploys as Supabase's `postgres`.  Lean: known gap.

**D85. Import reads a volatile helper with defaults and a NULL switch (#64, amends D73).**
basejump guards almost every table with `has_role_on_account(account_id, account_role default
null)`, one `select exists(...)` over `account_user` filtering `(role = arg or arg is null)`,
SECURITY DEFINER, declaring no volatility, called as `has_role_on_account(id) = true` and
`has_role_on_account(account_id, 'owner') = true`; 10 of its 14 policies stayed opaque.  Decision (the
recommended option, accepted 2026-11-23): (1) a VOLATILE one-statement SQL helper is inlined too,
with a note.  Volatility only changes the snapshot: a volatile call sees the changes its statement
made before it, a stable one (and the compiled policy) reads the statement's snapshot, so the
readings differ only for a statement that changes the tables the helper reads and is checked by a
policy calling it, and only in what `before` (today's policies) says, never in what the compiled
spec enforces.  (2) A shorter call takes the defaults (`pg_get_expr(proargdefaults)`, split by
`lift.split_args`).  (3) `lift.fold` folds `<constant> IS [NOT] NULL` and the constant parts of
`and`/`or`, so the switch is `role = 'owner'` or nothing; a relation condition that folds TRUE is
none, one that folds FALSE stays opaque.  (4) `p = true`/`p <> false` is `p` and `p = false` is `not p`
(exact in three values).  (5) The body's parameters written `fn.param` are the parameter
(`adopt._qualified_params`), its own table alias is replaced by the inlined one (`lift._unalias`), and
the import schema's qualifier is stripped.  Considered: requiring `stable` (the user would have to
change the function before the takeover, though the takeover replaces the policies that call it
anyway).  On basejump 4 policies stay partly opaque, each for an expected reason: `is_set()` (PL/pgSQL
with dynamic SQL), the invitation expiry `now() - interval '24 hours'`, and the primary owner's
subquery `user_id <> (select primary_owner_user_id ...)`.  Tests: the helper test (a volatile helper
is now inlined), `test_a_volatile_helper_with_a_defaulted_switch_reads_as_two_relations` (basejump's
shape in its own schema), the fold and inlining shapes in `tests/pg/test_lift.py`.

**D86. An inclusion into a relation with a condition is two deferred constraint triggers (#54,
amends D61 and D75).**  The aural-oss takeover needed "an organization's owner is always one of its
members with role OWNER", `organizations(ownerId, id) ⊆ organization_members(userId, workspaceId)
where role = 'OWNER'`; D61 refused a relation with a condition as an inclusion target because an
inclusion was a foreign key, so the loop wrote the plain inclusion and dropped the role.  Decision
(the recommended option, accepted 2026-11-23): such an inclusion compiles (`compile/fk.py`) to a
constraint trigger `<name>` on the inclusion's table (after insert or update of its columns) and one
`<name>_target` on the relation's table (after update or delete), both DEFERRABLE INITIALLY DEFERRED,
SECURITY DEFINER as mls_internal (which gets select on both tables and update on the target, for the
lock).  Choices: (1) `on_delete restrict` and `deferred` are required, not implied (invariant 4: the
spec says what it means): a trigger can only refuse, and a check that reads the relation's current
rows belongs at commit.  (2) Each check reads the rows as they are when it runs: the referencing side
skips a pair no row holds any more (written and deleted, or changed again, in the transaction); the
target side skips a pair another row still holds with the condition TRUE.  (3) Concurrency under READ
COMMITTED: the referencing side reads the referenced row FOR SHARE, as a foreign key's RI trigger
does.  A writer that changed the row holds its row lock, so the check waits, and the row is
re-evaluated against the committed version.  Without the lock, a demotion whose check ran before the
naming committed, and a naming whose check read the not yet demoted row, both commit; mutation
`INCLUSION_NO_LOCK`, `tests/templates/test_filtered_inclusion.py`.  The target side needs no lock: a
naming that is not yet committed takes its lock at its own check and waits for the demoter.  (4) The
pair stays unique in its table (the D60 requirement, no key added: a key within the pair already
makes it unique), so only one row holds a pair and the target side's "another row still holds it"
is never two transactions' write skew.  (5) The triggers do not validate the rows already there, as
the cardinality triggers do not; `mls preflight` counts them (new or changed function bodies), and
the migration acceptance pairs `filtered_inclusion_base_spec` and back.  (6) Proofs: never assumed,
as for any deferred inclusion (`row_constraints` and `relation_axioms` leave deferred ones out); the
relation is never `backed` in the induction step (D61), so no RESTRICT guard is assumed; refused in
`invariant_preserved`.  The oracle refuses an update or delete of the target row that takes the pair
out of the relation (old condition TRUE, new pair different or condition not TRUE).  (7) Import reads
the referencing trigger back (`lift.inclusion_parts`: trigger, function name and body), lifts the
condition and takes the relation's name from the raise message; the target trigger is part of the
same rule.  Refused: an observed target (no trigger may go on it), cascade and set_null.  Mutations:
`INCLUSION_CONDITION_DROPPED` and `INCLUSION_TARGET_UNCHECKED` (differential, fixture
`specs.filtered_inclusion_spec`), `INCLUSION_NOT_DEFERRED` (reused) and `INCLUSION_NO_LOCK` (dedicated
tests).  Considered: a foreign key onto the unfiltered pair plus a CHECK-like trigger (two objects
for one rule, and the FK's RESTRICT would still be immediate while the condition's is deferred); a
generated column `is_owner` with a partial key (changes the schema of an adopted table).

*Amended 2026-11-23 (the aural-oss rerun):* (8) `mls generate --dsn` checks every spec the loop builds
against the database's own foreign keys and BEFORE UPDATE triggers (`adopt.database_checks`, shared
with `mls check --dsn`), read once; what it finds is repaired like a checker error.  The first rerun
wrote, beside the deferred owner inclusion, a redundant immediate one into the unfiltered
membership relation that closes a cycle with `organization_members.workspaceId -> organizations.id`, a
key the skeleton does not carry, so only `check --dsn` saw it and creating an organization would have
failed.  (9) The diff's integrity part compares committed data (`row_constraints(.., at_commit=True)`):
it had left every deferred inclusion out, so adding the owner rule showed as no integrity change.

**D87. Import reads `<context value> IS [NOT] NULL` as constant (#66).**  supabase-tenant-rbac's "any
signed-in user creates a group" is `with check ((select auth.uid()) is not null)`, refused before
because `is_null` applies only to columns.  The model already takes every context value as set (the
adapter's assumption, in every proof report), so `lift.fold` folds the test as it folds a constant's
(D85), and the import prints a `lint:` note that it relied on the assumption.  Rejected, from the same
issue: taking Supabase's `authenticator` and `supabase_auth_admin` as trusted roles like
`service_role`.  Neither has BYPASSRLS in the image, so they reach rows only through policies; a
trusted role's policies are not imported, and a deploy replaces the whole policy set (D51), so GoTrue
would lose its read of the claims table.  They stay app roles, and requirements cover them.
*Amended 2026-11-25 (D97):* the fold applies to a value that is always set; an `optional` one's test
is kept.

**D88. A constant label in an array column (#65).**  supabase-tenant-rbac keeps a member's roles as
`members.roles text[]`, so "an owner of the group" was not expressible.  Column types `text[]` and
`enum[] <type>` (adopted tables, like enums, D59) and one atom, `{"has": [<column>, <label>]}`, terse
`'owner' = any(roles)`, SQL `'owner' = any(roles)`.  It may appear wherever a column test may
(policies, checks, a relation's `where`, transitions on `old`/`new`); an array column compares with
nothing else, and is otherwise an ordinary column (privileges, column rules).
- *Encoding, exact:* the column's value stays an integer (equal arrays are one value) with two
  uninterpreted functions, `arr.has(v, label)` and `arr.has_null(v)`.  T = not null and has; F = not
  null and not has and not has_null.  So a NULL array, or a NULL element without the label, is
  UNKNOWN (SQL's `= any`), an empty array FALSE, and only states a real array can be in are
  modelled: a counterexample is always realizable.  Only constant labels are tested, so it stays
  quantifier-free.  Rejected: an independent (T, F) pair per label (sound, but it admits states no
  array has, e.g. one label FALSE and another UNKNOWN).
- *Import* reads `'x' = any(col)` and `'x' <> all(col)` (its negation in three values too).
  `col @> array['x']` and `&&` stay opaque with a note: with a NULL element `@>` is FALSE where
  `= any` is UNKNOWN, so they differ under `not` and in a CHECK.
- *Out of scope:* comparing arrays, a label taken from a column or the context, array length, and
  that every element is a known label.  Lean transcribes the atom's truth table.

**D89. An insert lower bound needs every column writable (#67).**  `access_terms` put the column
privileges into the update case (`unwritable_unchanged`) but not the insert case, so a
`must_allow ... insert` proved under a write column rule that left out `user_id` and `group_id`,
while Postgres refuses every such insert (supabase-tenant-rbac, run 4: owners could not add
members).  The oracle already refused it; only the proof was unsound.
- *Rule:* if the role's insert privilege is a column list that misses a column of the table, the
  insert is admitted for no row (`obligations.unwritable_on_insert`), and the obligation's label
  names the columns.  An unlisted column takes its default; the proofs do not model defaults, and
  "every row meeting the condition" includes rows with other values there, so the bound is false.
- *Rejected:* modelling defaults (catalog defaults of adopted tables, `gen_random_uuid()`,
  identity columns): a new term layer for one property template; refusing write column rules
  that omit a column: they are right for update-only roles.
- A guard (`when`) is a trigger on updates and never limits an insert; the loop's repair uses it
  when the requirement speaks of edits only.

**D90. Supabase's service roles are trusted but keep their rules (#68; amends D87).**  The
supabase-tenant-rbac deploy stopped on `alter role supabase_auth_admin nocreaterole`: Supabase
reserves the role and it really has CREATEROLE.  And `authenticator` is a member of `service_role`
(BYPASSRLS), so the proved "authenticator may only read user_claims" was false in Postgres: no
check looked at an app role's memberships (drift did only for `mls_internal`).
- *Rule:* an adapter may declare platform service roles (`Adapter.service_roles`; Supabase:
  `authenticator`, `supabase_auth_admin`).  A spec names them like any role and their rules
  compile, so the API's pre-request hook and the auth hook keep their reads (D87's reason for not
  trusting them stands).  But they can act as a trusted role, so they are trusted:
  `identity.base.bounded_roles` leaves them out of tenant_isolation, write_subset_read,
  column_immutable, monotone_in and least_privilege; the checker refuses custom, changes_only,
  role_separation and a least_privilege allowance naming one; the report's trusted roles name
  them; the deploy creates them if missing and never alters them.
- Every other app role that can become (`pg_has_role(.., 'MEMBER')`, so through other roles too) a
  BYPASSRLS or superuser role is refused: the deploy raises with the membership and the fix
  (`hardening.escalation_check_ddl`, mutation `ROLE_ESCALATION_UNCHECKED`), `check --dsn` reports
  it (`adopt.role_escalation_errors`), drift reports it and CREATEROLE as `hardening`.
- *Rejected:* trusting them like `service_role` (their policies would be dropped, D87);
  refusing them (the takeover could not deploy, and GoTrue's hook would lose its read);
  dropping them from the spec (same).
- `must_allow` about a service role still proves: what the platform needs from its policies is
  a lower bound, and the rules deliver it whatever else the role can do.


**D91. An adopted table's keys keep their names (#69).**  Drift compared constraints and indexes by
name, so a unique key the rbac `members` table had as `members_group_user_uq` was reported missing
under MLS's `members_group_id_user_id_key` after a correct deploy (the import only noted the name).
On an adopted table the keys are the database's: the deploy creates none of them.  Drift now
matches a declared unique or primary key, and its index, against a live one with the same
definition, whatever the name (`drift._own_key_names`); the import's note is gone.  Owned tables
keep the name comparison: there MLS created the key.


**D92. Import fixes from graphile/starter (#71).**  Importing graphile/starter's `app_public` wrote
a spec that did not check.  Opaque blocks are named after the policy (`select_own_using`), and
graphile names policies alike on several tables, so the second table's rule referred to the first
table's block: a clash now prefixes the table (`user_authentications_select_own_using`).  A
column grant naming a column the import leaves out (`citext`, `jsonb`) became a column rule naming
an unknown column: the rule now drops it, and a deploy revokes it (the compiler's `revoke all`
removes column privileges too).  When the grant names no modelled column at all
(`grant insert (email)`), no column rule can say "only that column" (`columns` is non-empty),
and having no rule would grant every column, `is_verified` included: the role's permissive
policies for that command are left out instead, so the spec denies the command.  Stricter, never
weaker; modelling the column (citext) is the real fix.  Two reading fixes came with it: a
nullable column tested only by `IS [NOT] NULL` no longer makes a bare CHECK "pass on NULL" (that
note was wrong for `(user_id IS NULL) <> (email IS NULL)`), and on a `NOT NULL` boolean column
`b IS TRUE` / `b IS FALSE` is `b = true` / `b = false`, which is never UNKNOWN either.


**D93. Identity from a trusted function (#72).**  graphile/starter reads the user in every policy
through `app_public.current_user_id()`, a SECURITY DEFINER function that looks up
`app_private.sessions` by a session id from `jwt.claims.session_id`.  No adapter expressed it, so
the import fell back to `pg_roles` and every user policy was opaque.  A fourth adapter,
`trusted_function`, takes each context value from a zero-argument function, compiled
`(select schema.f())`.  To the proofs it is an ordinary context value (no Lean change); the trust
is in the function, so the source carries the md5 of its body, the import writes it, and drift
reports a changed body, return type or volatility, an app role as owner (hardening), and stops
when the function is gone (the policies call it; the shadow cannot be built).  We did not widen
`session_setting` instead: its assumption is about who can `SET app.*`, a different trust story.
The import takes a zero-argument, non-volatile function returning uuid, integer, bigint or text
called in a policy (bool is left to helper inlining, D73) and, for relation proposals, uses as the
user table the table the function's result refers to when its body is `select col from t ...` and
`t.col` has a foreign key.  The harness creates a stand-in of the same name reading
`mls_harness.<name>`.  Set-returning helpers (`id in (select f())`) are a separate issue (#74).


**D94. Set-returning helpers are read inline too (#74; extends D73).**  graphile/starter's
organization policies are `id in (select current_user_member_organization_ids())`, a SECURITY
DEFINER `language sql` helper returning `setof uuid` whose body is the membership
`select organization_id from organization_memberships where user_id = current_user_id()`.  The
import read only boolean helpers, so these stayed opaque.  A one-statement SQL helper returning a
set of uuid, integer, bigint or text is now read where a policy selects from it: `select f(..)
[as x]` inside parentheses (an `in` subquery or `array(...)`) is replaced by the helper's own
`select`, with the same rules as a boolean helper (the definer alias when its owner bypasses the
tables' policies, the `inlined` md5 assumption, `restore_calls` putting the call back in an
opaque part).  A call anywhere else stays a call.  On graphile/starter the import then has no
opaque block left.


**D95. citext columns (#73).**  graphile/starter keeps `username`, `email` and `slug` as `citext`;
the import left them out, with their unique keys and column grants (D92's stricter fallback).
`citext` is now a column type on adopted tables, compared by `=`, `<>` and `in` with string
constants only.  The folding is where the meaning is: the encoder interns a constant compared
with a citext column lower-cased (`tvl._fold_citext`), so `'Public'` and `'PUBLIC'` are one value
there; the compiler writes the constants as given (Postgres folds); the oracle reads citext
values as `model.CIText`, a `str` equal and hashed ignoring case, so its checks and unique keys
fold as Postgres's do, and the harness draws the spec's constants in three cases.  Only ASCII
constants: citext folds with `lower()` under the database collation, which Python's `lower()`
may not match elsewhere.  Ordering, comparison with columns or context values, and citext keys of
relations are refused for now: each needs collation-aware reasoning or folding of data the
proofs only name.  Mutation `CITEXT_AS_TEXT` (the column compared as `text`) shows the
differential sees case.  Lean: no change; columns are already `Int`-valued with interned
constants, and the fold happens before interning.


**D96. Insert lower bounds count on column defaults (#76; amends D89).**  graphile/starter grants
`insert (email) on user_emails` and lets the database fill the rest: `user_id` from
`current_user_id()`, the flags `false`, the id from `gen_random_uuid()`, the times `now()`.  Under
D89 no insert by such a role was admitted, so the requirement "a user adds an address" could only
be proved by dropping the column limit (run 1 did), widening the insert.  A column of an adopted
table now declares its default (a constant, a context value, or `fresh`, a generated value), and
`obligations.insert_written` says what an insert writes in the columns the role may not name: the
defaults, conjoined into the access layers, into the upper bounds' insert assumptions and into the
lower bound's antecedent (it ranges over the rows the defaults give).  A left-out column with no
declared default is unconstrained: any value for an upper bound and the diff, and for a lower bound
D89's "no row".  We do not assume NULL, since an import may have left an unreadable default out.  `fresh` is "some non-NULL value", so a lower bound speaks for every value
the generator may pick; nothing in a policy should depend on one.  The import reads a default as
the right side of `col = <default>` through the lifter (constants, `now()`, the adapter's context
SQL), the generators by name; drift reports a declared default the database no longer has; the
harness's stand-in tables carry them and the oracle fills a left-out column with its default.
Lean: the insert outcome with defaults is a known gap.


**D97. Optional context values: a caller with no current user (#75; amends SEMANTICS §1 and D87).**
graphile/starter serves signed-in users and signed-out visitors through one role, and a visitor's
`current_user_id()` is NULL.  "A visitor who is not signed in reads no user" could not be stated:
the model took every context value as set, and the properties pass dropped the property while the
rules pass wrote `id = @uid or id <> @uid`, which denies a signed-out caller only through SQL's NULL
rules and which the proofs saw as TRUE.  A context value may now be declared `optional`.  Opt-in, so
every existing spec keeps its meaning.
- *Encoding:* its null flag is a free boolean `ctx.<name>.null` (`Encoder.ctx_null`) where it was
  FALSE; the (T, F) pairs then make every comparison with it UNKNOWN, as for a NULL column.  An opaque
  block reading it takes the flag as an argument too.  `now` is never optional.
- *Checker:* `is_null` of a context value is allowed only for an optional one; the error for any
  other says how to declare it.  `pg_roles` refuses `optional` (`current_user` is always set).
- *Properties:* a lower bound quantifies over the unset case too, so "every signed-in user" is
  `not @uid is null`; an upper bound covers the signed-out caller with no change.  The English is "the
  current user is set / is not set", and the proof report, explain and diff state which values may be
  unset (`english.optional_line`).
- *Defaults (D96):* `default @uid` on an optional value writes NULL for a caller who lacks it
  (`insert_written`: `col = @uid or (@uid is null and col is null)`), so a NOT NULL column refuses that
  insert.
- *Relation visibility:* an unset key reaches no row of the relation's table, so the obligation
  requires the key set.
- *Import:* a `trusted_function` value is declared optional (a function may return NULL: graphile's
  does for a visitor), and the lifter keeps an optional value's `IS [NOT] NULL` (D87's fold stays for
  the others).  Supabase keeps `anon` as its signed-out role and its `auth.uid` is not made optional;
  `session_setting` is left as declared.
- *Diff:* a value optional in only one version is compared for callers who have it (the other version
  says nothing about the rest), with a note.
- *Harness:* a context draws an optional value unset one time in four (the stand-ins return NULL;
  Supabase leaves the claim out).  Fixture `specs.optional_spec` (`function_spec` with both values
  optional and a signed-out policy), mutation `CTX_IS_NULL_FOLDED` (the test compiled as FALSE, D87's
  reading at the compiler).
- *Lean:* `Env.ctxUnset` / `Valuation.ctxNull`, defaulting to set, with `Agrees.ctxNull`; the
  soundness theorems are re-proved.

**D98. Supabase's anon has no context values (#83; amends SEMANTICS §1).**  On the midday takeover,
`mls diff before.mls spec.mls` reported for 20 tables that `anon` "can no longer read some rows that
were allowed before": today's membership policies apply `to public`, and the model gave `anon` a
user id like any caller.  Supabase's anon key carries no claims, so `auth.uid()` is NULL for anon
and those policies admitted nothing; the diff overstated (in the safe direction, but in the approval
artefact).  An adapter now names its anonymous roles (`Adapter.anonymous_roles`; `supabase`:
`anon`), and for them every context value is NULL.
- *Encoding:* `Encoder.role`; `ctx_null` is TRUE for an anonymous role, before D97's optional flag.
  The per-role obligations (tenant isolation, column immutability, changes_only, monotone_in,
  write ⊆ read, custom, must_allow, relation visibility, cascades) and the diff's per-role pairs
  build their encoders with the role.  An encoder without a role (role_separation, the induction
  step, the lint) takes the flag free in a spec that names an anonymous role (amended by #85: a
  FALSE flag there left the real anon state out, so role_separation could prove no overlap that
  anon's `@uid is null` policy had).
- *Harness:* `Harness.context` gives an anonymous role no values, and the adapter sends no claims.
- *Output:* `english.anonymous_line` in the identity lines and the proof report's assumptions.
- *Lean:* no change: `Env.ctxUnset` (D97) already ranges over valuations with every value unset.
- Rejected: declaring the user id optional on Supabase (anon could still be modelled with one, so
  the diff still overstated); a note in the diff only.
- *Amendment (#85, nextbase):* import folded `auth.uid() IS NOT NULL` to TRUE (D87) for every role,
  so `before.mls` let anon insert where Postgres refuses it.  With an anonymous role in the spec the
  test is kept (`lift.never_null`), and the checker accepts `is_null` of a context value there
  (TRUE for anon, FALSE for the others), as for an optional one.

**D99. Import reads Supabase's auth.role() per role (#86).**  nextbase's blog policies apply to
public and read `(auth.uid() = author_id) OR (auth.role() = 'service_role')`; the lifter did not
read `auth.role()`, so four policies were partly opaque.  On Supabase `auth.role()` is the token's
role claim, which PostgREST also takes as the session's role, so in a rule of one role it is that
role.  Import already splits a policy to public (or to several roles) into one rule per role; a
policy that mentions `auth.role()` is now lifted once per role with `Env.role` set, and
`lift.fold` reads `auth.role() = 'x'`, `<>`, `= ANY (ARRAY[..])` and `<> ALL` as TRUE or FALSE
(`_role_test`), folding `not` of a constant too.  Without a role (another adapter, or a lift
outside a policy) the call stays unread.  The note says the reading assumes the token's role claim
is the session's role: a direct connection as `authenticated` with no claims has a NULL
`auth.role()`, which the import does not model.  Import only: the compiler never emits `auth.role()`.

**D100. Context values of an enum type (#89; amends SEMANTICS §1).**  Supabase's documented RBAC
(the Slack-clone example) puts the user's role in a claim, `(auth.jwt() ->> 'user_role')::app_role`,
and compares it with `role_permissions.role`.  A context value could not be an enum, so the
claim could not be stated.  `ContextVar.enum` names its type (terse `TYPE [ENUM]`, as a column).
- *Checker:* `enum_name` answers for a context value too, so `_cmp`'s enum rules (its own labels,
  another reference of the same type) apply unchanged; an undeclared or missing type is an error at
  `identity.context.<n>.enum`; pg_roles' value (a role name) cannot be one.
- *Encoding:* `enum_row_axioms` adds, per encoder, `null ∨ value ∈ labels` (the null flag of that
  encoder: TRUE for an anonymous role, free for an optional value).  A token carrying another string
  makes the cast raise, so no statement succeeds with it; the axiom takes the auth service to write
  labels only, which the identity adapter's assumption (the JWT is verified) already covers.
- *Compiler:* adapters get the SQL type (`identity.base.ctx_type_sql`, the enum quoted); same for the
  trusted_function stand-in and drift's return-type check.  Fixture `specs.role_claim_spec` under
  `IN_DROP_LAST` (the claim compiles inside an IN list).
- *Import:* `JWT_CLAIM` reads an enum cast; such a claim is declared optional (an auth hook writes
  `null` for a user without a role); the lifter reads the cast (`Env.context_enums`).
- *Lean:* known gap, as the column axiom (D59).

**D101. A membership with a constant value; import reads Supabase's authorize() (#90).**  The
Slack clone's delete policies call `authorize('channels.delete')`, Supabase's documented RBAC
helper: plpgsql, SECURITY DEFINER, counting the `role_permissions` rows of the caller's role claim
(D100) with that permission.  The call is a fact about the caller, not the row, and a membership's
value had to be a column.
- *Construct:* `member(R, key, value)` with `value` a constant when `key` is a context value or a
  constant (`check`: `const_value`); an enum key column takes a context value of its enum, an enum
  value column a label.  Nothing new in the encoding (`rel(k, v)` with a constant `v`), the
  compiler (`'x' = any(array(select ...))`, one InitPlan) or the visibility policy (`key = k`).
  Decidability unchanged: a ground atom.  Lean's `Pred.member` already takes any term as value.
- *Mutation:* `MEMBER_CONST_ANY_VALUE` (any permission of the role passes), fixture
  `specs.grants_spec`; a mutation dropping the key filter was tried first and is masked by the
  relation's own visibility policy (`role = @user_role` on `role_permissions`), so it proves
  nothing.
- *Import:* the helper query takes plpgsql bodies, but only the exact counting shape
  (`lift.count_body`: `declare v int; begin select count(*) from .. [into v]; return v > 0; end`)
  as `exists (select 1 from ..)`; `_unalias` requalifies a body's `table.column` to the inlined
  alias; the lifter reads an uncorrelated EXISTS with one context-value filter and one constant
  filter as this membership.  The table assumes the function by md5, as for SQL helpers.


**D102. Bypass paths are asked of every untrusted role; a view whose owner the policies bind is a delegation (#91, #92; amends D54).**
The PostgREST starter kit exposes its tables through views owned by a role `api`; the policies are
written `to api` and tell callers apart by JWT claims, and the callers (`anonymous`, `webuser`, and
`authenticator`, the login role granted both) hold privileges on the views and on four
superuser-owned SECURITY DEFINER functions over `user`.  The spec's only role is `api`.  D54 asked
about the spec's roles only, so the four functions went unreported (status would have said `user`
was proved and unbypassed: a wrong answer), and asking about every role would have reported the
API view as a bypass path, which it is not.
- *Who:* a path's users are every role not trusted with the table anyway (not a superuser,
  BYPASSRLS, a member of the table's owner, `pg_*`, `mls_internal`), through PUBLIC, membership or
  column grants.  Reports name the spec's roles, then the others, or "every other role" when the
  path is granted to PUBLIC (the alternative, listing every role in a cluster, is noise on
  Supabase); a revoke names the direct grantees and the spec's roles.
- *Views:* a non-invoker view is a bypass path only when its owner bypasses the policies (the
  function rule's condition, which D54 already applied to functions).  When its owner is an app
  role, the view is a delegation: its users act as the owner, and the policies bind the owner, so
  nothing is opened and the proofs about the owner hold for them.  What the spec cannot see is
  whom the owner stands for, so import assumes `{"delegate": "view v as owner to r1, r2"}` and the
  proof report states it; drift notes a delegation that is not assumed or has changed, never as
  hardening (no enforcement depends on it).  A bound owner outside the spec reaches nothing the
  spec grants and is not reported.
- *Not done:* the view's own column grants (PostgREST's `select (id, todo)` for `anonymous`) are
  outside the spec, as every object in the `api` schema is.


**D103. Fields of composite columns are columns (#94).**
Neutree stores Kubernetes-style resources: 65 columns on 23 of its 31 tables are composites
(`metadata api.metadata`, `spec api.<kind>_spec`, `status ...`), and 50 of its 93 policies read a
field (`(metadata).workspace`).  Import left every composite out and every such policy opaque.
- *Construct:* a field `c.f` of an adopted table's composite column `c`, declared as a column named
  `c.f` with `composite: <type>` (terse `"c.f" text composite T`).  A catalog name has no dot
  (`CATALOG_IDENT`), so the dot is unambiguous.  For the proofs it is a column: NULL when the
  composite is, unrelated to its sibling fields (a NULL composite and one whose fields are all NULL
  read alike, so nothing is lost).  Decidability unchanged.
- *Where it is refused:* primary and unique keys, inclusions (foreign keys), relations (keys, values,
  conditions: their grants are column lists), hierarchies, cardinality groups and column rules.  A
  privilege is per column, so a column rule naming one field would grant its siblings unseen; a
  role with a column rule on the table gets no grant on the composite, which the proofs already
  model (the field is not in its list).  No default (a field takes its composite's, which MLS does
  not read) and always nullable.
- *Rendering:* `sqltext.col` reads `("c")."f"` (`(old."c")."f"` in triggers), `sqltext.target`
  writes `"c"."f"` (an INSERT column list and an UPDATE SET name a field without parentheses, and
  Postgres builds the row); a generated index on a field is the expression index
  `((("c")."f"))`, named with `_` for the dot.  The harness and drift's shadow create the types from
  the fields the spec declares (`sql.composite_ddl`); `check --dsn` looks each field up in its
  column's live type (`adopt._field_errors`).
- *Mutation:* `FIELD_OTHER` reads another field of the same composite (the fixture's two uuid
  fields, editor and owner); fixture `specs.composite_spec`, also in the lift round trip.
- *Import:* `adopt` reads the fields of every composite column whose type is in the schema
  (`catalog.composite_fields_sql`); a field of a type MLS does not model is left out with a note.  The
  lifter reads `(expr).f` where `expr` is a column (`Parser.postfix`), and says so when it is not.


**D104. Import reads plpgsql helpers of guards and one return (#95, #96).**
Neutree's 87 permission policies call plpgsql SECURITY DEFINER helpers written as guards and one
`return` (`if user_uuid is null then return false; end if; ... return x is true;`).
- *Reading:* `lift.plpgsql_body` folds the guards from the end, `(c) is not true and (rest)` for a
  guard returning false and `(c) is true or (rest)` for one returning true: an IF whose condition is
  UNKNOWN is not taken, and a NULL `return` stays NULL under the connectives, so this is exact.
  Anything else (DECLARE, assignments, other statements, CASE) is None, as before.
- *IS TRUE:* the fragment is three-valued and has no IS TRUE, so the lifter reads `(c) is [not]
  true|false` only where `c` is never UNKNOWN: an IS [NOT] NULL test or another IS TRUE (it is then
  `c` or `not c`), and `fold` decides it when `c` folds to a constant (a context value's `is null`).
  Over a comparison it stays out of the fragment, as before.
- *Neutree's outcome:* no policy becomes readable: every chain ends in a body that selects FROM the
  set-returning `user_role_assignments()`, a UNION over groups with `unnest` and lateral joins.  The
  note on such a call now quotes the part of the inlined body the lifter could not read
  (`Env.unread_bodies`, set while the text is read again with its calls as written), instead of
  saying that only one-statement SQL helpers are read (#96, which also names a composite field and a
  whole composite column in the notes on what was not read).


**D105. A bool holds true, false or NULL in the proofs (#99).**
The encoder writes a bool as the integer 1 or 0 (`tvl.Encoder.term`) and nothing kept a bool column
or context value there, so a solver model could hold 2, neither true nor false: `is_public = true
or is_public = false` was refuted for a NOT NULL column, and the scenario printed the 2 as `True`.
`obligations.bool_row_axioms` asserts the domain for every row an obligation reads and every bool
context value, in `Obligation.finish` (so the diff too) and the lint, as `enum_row_axioms` does for
enums, and is constrained only where every encoder's spec declares the column bool.  A sort of its
own for bools was the alternative; it would touch every comparison and the shared constant table
for a value set of two.  Lean: a known gap, as for the enum axiom.

**D106. Whether a session has a context value is declared per role in the spec (#98; amends D98).**
MLS is for generic Postgres, which has no anonymous role: which role serves a request without a
user's token is the API's configuration (PostgREST's `db-anon-role` has no default; Supabase sets
`anon`, neutree `anonymous`).  D98 tied the fact to a role name in one adapter
(`Adapter.anonymous_roles`), so the same database proved or refuted "a signed-out caller reads only
public notes" according to what its role was called and which adapter read the claims.
- *Construct:* `ContextVar.unset_for` (never set in those roles' sessions) and `optional_for` (may
  be unset there); `optional` stays, the same for every role.  `ContextVar.availability(role)` is
  `set` / `optional` / `unset`, and for no one role `optional` when any role may lack it (#85's
  role-less formula).  Two lists, not one per-role map: each fact is stated and printed as itself.
  Terse `optional [for r, ..]`, `unset for r, ..`.
- *Encoding:* `Encoder.ctx_null` reads the availability (TRUE / free / FALSE).  Insert defaults,
  the harness (`Harness.context`), scenarios (an unset value shows `not set`) and the checker's
  `is_null` rule read it too.
- *Diff:* a value optional for the role in one version only is compared for the callers the other
  version has in mind (`common_ctx_nulls`: FALSE against `set`, TRUE against `unset`; #75's rule,
  generalized).  Never set in one version and always set in the other keeps each version's own
  flag (they are constants, so nothing contradicts): each version is read for the callers it
  describes, and `_callers_differ` turns off the shortcut for textually equal policies.
- *Supabase:* `Adapter.anonymous_roles` and `anonymous_note` are gone.  What stays is
  `Adapter.unstated_availability(roles, cv)`: Supabase reports `anon` for `auth.uid` and every claim
  the anon key does not carry (`ANON_KEY_CLAIMS`).  The checker refuses those (no default is taken
  from a role's name, so a spec written for D98 fails loudly once, with the line to add), and import
  declares `unset for anon` with a note naming the assumption and how to move it.
- *Output:* `english.optional_line` states every declaration; an `unset_for` one as an assumption
  the database does not record.
- *Lean:* `Env.ctxUnset` is already a function of the value: the encoder gives it per obligation,
  so nothing to transcribe.

**D107. A relation may read fields of composite columns (#97; amends D103).**
neutree keeps its role assignments in a composite column (`spec.user_id`, `spec.role`,
`spec.workspace`), so D103's refusal of fields in relations left its RBAC unwritable even by hand.
- *Privileges:* a column grant covers the whole composite column, every sibling field.  A caller's
  subquery over fields would need it, and a visibility policy would then show the siblings too, so a
  relation that reads a field (key, value or condition, at any level: `recursion.field_relations`)
  is always routed through its lookup helper (D67), which reads without the caller's privileges and
  needs neither.  The alternative, granting the composite column and saying so, would widen what
  the relation's readers see beyond the relation.  `plan.soundness_errors` no longer asks a routed
  use for column privileges (it never needed them).
- *Keys:* the pair must still be unique (D60).  Postgres keys a field only by a unique index on its
  expression, so a `unique` key may name fields (a primary key still may not): `table_ddl` emits
  `create unique index <table>_<c_f..>_key on t ((("c")."f"), ...)` for it (the harness, drift's
  shadow); import reads a predicate-free unique index backing no constraint whose elements are
  fields or columns (`adopt.index_column`), with a note; drift matches it to the live index by
  definition, under the live name, as it matches adopted keys (#69).
- *Refused:* a relation over fields as an inclusion's target (a foreign key references columns) and
  as a hierarchy's members (its helpers read columns).
- *Mutation:* `FIELD_OTHER` now picks a sibling of the same type (another type made the SQL fail,
  not the behaviour); the fixture `specs.field_relation_spec` reads the fields only in the helper,
  so the mutation is caught there.
- *Lean:* no change to the encoding (a field is a column).

**D108. A hop column may be nullable (#101, gap 1; amends D56).**

- *Context:* D56 required every hop's key and value NOT NULL ("a NULL breaks the chain the compiled
  subquery follows").  A field of a composite column is NULL whenever its column is, so it can
  never be declared NOT NULL (D103), and no composed relation could go through a table that keeps
  its keys in composites: neutree's role assignments (`(spec).user_id`, `(metadata).name`,
  `(spec).role`) could not be chained to roles at all, by hand or by import.
- *Decision:* a hop's key and value may be nullable.  A row with NULL in either is no step of the
  chain, which is what the compiled subquery already does: `key = any(array(..))` never matches a
  NULL key, and a NULL in the previous level's values matches no key.  At the last level a NULL in
  the array turns a FALSE membership into UNKNOWN, which changes nothing where a membership may
  stand (a policy admits only TRUE and refuses a negated membership; a column guard reads
  `IS TRUE`), as for a base relation's nullable value (D71).  So the compiler is unchanged.
- *Encoding:* `hop_row_axioms` asserts a row's step only when both columns are set, and for a row
  whose key is NULL asserts `¬hop.T.v(row.v)`: the value is a key of the table, so no other row
  carries it and nothing in the chain reaches through it.  Without that, the row's arbitrary key
  value could join any chain, and a policy reading the chain through its own row
  (`in_project(@uid, id)` on `projects`) would admit a project with no team (the test
  `test_a_hop_row_with_a_null_key_is_no_step_in_the_proofs` is refuted without it).  A row whose
  value is NULL asserts nothing (an over-approximation: the encoding never needed every value to
  have a row).  `up_row_axioms` adds the chain's pair only for a row with both columns set; the
  upward encoding was already one-way, so this is precision, not soundness.
- *Oracle:* `Database.facts` skips hop rows with NULL in either column (it would have matched a
  NULL key against a NULL value).
- *Tests:* fixture `specs.nullable_hop_spec` (the composed fixture with `projects.team_id` and
  `tasks.project_id` nullable) in the differential and import round trip, mutation
  `HOP_NULL_KEY_MATCHES` (a hop's subquery also takes rows with a NULL key); proof tests for lookup
  and upward hops in `tests/spec/test_check.py`.
- *Lean:* the NULL guards are a known gap (`lean/CLAUDE.md`).

**D109. A hop may keep only some of its rows (#101, gap 2; amends D56).**

- *Context:* only a base relation could have a condition (D61).  Neutree's team arm needs conditions on
  intermediate tables (the team is active; the assignment is to a `Team` subject, global, not
  deleted), and its direct arm a condition on the roles table (the role holds the permission), so
  neither could be written as a chain.
- *Decision:* a hop takes an optional `where`, a predicate on its own table's columns and constants
  (the scope of a base relation's condition).  A row is a step when its key and value are set and
  the condition is TRUE.  Terse: the `where` follows the hop it belongs to.
- *Encoding:* the hop's existence symbol is named after its condition (`hop.T.v#<hash>`,
  `chain.cond_tag`), so two chains through one table with different conditions never share it, and
  a hop with none keeps D56's name; the key function `hop.T.v.k` is shared (a row's key does not
  depend on the condition).  The row axiom is exact: the value is a key, so `exists#c(row.v)` holds
  iff the row's key is set and `T(c(row))`.  For an upward hop `T(c(row))` joins the antecedent; the
  upward name (`up_name`) includes each hop's condition.  No subset axiom relates a hop with a
  condition to its unconditioned twin (D62's analogue); it would only add precision.
- *Compile:* the level's subquery conjoins the condition (unqualified columns resolve to the
  hop's table, the innermost FROM), the lookup helper's body too, the hop's visibility policy is its
  own (`key = any(prev) and cond`), and the grant adds the condition's columns (`chain.read_columns`).
  The visibility obligation asks only the rows the condition keeps to be visible.
- *Import:* in a nested level's WHERE, the conditions beside the `key = any(array(..))` step are the
  hop's `where`, read like a base relation's (`Lifter.condition`).
- *Tests:* fixture `specs.hop_condition_spec` (the composed fixture with `projects.archived` and the
  chains through live projects) in the differential and import round trip, mutation
  `HOP_CONDITION_DROPPED` (the subquery, the helper and the hop visibility policy ignore it); a proof
  test that a project read through the chain on its own row is live, refuted when the row axiom
  leaves the condition out.
- *Lean:* known gap, with D108's.


**D110. A membership may ask only whether the key has some value (#101, gap 6).**

- *Context:* neutree's direct arm grants a read when the user holds any global role assignment whose
  role has the permission: the role is not a column of the row, so no `R(@uid, col)` says it, and a
  constant value (D101) names one role, not any.
- *Decision:* `member` without a value, terse `R(k, _)`: the key has at least one value in `R`.  A
  fact of the caller (the key a context value or a constant, refused on a column or an old/new
  image), never in an invariant (an insert into the relation's tables changes it).  It is TRUE or
  FALSE, never UNKNOWN.  The relation's last value column must be NOT NULL: the compiled test
  counts values, and a NULL would count where the model has no pair.
- *Encoding:* a free witness `some.R(k)` (`tvl.some_fun`) and the fact `R(k, some.R(k))`.  Sound in
  both directions (any value the solver picks is a witness), quantifier-free.  To stay precise
  `obligations.some_axioms` adds, per obligation, `R(k', v) ∧ k' = k → R(k, w)` for every chain fact
  the obligation encodes, and `R(k, row.value) → R(k, w)` for every stored row of the chain's last
  table: without them a `must_allow` whose antecedent names one value, or a row of the relation's
  own table, was refuted by a witness the solver chose elsewhere.
- *Compile:* `cardinality(array(<the membership's subquery>)) > 0`; routed (D66/D67),
  `cardinality((select mls_lookup_R(k))::t[]) > 0`.  Import reads both (Postgres deparses the
  helper call without the cast there).  The harness draws, for a spec with such an atom, a caller
  who is in no row 30% of the time, since every pooled user soon holds some value.
- *Tests:* fixture `specs.some_spec` (a team lead reads every comment, a user with any project every
  project, the second through a helper) in the differential and the import round trip; mutation
  `SOME_ALWAYS_TRUE` (`>= 0`); proof tests that each instance of `some_axioms` is load-bearing and
  that the example's comment isolation is refuted.
- *Lean:* known gap.

**D111. A chain may have up to six hops (#101, gap 4; amends D56).**

- *Context:* D56 bounded a composed relation at three hops to keep the compiled nesting and the
  solver's unrolling finite.  Neutree's team arm needs four (the team, the assignment by subject, a
  self-hop through the assignment's unique name to its role, the role), and the checker refused it.
- *Decision:* the bound is six (`model.MAX_HOPS`).  Any declared constant keeps invariant 6: each
  hop is a function symbol with one row axiom per stored row the obligation reads, so the encoding
  grows linearly with the chain and adds no quantifier.  Six leaves room past neutree's four without
  making the nesting unbounded.
- *Measured:* a five-hop chain (`specs.long_chain_spec`: flags under reactions under replies under
  comments under tasks of a team's projects) proves in well under a second, and at 1M rows in every
  table each of the five nested levels is an index condition on PG 17 (`test_explain`), as at two.
- *Import:* a hop visibility policy `mls_rel_<R>_h<i>` names a prefix of R that a shorter relation
  may be itself (in_task is the first two hops of in_reaction).  Import used to name the prefix after
  whichever policy came first, so the longer chain was renamed `in_reaction_2` and drift found its
  policies missing.  The relation whose deepest hop policy is at level i now claims the prefix first
  (`adopt.import_schema`).  The bug was there at three hops too, whenever two chains shared a prefix.
- *Tests:* the fixture in the differential (mutation `HOP_VISIBILITY_DROPPED`), the import round trip,
  and the EXPLAIN check at scale; the checker's refusal now at seven hops.

**D112. A chain may go up a hierarchy (#101, gaps 3 and 5; amends D56, D5).**

- *Context:* neutree assigns roles to org units, and an assignment applies to the members of the
  unit and of every unit below it.  `in_group` reaches the other way (from the caller's groups down
  to a column of the row) and ends there; neither direction could continue into assignments.
- *Decision:* a composed relation may take `up: H` (terse `base . up H`, before the hops): its base
  level is the base relation's groups and every group above them in `H`.  The base relation has a
  key and its value `H`'s id type; the chain may have no hops (`group_member . up org`, the plain
  upward membership).  Always routed through the lookup helper, whose base level is a recursive
  query up the parent column (no policy of the caller's could follow it).  Import declares no
  hierarchy, so such a policy stays opaque, with a note.
- *Encoding:* the level is a symbol `up.<base^H>` (named by definition, as D69's), with `∀k,g:
  base(k, g) → up(k, g)` and, per stored row x of `H`'s table an obligation reads, `∀k: up(k, x.id) ∧
  x.parent set → up(k, x.parent)`; both EPR.  The converse is a witness at each ground application:
  `up(k, a) → base(k, w) ∧ a is w or an ancestor of w` (the parent functions, unrolled to the depth),
  never under a quantifier (`chain_fact(.., bound=True)` from `up_row_axioms`), so no function of a
  bound variable appears.  `monotone_in` orders the two copies as for D69.  A witness instance set
  (any candidate group below `a` puts `(k, a)` in) was tried and removed: no property needed it.
- *Also (D110):* the some-value instances draw candidates from every encoder of an obligation, so
  a two-copy obligation (monotonicity) tries the other copy's witness; without it the fixture's
  monotonicity was refuted spuriously through `reads_reports(@uid, _)`.
- *Tests:* fixture `specs.up_hierarchy_spec` (notices read below their group, a report grant
  inherited downwards) proves whole; mutation `UP_STEP_DROPPED` (the helper reads only the user's
  own groups); each axiom family has a property that fails without it (`test_check.py`: own-groups
  isolation refuted, a user in no group reads no notice, a stored group's parent, the fixture's P2
  and P8); `test_lift.py` pins the opaque note.
- *Lean:* known gap.

**D113. A policy may negate a membership that reads no column of the row (#101; amends the
fragment's negation rule).**

- *Context:* neutree's team arm grants a team's roles to its members unless the caller is a service
  account (`NOT is_service_account(uid)`).  The fragment refused every negated membership in a
  policy, because `not (col = any(array(..)))` over the row's column is an anti-join no index drives.
- *Decision:* a membership whose value is `_` (D110) or a constant, keyed by a context value or a
  constant as every policy membership is, may be negated: it reads no column of the row, so it is
  one test of the caller per statement (an uncorrelated InitPlan), never an anti-join.  A negated
  membership of a column stays refused.  A negated constant needs the relation's last value column
  NOT NULL: `'c' = any(array[NULL])` is UNKNOWN, so the negation would hide a row the model shows
  (`_` already requires it, D110).  `in_group` keeps its refusal (its value is always a column).
- *Encoding:* unchanged.  For `_`, D110's free witness over-approximates in both polarities (every
  database is one choice of witness), and its instances already tie it to every pair the obligation
  reads, so `not R(k, _)` gets no spurious counterexample from a pair the obligation names.
- *Harness:* the key columns of a policy's caller-only memberships draw from half the user pool, so
  that some callers have no pair (every pooled user was soon suspended, and dropping the `not` went
  unnoticed), and the text constants they test are drawn as values.
- *Tests:* fixture `specs.negated_member_spec` (comments hidden from suspended or restricted users,
  and a negated constant through a helper on the relation's own table), mutation
  `MEMBER_NEGATION_DROPPED`; the checker refuses a column value and a nullable constant's value
  column; import reads the negations back.  While writing it, the solver refuted "a user restricted
  from tasks reads none": the chains' hop visibility policies show tasks to members anyway.

**D114. A hop may step to each element of an array (#101; amends D56).**

- *Context:* neutree's service accounts take their roles from `team_application_permissions.roles`
  (`text[]`) of their team.  A hop read one column value per row, so a role name inside an array
  could not be followed to the `roles` row it names.
- *Decision:* a hop may carry `elements: true` (terse `T(k, c[])`) when its value is a `text[]`
  column: the step goes to each non-NULL element of the row's array.  Its pair need not be unique.
  `text[]` only for now (`enum[]` would need an element type through `comparable`, which refuses
  enums).  A chain may end at one (a relation of text values); `R(k, _)` and a negated constant
  cannot end at one, as a NULL element would count as a value or make `'x' = any(..)` UNKNOWN.
- *Encoding:* the hop is never a lookup (`chain.is_lookup`), so the chain up to it is an upward
  hop's symbol (D69), named with `[]`, and a stored row x adds `∀k,e: prefix(k, x.key) ∧ held ∧
  arr.has(x.c, e) → up(k, e)` (D88's element predicate; `e` only a predicate argument, so EPR).
  One way, as D69: sound, a scenario may hold a pair no row produces.
- *Compile:* the level selects `unnest(c)`; `unnest` of NULL is no row and a NULL element is a NULL
  value that `= any` never matches.  The next level, the hop visibility policies and the helper
  body read it unchanged.  Mutation `ELEMENTS_FIRST_ONLY` (`c[1]`).
- *Import:* the lifter reads `select unnest(c)` at a nested level as the element hop (`[]` kept on
  the value until `lift.hop_json`).  The round trip found an existing import bug.  A hop policy
  of a chain with no relation for its prefix (team_role's `roles` hop reads member_of . team_grants)
  was lifted, and its prefix proposed as a relation `team_role_2`.  The compiler then named the
  shared `team_grants` hop policy after that prefix, so the live one was not recognized and came
  back as a rule.  It happened to any two-hop chain without a one-hop sibling.  Import now drops
  the chains no kept rule reads, and repeats the recognition until it settles.
- *Harness:* a chained column after an element hop draws from the elements (none of a NULL array).
- *Tests:* fixture `specs.element_hop_spec` (reports of roles a team's active grant names) in the
  differential, mutation and import round trip; `test_composed.py` ties the element axiom to a
  stored row (refuted without it, and with the whole array as one value); the checker's refusals.
- *Lean:* known gap.


**D115. A union of membership subqueries is the or of its arms (#100; extends D46, D94).**

- *Context:* neutree's permission check goes through a set-returning helper whose body is a
  `UNION ALL` of four subject paths.  The lifter refused `UNION` in any subquery, so a helper whose
  every arm is a membership it reads stayed opaque.  Measured on neutree first: splitting alone
  leaves all 145 blocks opaque there (a definer plpgsql caller read whole or not at all, arms built
  from CTEs, `unnest` in FROM and `ROW(..)` rows, and a first arm whose join is not on a unique
  pair).  The value is generic: hand-written policies and helpers that union two lookups.
- *Decision:* the parser reads `A UNION [ALL] B ...` as a subquery (`Select.union` holds every arm).
  The lifter reads it only as the whole subquery of `col in (..)`, `col = any (array(..))` or
  `exists (..)`: `x ∈ A ∪ B` iff `x ∈ A ∨ x ∈ B`, and an EXISTS over a union holds iff one arm has a
  row, in three values too (an IN over a union is UNKNOWN exactly when the or of its arms is).  Each
  arm is read as its own membership, with the caller-read check per arm.  One unreadable arm keeps
  the whole union one opaque block: an opaque block is text of the policy's own, and an arm alone is
  not.  A union anywhere else (a nested level of a chain, a context value's InitPlan, NOT IN) is
  refused, so no arm is lost silently.  `INTERSECT` and `EXCEPT` stay refused.
- *Import:* a set-returning helper (D94) whose body is a union is inlined as before; each arm's FROM
  gets the definer alias, including an arm with no WHERE.
- *Tests:* `tests/pg/test_lift.py` (the three shapes as PG 16 deparses them, an unreadable arm,
  INTERSECT/EXCEPT, a union helper inlined); `tests/templates/test_adopt.py` imports a union
  helper and an EXISTS over a union on PG 15–18 and checks the import against the catalog.
- *Not done:* a set-returning helper of rows used as a FROM item (`exists (select 1 from f(x) r
  where ..)`, neutree's shape) and arms from CTEs; neutree stays opaque as measured.


**D116. Generated names are bounded to 63 bytes (#102).**

- *Context:* Logto's table names run to 46 characters.  The compiler built names by concatenation
  (`mls_incl_<table>_<name>_target`, `mls_rel_<relation>_h<i>_<role>_<n>`, ...) and Postgres cuts an
  identifier at 63 bytes, so an inclusion's two functions became one name and the deploy failed
  (`DuplicateFunction`); on a 46-character table no rule name could fit.  First filed as a wrong
  answer: a migration's `create or replace` of both functions would let one body replace the other.
  Checked: both cannot exist without a deploy that fails first, and a migration adding them fails
  the same way, so every path stops loudly (class C).
- *Decision:* `sqltext.pg_name` bounds every name the compiler generates: unchanged up to 63 bytes,
  else the first 54 bytes, `_` and 8 hex digits of the whole name's sha1.  Deterministic, so the
  compiler, drift and migrate agree; a rule's own name (at most 63, checked) is never changed.
- *Import:* the lifter compares a trigger's function with the bounded name it recomputes, so a
  transition or inclusion on a long table still reads back; an inclusion's target trigger is
  recognized by its shape and MLS's prefix (a bounded name cannot be split back).  A long
  implicit-relation policy or column-guard trigger name, once hashed, no longer names its relation
  or rule, so import reads such a policy as the rule it is, not as the compiler's.
- *Tests:* `tests/compile/test_names.py` (every fixture with its tables and relations renamed to 60
  characters: every created name fits and stays distinct); `test_filtered_inclusion.py` deploys,
  drifts and migrates an inclusion on a 60-character table, which failed before.


**D117. Import narrows a policy to the commands its role can run (#103).**

- *Context:* Logto's `tenants` policy is `for all`, and the tenant role holds only `select` on four
  columns.  MLS derives a role's privileges from its policies, so the imported `all` policy granted
  insert, update and delete: `before.mls`, its proofs and the diff described a database that lets a
  tenant rewrite or delete its tenant row, which today's refuses.  A wrong answer (class A).  Import
  already dropped a grant with no permissive policy; this is the converse.
- *Decision:* the catalog read records, per table, the commands each role can run
  (`has_any_column_privilege` for select, insert and update, `has_table_privilege` for delete: its own
  grants, inherited roles' and PUBLIC's).  After the policies are read, a permissive policy keeps only
  those commands: one left is that command's policy, several are one rule per command (named with the
  command), none is no rule; each with a note.  A restrictive policy grants nothing and is kept.  A
  split policy's predicates follow Postgres: select and delete read USING, insert WITH CHECK (USING
  when it has none), update both.
- *Tests:* `test_adopt.py` (a `for all` policy with select only, with select and insert, with
  nothing, and with select through an inherited role); the import fixtures that created policies
  without grants now grant what their policies need (those policies allowed nothing before).


**D118. A column equal to a scalar membership subquery is a membership in a policy (#104).**

- *Context:* all 76 opaque blocks of Logto's first import are its tenant restriction, `tenant_id =
  (select id from tenants where db_user = current_user)`.  The lifter read `in (..)` and `= any
  (array(..))`, not `=` with a subquery.
- *Decision:* `col = (select v from R where k = <key>)` is read as the membership `R(k, v)` when `k`
  alone is unique in R (one level: a chain could return several rows), in a policy, outside a NOT.
  The subquery then has at most one row and differs from the membership only with none: NULL, so
  UNKNOWN, where the membership is FALSE.  A policy passes a row only on TRUE and the connectives
  above it are `and` and `or`, so the set of rows passed is the same.  Under a NOT, or in a CHECK
  (which passes on UNKNOWN), they differ, and on a key that is not unique Postgres raises an error
  on two rows where the membership passes: those stay opaque, with the reason.  The imported
  predicate is FALSE where Postgres's is UNKNOWN; only the rows a policy passes are claimed equal.
- *Also:* a varchar column cast to text inside a subquery (`(t.c)::text = CURRENT_USER`) is the
  column, as it already was outside one; not a citext column (the cast makes it case-sensitive).
- *Tests:* `tests/pg/test_lift.py` (Logto's deparse lifts; under NOT, in a CHECK, on a key that is not
  unique it does not).


**D119. A VARIADIC argument is the array it passes (#105).**

- *Context:* six of Logto's CHECKs call `check_application_type(application_id, VARIADIC
  ARRAY[..])`, and the parser stopped at `VARIADIC`.
- *Decision:* the parser reads `VARIADIC <expr>` as a call's last argument, and the helper inliner
  drops the keyword: `VARIADIC ARRAY[..]` passes the array as the variadic parameter itself.
  Logto's helper body then reads another table through a scalar subquery, which a CHECK cannot
  hold, so those CHECKs stay listed, now with that reason; by hand each is an inclusion into a
  filtered relation (stricter: same tenant, and it follows the referenced row).


**D120. Preflight names an object the deploy would collide with (#107).**

- *Context:* on Logto, an inclusion named like the CHECK it replaces failed the deploy: its constraint
  trigger shares the table's constraint names.  Preflight said OK.
- *Decision:* preflight's errors include every function and trigger the deploy (with `--old`, the
  migration) creates whose name the database already holds: a function of the same signature, a
  trigger of the same name on the table, or, for a constraint trigger, a constraint of that name.
  The fix names both ways out (drop the object the rule replaces, or rename the rule).
- *Tests:* `test_filtered_inclusion.py` (a CHECK and a function of the inclusion's names).


**D121. A relation's pair stays unique (#114, declined).**

- *Context:* takeover draw 2 (tokenqube) reads a pattern the user owns through `user_owned_themes`,
  which is unique on `(user_id, theme_id)`; two owned themes can share a pattern, so
  `(user_id, pattern_id)` is not unique, and a unique constraint would be wrong for the data.
- *Decision:* declined.  The pair's uniqueness is what makes a filtered relation's row axiom an iff
  (D61), and a hop or an inclusion target needs it anyway.  Relaxing it for unfiltered base
  relations alone would give the language two kinds of base relation, for one policy in one
  project.  The policy stays an opaque block, and the draw's share counts it as not expressible;
  if later draws bring the shape again, the decision is revisited with their counts.


**D122. Uuids are ordered (#113).**

- *Context:* takeover draw 2 (tokenqube) stores each pair of users once with `CHECK (user1_id <
  user2_id)` on `dm_rooms`.  Comparing two columns of a row was already allowed outside policies;
  what refused it was uuid's place among the equality-only types, because a uuid constant was
  interned (`1000 + n`, in the order the encoder met it), which says nothing about the order.
- *Decision:* uuid is an ordered type.  A uuid constant in its canonical form (lower case,
  hyphenated) is encoded as its 128-bit value plus 2^64, past every interned text id; Postgres
  orders uuids by their bytes, which is the order of those values, so every database state is a
  model of the encoding and `<`, `<=`, `>`, `>=` are exact.  A text constant that only looks like a
  uuid in another case keeps an interned id (as text it is another value).  Policies keep their
  `column op (context | constant)` rule: no takeover has needed two columns there, and the index
  rule (one condition per atom) is stated for that shape.
- *Tests:* `test_tvl.py` (the order holds whatever order the constants are met in), `test_lift.py`
  (the check lifts), the template fixture `uuid_order_spec` (Postgres 15–18, mutation `CHECK_NAIVE`).


**D123. The length of a text value (#112).**

- *Context:* takeover draw 2 (tokenqube) bounds two message columns with `CHECK (char_length(content)
  <= 500)`; length limits on user text are common in the drawn projects' schemas.  Predicates
  called no functions.
- *Decision:* a term `{"char_length": t}`, `t` a text column term (`col`, or `old`/`new` in a
  transition: a nested term, so that rewriting a predicate onto a trigger's old or new row reaches
  it), an int; NULL when `t` is NULL.  Encoded as an uninterpreted function `text.length` of the
  value with `len(v) ≥ 0` per use and `len(c) = |c|` for every text constant the encoder interns
  (from the first use on, and for the constants met before it), so obligations stay QF-UFLIA (or
  EPR + UF where they already quantify).  Missing a constant's axiom only weakens the encoding
  (fewer proofs), never a proof.  In a policy it stands on the left of a comparison, as a column
  does; no index condition is claimed for it.  Postgres's `length` of text is the same function,
  which import reads as it.  Other string functions (`trim`, `lower`, `position`) stay outside the
  fragment: each would need its own axioms tying it to `len` and to equality.
- *Harness:* texts one short of, at and one past every length a rule compares with
  (`harness.length_constants`), so that an off-by-one shows; the mutation `LENGTH_NULL_ZERO`
  (`coalesce(char_length(c), 0)`) makes a NULL text pass a length check.
- *Tests:* `test_tvl.py` (the oracle agrees; lengths are never negative; a constant has its length),
  `test_check.py`, `test_lift.py`, `test_properties.py` (an invariant, and a counterexample that
  states the length), the template fixture `length_spec` (Postgres 15–18).  Lean: a known gap.


**D124. Date and time columns (#116).**

- *Context:* takeover draw 4 (a salon booking app) orders opening hours with `CHECK (close_time >
  open_time)` on `time` columns and absences with `CHECK (end_date >= start_date)` on `date` columns.
  MLS modelled neither type, so import left the columns out of the spec and the CHECKs unexpressed.
- *Decision:* `date` and `time` (without time zone) are ordered types, encoded as integers as
  `timestamp` is: Postgres orders each by its value, which an integer encoding of that value keeps.
  Each compares only with its own type, and neither has constants (as `timestamp`, whose constants
  wait on a decision about time zones); `now` stays a timestamp, so `now_between` bounds are still
  timestamp columns.  `time with time zone` stays unmodelled (Postgres orders it by its UTC instant,
  not its wall-clock value).
- *Tests:* `test_check.py`, `test_lift.py`, the template fixture `date_time_spec` (Postgres 15–18,
  mutation `CHECK_NAIVE`, a NULL date).


**D125. A relation filtered to one value of a key column (#115).**

- *Context:* takeover draw 4 (a salon booking app) keeps roles in `user_roles`, unique on
  `(profile_id, salon_id, role_name)`; a user may hold several roles in one salon.  38 of its 76
  policies check a role in a salon.  `user_roles(profile_id, salon_id) where role_name = 'admin'`
  was refused because the pair is not unique in the table.  This is the role-per-scope table most
  RBAC schemas use, and narrower than what D121 declined (a pair with no key in it, unfiltered).
- *Decision:* a filtered relation's pair counts as unique when a key of the table lies within the
  pair plus the columns its condition fixes to a constant (`model.fixed_columns`: conjuncts `c =
  const` at the top of the condition).  The per-row iff of D61 would be unsound here: a manager row
  with the admin's pair would deny the admin's fact, and every obligation over such data would hold
  vacuously.  So the row axiom is the iff only for a row whose fixed columns have their constants
  (the key makes it the fact's one witness), and `T(cond(row)) → rel(k, v)` for every row.  A
  multi-role check is the `or` of per-role relations; "any role" the `or` over the labels.  An
  inclusion into such a relation stays refused (a foreign key needs a key within the pair).
  D121 stands.
- *Tests:* `test_properties.py` (two roles in one salon are consistent; the admin's row alone makes
  the fact), the template fixture `role_keyed_spec` (Postgres 15–18, mutation
  `RELATION_CONDITION_DROPPED`, users drawn with both roles in a salon).


**D126. The date of a timestamp stays outside the fragment (#118, declined).**

- *Context:* takeover draw 8 (a finance app) checks `data_limite >= (created_at)::date`, a date
  column against a timestamp cast to a date.
- *Decision:* declined.  The cast is a monotone function from timestamps to dates that depends on
  the session's time zone; encoding it needs its own axioms (monotonicity, instantiated per pair of
  uses) and a stated time zone, for one CHECK in one project.  The CHECK stays unexpressed and the
  draw's share counts it; if later draws bring the shape again, the decision is revisited with
  their counts.


**D127. Regular expressions stay outside the fragment (#119, declined).**

- *Context:* takeover draw 8 validates an email and a phone number with CHECKs that call SQL
  functions matching regular expressions (`~`, `~*`).
- *Decision:* declined.  Matching a regular expression is a string-theory question outside the
  quantifier-free fragment the proofs stay in (linear integer arithmetic, uninterpreted functions);
  admitting it would make decidability depend on the patterns.  Such a check is stated as an
  explicit opaque block, which every proof report lists; the draw's share counts these CHECKs as
  not expressible.


**D128. Numeric columns, exact at their scale (#117).**

- *Context:* takeover draw 8 (a finance app) keeps money in `numeric(10,2)` columns and checks
  `valor > 0` on three of them and `valor_atual >= 0` on a fourth; draw 4 also keeps prices in
  `numeric`.  MLS left the columns out, so the CHECKs were not expressible.
- *Decision:* a column type `numeric` with a required precision and scale.  A value is encoded
  as the integer value·10^s (Postgres stores it exactly at that scale), so obligations stay in
  linear integer arithmetic and the order is exact.  Constants are integers or decimals written
  as strings of at most s places; the encoder scales a constant by the scale of the column it is
  compared with.  Two numeric columns compare only at one scale (so no rescaling of a column is
  ever needed), and a context value cannot be numeric.  An unconstrained `numeric` has no fixed
  scale and stays outside (a declared scale is what makes the encoding exact).  `check --dsn`
  refuses a declared precision or scale the catalog does not have.
- *Rejected:* reals (Postgres numerics are exact decimals, and nonlinear-free real arithmetic would
  still mis-model rounding at the scale); a numeric as an unbounded integer with the scale
  ignored (wrong for 1.49 < 1.5).
- *Tests:* `test_tvl.py` (order at the scale, 1 = 1.00, nothing between 1.49 and 1.50),
  `test_check.py`, `test_lift.py`; fixture `specs.numeric_spec`, mutation `NUMERIC_CONST_TRUNCATED`
  (a decimal constant without its places), caught on PG 15-18.


**D129. Nested JWT claims (#120).**

- *Context:* takeover draw 11 (a toy shop) gates 44 of its 60 policies on `app_private.is_admin()`,
  whose body is `coalesce((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin', false)`.  The Supabase
  identity read only top-level claims, and `app_metadata` is where Supabase keeps the claims only the
  server sets, so a role there is the platform's usual shape.
- *Decision:* a claim source is a dotted path of names, `jwt.claims.app_metadata.role`, compiled as
  `auth.jwt() -> 'app_metadata' ->> 'role'`.  A step is a name (letters, digits, `_`), so a path never
  needs quoting in the SQL it compiles to; a claim whose name holds a dot or another character is
  refused.  The proofs are unchanged: a context value is a context value whatever its path.  The lifter
  reads the path, and reads `coalesce(p, false)` as `p` in a policy outside a NOT (a policy passes a
  row only on TRUE, so FALSE and UNKNOWN deny alike; under a NOT they differ, and the text stays
  unread).  Import declares a nested claim optional: a token whose object lacks the claim gives NULL.
- *Tests:* `test_check.py` (paths of names), `test_lift.py` (the path, `coalesce` inside and outside a
  NOT, the import's claim scan); fixture `specs.nested_claim_spec`, mutation `CLAIM_PATH_FLATTENED` (the
  path read as one top-level claim's name), caught on PG 15-18.  The harness draws a text context value
  from the constants it is compared with, so an admin caller is drawn.


**D130. A column among a list the session supplies (#121).**

- *Context:* takeover draw 25 (andpay-platform, plain Postgres, six services in one database) reads 10
  of its 95 objects as `program_id = any(current_setting('app.program_ids', true)::uuid[])`: the
  application's trusted connection layer sets the programs the caller may read, and a row is read when
  its program is among them.  A context value held one value, so the policy could not be stated even by
  hand.  The language was changed rather than the share lowered: a list of keys passed by the trusted
  path is a common multi-tenant shape on any Postgres, and the alternative schema change (a grant table
  keyed by a principal) moves where the set comes from, out of the application and into the database.
- *Decision:* a context value may be declared an array of uuid, text, int or bigint (`"array": true`,
  terse `program_ids: app.program_ids uuid[]`), on the `session_setting` and `trusted_function`
  adapters (a Supabase claim is JSON, not a Postgres array).  It is tested only by the existing `has`
  atom with the array first and a column second, `{"has": [{"ctx": ids}, {"col": c}]}`, terse
  `c = any(@ids)`, the mirror of an array column holding a constant.  Its meaning is Postgres's
  `c = any(arr)`: TRUE when an element equals the value; FALSE when the array is empty, or the value is
  set and no element equals it and none is NULL; UNKNOWN otherwise (an unset value, a NULL value
  against a non-empty array, a NULL element and no match).  It is encoded exactly with the array
  encoding's `arr.has` and `arr.has_null` over the context value's integer, plus `arr.empty` (for a
  NULL value against an empty array, FALSE): T = ¬unset ∧ ¬null(c) ∧ ¬empty ∧ has, F = ¬unset ∧ (empty
  ∨ ¬null(c) ∧ ¬has ∧ ¬has_null).  These are uninterpreted functions of integers, so the obligations
  stay in the fragment.  It compiles to `c = any ((select ..)::uuid[])`: the cast makes the InitPlan an
  array expression, since `= any ((select ..))` alone is a subquery comparison.  Anywhere else an array
  context value is refused with the form to use.  Import reads `col = ANY (<setting>::uuid[])`, bare,
  through `nullif(.., '')` or the compiler's InitPlan, and declares the setting an array.
- *Tests:* `test_lift.py` (the three shapes, a scalar read of the array and an array read of a scalar
  refused, the import's setting scan), `test_properties.py` (`not c = any(@ids)` over a nullable
  column: a NULL against an empty list is FALSE and against a non-empty one UNKNOWN, both refutations,
  and their scenarios' lists); fixture `specs.ctx_array_spec`, mutation `CTX_ARRAY_FIRST_ONLY` (the
  column compared with the first element only), caught on PG 15-18.  The harness draws lists of 0 to 3
  values from the pool the columns draw from, NULL among them, and writes them in Postgres's array input
  form.  Lean: a known gap.

**D131. A constant among a list the session supplies (#123).**

- *Context:* takeover draw 31 (stark-os, a Kubernetes-like cluster manager on Supabase) reads each
  caller's roles from the token: `get_user_roles()` returns `app_metadata.roles`, a list the auth
  service sets (defaulting to `{viewer}`), and 25 of its 80 objects test a constant against it:
  `'admin' = ANY(get_user_roles())`, `get_user_roles() && ARRAY['operator', 'admin']`.  The function is
  already a list context value on the `trusted_function` adapter (D130), but `has` over a list took
  only a column.  The alternative schema change, reading the roles from the project's `users.roles`,
  would undo the project's own fix (its migration moved the roles to the server-set claim so users could
  not promote themselves), so the language was changed.
- *Decision:* the element tested against a list context value may also be a constant of the list's
  element type: `{"has": [{"ctx": roles}, {"const": "admin"}]}`, terse `'admin' = any(@roles)`.  The
  meaning and the encoding are D130's with a value that is never NULL: T = ¬unset ∧ ¬empty ∧ has, F =
  ¬unset ∧ (empty ∨ ¬has ∧ ¬has_null); the constant is interned with the element type, so the
  obligations stay in the fragment.  It compiles to `'admin' = any ((select ..)::text[])`.  An overlap
  with a constant list is written as the `or` of one test per constant (in a policy outside a NOT the
  two agree; `&&` reads a NULL element as no match, where `= any` is UNKNOWN, and both deny).  Another
  context value as the element is still refused.  Import reads the constant form wherever it reads the
  column form; a Supabase spec cannot hold a trusted function, so a takeover of such a project declares
  its identity on `trusted_function`, with `auth.uid` as the user's function.
- *Tests:* `test_check.py` (a constant of the element type accepted, of another type refused, a
  context value refused), `test_lift.py` (the constant form, also under NOT), `test_properties.py`
  (an admin hidden by `not 'suspended' = any(@roles)` when the list holds 'suspended' or a NULL);
  fixture `specs.role_list_spec`, mutation `CTX_ARRAY_FIRST_ONLY`, caught on PG 15-18.  The harness
  draws text lists from the constants the rules test them with, NULL among them.  Lean: the known gap
  of D130 covers it.

**D132. The user among a set (#124).**

- *Context:* takeover draw 34 (an e-commerce course project on Supabase) grants staff access by
  `EXISTS (SELECT 1 FROM sales_managers WHERE uid = auth.uid())`, where `sales_managers`,
  `product_managers` and `support_agents` hold only a `uid` column (6 of its 23 objects).  A relation
  needs two different columns, and a set's membership named a row's column only, so "the user is in
  this table" could not be stated even by hand.  A table of users per role is a common shape on any
  Postgres.
- *Decision:* a membership in a set may name a context value as its value: `{"member": {"relation":
  "sales_managers", "value": {"ctx": "uid"}}}`, terse `sales_managers(@uid)`, in the scopes that read
  context.  The encoding is the set's (`R(SET_KEY, v)` with `v` the context value's term), so the
  obligations stay in the fragment; it compiles through the set's helper,
  `(select auth.uid()) = any ((select mls_lookup_<R>())::uuid[])`, which reads the table without the
  caller's policies, as every set's does.  A constant value is still refused.  Import reads an
  uncorrelated `EXISTS` whose one filter puts a context value on a key of the table as this
  membership, and keeps it as the caller's read only when the visibility obligation holds.
- *Tests:* `test_check.py` (accepted in a policy, a constant refused), `test_lift.py` (the shape, and
  a filter on a column that is no key not read); fixture `specs.staff_set_spec` (the role reads no row
  of `staff` itself), mutation `SET_HELPER_INVOKER` (the helper as the caller: a staff member is
  no one), caught on PG 15-18.

**D133. A cardinality limit may exempt the groups a set names (#127).**

- *Context:* takeover draw 45 (kotizz, rotating savings groups on Supabase) limits a free plan with
  two triggers. An organizer may have at most one draft or active group, and a group at most five
  members who have not left, unless the organizer's `profiles.plan` is 'pro'. A cardinality
  condition read only the counted row's columns, so the exemption, a fact of the group's parent or
  of the parent's own parent, could not be stated. A plan, tier or account flag that lifts a quota
  is a common shape on any Postgres.
- *Decision (the user's choice, over declining it as a billing rule):* a cardinality `where` may
  read the rule's group among a set, `s(group)` or `not s(group)`. `s` is a relation without a key,
  composed ones included, so the condition is the same for every row of a group and the count stays
  per group. Any other membership in a cardinality condition is refused.
- *Enforcement:* the trigger reads the set when a row is written. Its SQL is the set inline, since
  the trigger is SECURITY DEFINER and `internal_reads` grants `mls_internal` the set's tables. A
  write to those tables can change which groups count without a write to the counted table (a user
  leaving 'pro' keeps their groups). So the bound holds for the writes that add a counted row and
  is no invariant: `invariant_preserved` refuses the rule, as it refuses a minimum, and the proofs
  do not use it. The fragment is unchanged.
- *Tests:* `test_check.py` (accepted; a membership of another column, or a keyed one, refused; no
  invariant). Fixture `specs.exempt_count_spec` (the cardinality fixture with `pro_tenants =
  tenants(id) where tier >= 2`), mutations `RELATION_CONDITION_DROPPED` (every tenant exempt) and
  `CARDINALITY_WHERE_DROPPED` (none), caught on PG 15-18. To make both reachable, the harness crowds
  counted rows into one parent inside the set and one outside (`ValueGen.crowd`).

**D134. A relation's condition may say when (#132).**

- *Context:* takeover draw 56 (BYU study spots, Supabase) guards seven admin policies with
  `is_admin_unlocked()`: an 'admin' role claim and a row of `admin_sessions` (one per user) whose
  `expires_at` is still in the future. A relation's condition read only its table's columns and
  constants, so a grant that lapses could be written only as an opaque block. Time-limited grants
  (sessions, invitations, temporary access) are a common, relational shape on any Postgres.
- *Decision (the user's choice):* a base relation's `where` may use `now_between` over its own
  table's columns: `relation admin_unlocked = admin_sessions(user_id) where now_between(-,
  expires_at)`. A hop's `where` may not: the hop axioms and visibility policies would need the time
  too, and no draw has asked for it.
- *Semantics:* the facts are the rows whose condition is TRUE at the statement's `now`, the same
  `ctx.now` every other predicate of the obligation reads, so `relation_row_axioms` needs no change
  (the encoder's `now_between` clause already reads `ctx.now`). The subset axioms between a timed
  relation and its untimed twin still hold at any one `now`. The compiler's subquery, helper and
  visibility policy conjoin `(select now()) < expires_at` as they conjoin any condition.
- *Refused:* such a relation as an inclusion target and as the set a cardinality condition reads.
  Time alone would take a pair out, or change which groups count, with no write for a trigger to
  refuse or check. Invariants and hierarchies already refuse any condition.
- *Oracle:* `Dataset.database` evaluates a relation's condition at the harness's `now`; the value
  generator draws timestamps a few days either side of it, so both lapsed and live rows meet the
  policies.
- *Tests:* `test_check.py` (accepted; refused as an inclusion target and in a cardinality condition).
  Fixture `specs.timed_grant_spec` (admins edit buildings while their session is unexpired),
  mutation `RELATION_CONDITION_DROPPED` (a lapsed session still grants), caught on PG 15-18.

**D135. A policy's check may negate a membership of a column (#133).**

- *Context:* takeover draw 60 (SEVIMLI, a shop and community app on Supabase) lets a user report
  any post but their own: `with check (auth.uid() = user_id and not exists (select 1 from
  community_posts p where p.id = post_id and p.author_id = auth.uid()))`. A negated membership of a
  column was refused in every policy, because in `using` it is an anti-join the planner cannot drive
  from an index. A `with check` drives no scan: it tests the one row being written. "Not your own"
  (post, listing, review) is a common shape on any Postgres.
- *Decision (the user's choice):* a policy's `check` may negate a membership whose value is a column,
  `not authored(@uid, post_id)`; `using` keeps the refusal. As for a negated constant, the relation's
  value column must be NOT NULL (`v = any(..)` over a NULL is UNKNOWN where the pair is absent) and
  cannot end at an array's elements.
- *Semantics and proofs:* unchanged; the encoding negates any membership as the three-valued `not`.
  The compiled check is `not (post_id = any (array(select ..)))`, read as the caller as every
  membership is, so the relation's visibility (the caller sees the rows of its own key) is what makes
  it exact, as for the positive membership.
- *Import:* the lifter still reads a `not exists` of a column as opaque; widening it is an import shape.
- *Tests:* `test_check.py` (accepted in check; refused in using; a nullable value column refused).
  Fixture `specs.not_own_spec`, mutation `MEMBER_NEGATION_DROPPED` (now dropping any negated
  membership's `not`: only one's own posts could be reported), caught on PG 15-18.

**D136. A policy's check may key a membership by a column (#134).**

- *Context:* takeover draw 71 (vision-coders, a civic-innovation platform on Supabase) has two
  insert checks that tie the written row to another row through two of its own columns, e.g. a pilot
  record names a collaboration of its own project assignment: `exists (select 1 from
  collaboration_records cr where cr.id = collaboration_id and cr.project_assignment_id =
  pilot_records.project_assignment_id)`. That is the membership `collab_assignment(collaboration_id,
  project_assignment_id)` over `collaboration_records(id, project_assignment_id)`, keyed by a column.
  Policies refused a column key because in `using` it is a per-row correlated subquery driving the
  scan; invariants and goals already allowed it, so the encoding existed. A `with check` drives no
  scan (the D135 argument).
- *Decision (the user's choice):* a policy's `check` may key a membership by a column of the written
  row; `using` keeps the refusal, now with its own message and the fix "move the test to the policy's
  check". A hierarchy's `in_group` keeps a context or constant key everywhere in policies.
- *Semantics and proofs:* unchanged; the encoder already reads a column key on the obligation's row.
- *Compilation:* always routed to the relation's definer helper, `v = any ((select
  mls_lookup_R(t.c))::type[])`, as a constant key is (D70): a caller's subquery would need a
  visibility policy granting the rows of every key the written row may name, that is every row, so
  none is added and no visibility obligation arises. The check then means the pair is a fact, read
  without the caller's policies, as every routed lookup does. Mutation `LOOKUP_KEY_DROPPED`.
- *Harness:* the value generator writes most rows of such a table with a (key, value) pair of the
  relation's table (`ValueGen.col_keyed`), else a matching pair almost never comes up.
- *Import:* the lifter still reads such an `exists` as opaque; widening it is an import shape.
- *Tests:* `test_check.py` (accepted in check; refused in using). Fixture `specs.col_key_spec` (a
  pilot names a collaboration of its own project), caught on PG 15-18.

**D137. A `lower(c)` term for text columns (#135).**

- *Context:* takeover draw 73 (THIX-ID, an identity and safety app on Supabase) finds admins with
  `exists (select 1 from thix_admin_memberships m where m.user_id = auth.uid() and lower(m.role) =
  any (array['admin', 'super admin', 'super_admin', 'superadmin']))` over a free-text `role` with no
  CHECK, so the case folding matters. MLS compared text exactly; only `citext` columns compared
  case-blind (D95). The text functions met so far (trim, regex) stay declined; the user chose to
  add this one.
- *Decision (the user's choice):* the term `{"lower": t}`, terse `lower(c)`, `t` a text column term
  (`col`, `old`, `new`; not a citext column, which already compares case-blind), a text term compared
  by `=`, `<>` or `in` with lower-case ASCII constants only. A constant with a capital letter is
  refused (`lower(c)` is never it), a non-ASCII one too (other letters fold by the database's locale),
  and ordering (it depends on the collation). Allowed wherever `char_length` is: in a policy on the
  left of a comparison, in checks, transitions and relation conditions (`admins =
  thix_admin_memberships(user_id) where lower(role) in ('admin', 'super admin')`).
- *Semantics and proofs:* `lower` is an uninterpreted function of the interned value
  (`tvl.TEXT_LOWER`), exact on every ASCII text constant the formula meets (`lower('Admin')` is
  'admin', the fold every locale agrees on for ASCII, as citext's constants assume); any other value
  may fold to any value. Ground facts only, so the fragment stays decidable.
- *Compilation:* `lower(c)`; mutation `LOWER_DROPPED` compiles `c`, so 'Admin' no longer counts.
- *Oracle and harness:* the oracle folds with Python's `lower` (the harness draws ASCII texts); the
  value generator writes every constant a `lower(c)` is compared with as written, upper-cased and
  capitalized (`harness.lower_constants`).
- *Import:* the lifter reads `lower(col)` of a text column.
- *Scenarios:* a text value that is no constant shows its lower case when the solver chose one of
  the constants for it.
- *Lean:* a known gap, as for the length.
- *Tests:* `test_check.py` (accepted; refused on citext, with a capital, non-ASCII, ordered);
  `tests/pg/test_lift.py`; fixture `specs.lower_spec` (a relation condition, a policy and a check),
  caught on PG 15-18.


**D138. Foreign triggers that lose a privilege are reported, not modelled (#110).**

- *Context:* takeover draw 2 (tokenqube). MLS grants a role only the privileges its rules use. A
  foreign invoker trigger, `log_price_history` on `marketplace_transactions`, runs `INSERT INTO
  marketplace_price_history ... SELECT ...` as the caller. Today the SELECT finds no row and the
  update succeeds; after a deploy the INSERT fails its privilege check before reading a row, and the
  seller's update fails though the spec allows it, `must_allow` would prove it and the diff shows no
  change. Also: a privilege a role holds where no policy admits it (a read returning 0 rows) becomes
  `permission denied` once revoked.
- *Decision (the user's choice, at triage):* report it; the compiled grants stay as they are.
  Keeping whatever a foreign trigger might exercise would mean granting from a scan of its body,
  and a proof report that only states the gap leaves it invisible until a deploy.
- *Detection* (`pg/reach.py`): the triggers on governed tables whose function is not SECURITY
  DEFINER and is not the compiler's; their events from `pg_get_triggerdef`; their body scanned (no
  comments or string literals) for `insert into`, `update`, `delete from`, `from`, `join` naming a
  governed table of the schema (an `update`/`delete` with a `where` also reads). A role of the spec
  (not trusted, not a service role) that holds one of the events on the trigger's table under the
  spec but lacks a needed command on the target (any column grant counts) is a finding. A scan, not
  a parse: a dynamic statement (`execute`) or a nested function call is not followed.
- *Reported:* drift `hardening` (fix: `alter function f() security definer`, or a policy for the role
  and command that admits no row, `check false` / `using false`, which keeps the privilege without
  granting a row); preflight notes, plus the privileges the deploy revokes on a table with RLS on
  that no permissive policy admits today (`silent_revokes`; the platform's revoked roles and `public`
  included); an import note on each listed foreign invoker trigger naming what its body needs.
- *Proof report:* with adopted tables, an assumption line that undeclared triggers and functions are
  not modelled.
- *Tests:* `tests/pg/test_reach.py` (the scan, the finding); `tests/templates/test_reach.py` on PG
  15-18: the update fails with `permission denied for table admins`, drift reports it, each fix makes
  the update pass, preflight and import note it.

**D139. Import states where a CHECK over nullable columns passes on NULL (#139, #109).**
A bare CHECK passes a row where it is UNKNOWN; a check rule compiles to `CHECK ((p) IS TRUE)` and
passes only on TRUE.  Import used to list every CHECK over nullable columns as not imported (54 in
the takeover draws).  It now lifts the CHECK and rewrites the predicate into the two-valued one that
holds exactly where the CHECK is not FALSE (`lift.not_false`): an atom `a` over nullable columns
`c1..cn` becomes `c1 is null or .. or a`, and under a NOT (where TRUE is wanted) `not c1 is null and
.. and a`; `and`, `or` and `not` recurse.  This is exact because a comparison or an `in` over
columns and constants is UNKNOWN only where one of its columns is NULL; a part that can be UNKNOWN
otherwise (a `has` on an array with a NULL element, a membership, an opaque block) keeps the old
note.  The rule is no shorter than the CHECK, but it is what Postgres enforces, and the proofs see
the NULL cases instead of losing the constraint.  Rejected: the issue's first sketch, `c1 is null
or .. or p` over the whole predicate, which is wrong for `a > 0 and b > 0` with `a` NULL and `b`
negative (the CHECK is FALSE).  #109 rides along: two `IS [NOT] NULL` / `IS [NOT] TRUE` tests are
never UNKNOWN, so `x = y` between them is `(x and y) or (not x and not y)` and `<>` its exclusive
or.
- *Tests:* `tests/pg/test_lift.py` (the shapes); `tests/templates/test_adopt.py`: after the deploy
  the compiled rules accept exactly the rows the original CHECKs accept, on a copy of the table.

**D140. Role names may have hyphens; import leaves out names a spec cannot hold (#148).**
`mls import` failed with "the imported spec does not check (an import bug)" on a database with a
role named `my-api-a`: it took role names from the catalog unfiltered, and D58's rule
(`[A-Za-z_][A-Za-z0-9_]*`) refuses the hyphen.  A role name may now also have hyphens
(`check.ROLE_IDENT`).  The audit: every place MLS emits a role quotes it (`sqltext.q` in grants,
`create policy .. to`, `set local role`, `alter role`) or writes it inside a literal or a comment
(`rolname = '..'`, the guard trigger's `current_user`, `raise` messages), where a hyphen needs no
escaping; an SMT-LIB simple symbol may hold `-`; the terse syntax quotes a name that is not a bare
identifier (`roles "my-api-a"`); every catalog read strips `regrole::text`'s quotes; the one name
import reads back with a role in it, `mls_rel_<relation>_<role>_<n>`, is matched with the role
escaped whole; and the delegation assumption's role lists (`model.DELEGATION`) now take `-`.
Tables and columns keep D58's rule: their names become parts of generated names that import reads
back by pattern (`mls_tr_<table>_<rule>`, `0_mls_cg_..`, the inclusion triggers, `\w` and
`[a-z0-9_]` in `lift.py`), and no schema we have taken over has a hyphenated table or column.
Whatever a spec still cannot name, import now leaves out instead of failing: a table (removed from
the catalog it reads, so a policy that reads it is kept opaque and a foreign key into it is not an
inclusion), a column (as a column of an unmodelled type), a role (not taken as an app role, so its
policies are policies for no app role); each with a note stating the rule, and an explicit `--role`
the spec cannot hold is refused with the role's rule.  The checker's fix now names the kind it
refuses (it said "leave the table out" for a role).  Rejected: hyphens in table and column names
now (an audit of every import pattern for a case no real schema has shown); rewriting an
unnamable name to an identifier on import (the spec would name objects the database does not have).
- *Tests:* `specs.mixed_case_spec`'s role is `"Doc-Reader"` (mixed case and a hyphen), so the PG
  15–18 differential, mutation `IDENT_UNQUOTED` and the import round trip run with it;
  `tests/templates/test_adopt.py::test_names_the_spec_cannot_hold_are_left_out_with_a_note`.

**D141. Lint reports the rows a role with no current user reaches (#150).**  An imported spec of
about 1000 tables had 4 rules among 3531 that admitted `anon` to every row (a policy created
without `TO authenticated`, so for `public`, with `USING (true)`, named "read by all authenticated
users"); `status` called them unproved, `lint` said nothing, and an imported spec has no property
that could refute them.  `mls lint` now has an `exposure` finding, printed first: for each role
whose sessions never have any of the spec's context values (every value `unset for` it, D106; a
role that only may lack them is not one: in the takeover corpus that made every Supabase
`authenticated` read of a public table a finding), each governed table and each command, the
question is asked with every context value NULL (`Encoder.ctx_nulls`).  Admitted at all is
`net_terms` (the meaning the diff and `must_allow` share) being satisfiable over valid rows; then
*every row* if each side of the effective predicate is valid, else *by the row's data* if it is
still satisfiable with every opaque block UNKNOWN (`tvl.unknown_opaques`: no literal of a block is
TRUE, so T of any predicate is at its least over the blocks and the admission holds whatever they
return), else *opaque* (only a block can admit: the line says it is not checked).  Commands with
the same answer and policies share a line.  The finding names the admitting permissive policies
(each valid alone for *every row*, else each satisfiable alone) and, when a policy's name mentions
another spec role but not its own, says so.  It stays a lint finding (D49: exit 0, no verdict);
the gate for CI is a property (planned with #157).  The finding is stated in Postgres terms
(sessions and context values), not as an anonymous-role concept: Supabase's `anon` qualifies
because import declares it `unset for` every value.  On the takeover corpus (45 specs) it takes
0.0–0.2 s a spec and reports, among public catalogues, `system_can_insert_security_events`,
`system_can_update_download_requests` and `service_can_access_all_notification_requests`, each
admitting `anon` to every row.  Rejected: counting a role with optional values (noise, above);
reporting per (table, command) without grouping (four lines for every `all` policy).
- *Tests:* `tests/props/test_lint.py::test_exposure_*` (every row with the name hint, by data, an
  opaque block, and the negatives: a policy for the signed-in role, one reading `@uid`, a
  restrictive policy no visitor passes, a role whose values are only optional).

**D142. Lint ranks its findings and shows a screenful; `mls roles` says what a role reaches (#151).**
On the imported 1000-table schema `mls lint` printed 2600 lines (1900 leakproof warnings, 676
coverage lines), and who reached which table had to be assembled from `explain` and the `assume`
lines.  The findings now print by severity, `exposure` (D141), `bypass`, `contradiction`,
`subsumption`, `redundancy`, `coverage`, and the leakproof warnings last; each kind shows at most
five lines and a count of the rest, more than five warnings become one line counting the columns
per type, and `--all` (and `--json`, always) lists everything.  With `--dsn` the lint also reports
the bypass paths a table does not assume (`bypass_findings`, the paths drift reports as hardening):
the issue found the lint silent about them because only drift, status and import read them.
Exposure lines are sorted by role, then table.  The per-role view is a new command, `mls roles`,
not a section of `mls status`: status runs every proof, which on that schema is the slow part, and
the question "what can role X reach" needs none; `roles` reads the rules (`roles.access`: every row
when a permissive policy is `true` on every side and no restrictive policy applies, opaque when
every admitting policy reads a block, else some rows), counts the tables each role reads and
writes, and names the roles the tables' `owner`/`bypassrls` assumptions trust.  It is a reading,
not a proof (an `or` of policies that together cover every row is "some rows" there and "every
row" in the exposure finding), and says so.  Rejected: making the summary a flag (the default is
what a person reads first; the full list stays one flag away); a severity threshold option (five
lines a kind already fits a screen, and every kind stays visible).
- *Tests:* `tests/props/test_lint.py::test_findings_by_severity_and_at_most_five_lines_a_kind`,
  `test_bypass_paths_the_table_does_not_assume`, `test_lint_all`; `tests/test_roles.py`.

**D143. `no_access` bounds the rows a role reaches; `mls suggest` drafts starter properties (#157).**
An imported spec has no properties, so `status` calls every table unproved and nothing can be
refuted; the lint (D141) reports a visitor's reach but never fails a build (D49).  The property
template `no_access {roles, except: {table: [commands]}}` is the CI gate: for each role, governed
table and command not excepted, the relation axioms, the constraints on the command's images and
`net_terms` (the all-layers access `must_allow` and the diff share) are UNSAT under the role's
context availability.  It is an upper bound like `custom` with goal `false`, over every table at
once, quantifier-free, so no decidability question (invariant 6).  A command the role has no
permissive policy for needs no solver: they are counted in one propositional obligation, which
keeps a 1000-table report short.  The checker refuses unknown roles and tables, a platform's
service roles (as for every upper bound, #68), and a role a table assumes bypasses its policies
unless that table is excepted for every command (the proof does not model the bypass, so it
would be proved and false).  `least_privilege` stays: it bounds grants, this bounds rows.
`mls suggest SPEC` (and `mls import --suggest-properties`) drafts, each checked with the spec:
`no_access` per role whose sessions never have a context value, excepting what the lint's
exposure question finds it reaches today; `least_privilege` with today's derived grants;
`tenant_isolation` for select where a select policy reads a membership of a context value by a
column.  The first two hold when suggested and refute a later widening (a baseline, as the issue
asks: "with the exceptions it finds listed"); the third may be refuted, and its counterexample is
the gap report.  On the takeover corpus's draw 40, the suggestion for `farmer_payment_profiles`
was refuted by a farmer reading their own profile, a policy the membership did not cover.
Rejected: `role_separation` between roles whose names suggest it (`*_readonly`, `*_write`):
guessing intent from names; a strict `no_access` with no exceptions (lint's exposure finding is
already that report, and a property refuted from day one gates nothing); a `--check anon-closed`
lint flag (a lint finding is never a verdict, D49).  Lean: the obligation is built from
`net_terms` and the effective policies, already transcribed; the template itself is not.
- *Tests:* `tests/props/test_properties.py::test_no_access_*`, `tests/test_suggest.py`,
  `tests/test_english.py::test_no_access_english`, the syntax round trip's strategy.

**D144. Import reads plpgsql helpers with variables and raise guards; lint reports self-granted
memberships and one shared opaque helper once (#140, #153).**  On the imported 1000-table schema
329 tables called one helper, `allow_if_team_member(team_id)`, kept opaque, so every proof about
them was conditional on it, and nothing said who could write the membership table it trusts.
*Import* (#140, found on PRAXA): `lift.plpgsql_body` also reads a `declare` section (a variable is
NULL or its default) and assignments `v := e` to declared variables, substituting the value where
the body reads the variable afterwards (outside quotes, not as a qualified name's part or a call;
a variable read before it holds a value stops the reading), and a guard `if c then raise ..; end
if;` as returning false where `c` holds, with a note (`adopt` `raises_by`): the compiled policy then
denies those rows where the original failed the statement, which only differs when another policy
would have admitted the row.  `raise notice` and the lower levels do not abort, so they are not
guards.  A guard's condition no longer spans statements (`[^;]+?`, it could reach into the next
`if` before).  When a bool helper's body is not read, `plpgsql_body(.., why)` records the statement
reading stopped at, and import notes it once per helper with the tables whose opaque policies call
it.  *Lint*: `opaque` reports opaque blocks with the same SQL (the table's name a placeholder) on
`--shared` (20) or more tables once.  `membership` asks per base relation, role and write command
whether the role can write a row that puts its own context value (on a side the policies fill with
one, `ctx_sides`) into the relation as a pair it did not hold, with the relation's condition TRUE.
That is the escalation: a user who joins any team, inserts `(uid, 'admin')` into `user_roles`, or
updates their own profile's `role`.  Reporting every role that can write a relation's table was
tried first and was noise (129 findings on the corpus, mostly "a user edits their profile"); the
pair question alone still matched ownership relations (`machines(user_id, id)`: creating a machine
makes you its owner), so when the other side is a key of the table on its own an insert is no
finding and an update counts only if it keeps the row (`new.o = old.o`), a takeover.  On the corpus
that leaves 88, read on samples as real: draw 85 lets a user update their own `profiles.role` and
`firm_id`, draw 69 lets one insert their profile into any congregation.  With `--dsn` a bypass path
into a relation's table says the path can change whom the policies admit.  Rejected: a definer
function inventory recorded in the spec (#152 reads the catalog live instead); grouping opaque
blocks by the helper names their SQL calls (no catalog in the lint: a builtin would group too).
- *Tests:* `tests/pg/test_lift.py::test_a_plpgsql_body_with_declarations_assignments_and_raise_guards`;
  `tests/templates/test_adopt.py::test_a_plpgsql_helper_with_a_variable_and_a_raise_guard_reads_inline`,
  `test_a_helper_import_cannot_read_is_one_note_naming_where_it_stopped`;
  `tests/props/test_lint.py::test_membership_*`, `test_shared_opaque_sql_is_one_finding`,
  `test_a_bypass_path_into_a_relation_table_says_so`.

**D145. `lint --dsn` reports what SECURITY DEFINER functions open (#152).**  Finding the definer
functions `anon` could call, which of them wrote a membership table, and which had no pinned
`search_path` took hand-written catalog queries; the lint reported none because only drift, status
and import read the bypass paths (#151 added them as `bypass` findings).  The catalog is read live,
not recorded in the spec (the issue's proposal): a function list in the spec would be state the
database already holds, and would go stale between imports.  `catalog.bypass_paths` now says per
function whether its body writes the table (`insert into` / `update` / `delete from` before the
name, a text match like the name match it already used); a `bypass` finding on a relation's table
then says that whoever can call the function gets the relation's access if the function's own checks
let them, and any role among a path's users whose sessions never have a current user is named.
`catalog.unpinned_definers` lists the schema's definer functions (not an extension's, not MLS's own
`mls_*`) without `search_path` in `proconfig`: kind `definer`, the callable ones with the spec's
roles that may execute them, trigger functions last (they run for whoever writes the table, with
that session's path), each with the `alter function .. set search_path` fix.  Kept to the spec's
schema: a platform's own schemas (Supabase's `auth`, `storage`) are the platform's to harden.
Rejected: a definer function that "reads a governed table and returns its data" as its own finding
(it is a `bypass` path already, whatever it returns); MLS pinning the path itself (it does not alter
functions it did not write).
- *Tests:* `tests/templates/test_bypass.py::test_lint_reports_definer_functions_writing_a_membership_and_unpinned_search_paths`;
  `tests/props/test_lint.py::test_definer_functions_and_a_visitor_among_a_paths_users`.

**D146. `import --fold` writes a rule repeated across tables once, as a selector rule; `explain
--grouped` prints it once (#156).**  The imported 1000-table schema carried one policy per table
300 times; selectors (D48) existed but import never wrote one.  `spec/fold.py` groups rules equal in
everything but `id` and `table` (a predicate names columns, not tables, so equal JSON is the same
rule on each table) and writes one rule with the first rule's id and place.  The selector is
`has_column [c, type]` only for a column the rule reads whose tables of that type are exactly the
group; else `named`.  A column the rule does not read was tried and matched by coincidence on the
corpus (`tax_amount`, `derniere_erreur`): a later table with that column would take the policy.
`tagged` is never chosen (import sets no tags).  The fold is checked, not trusted: the folded and the
input spec are both checked and their expanded rules compared as multisets without ids; any
difference returns the input with a note.  Not folded: opaque-reading rules (an `Opaque` is declared
for one table, so a shared block would be a language change; once import reads the helper inline,
#140, they fold, and a note counts them), rules an `invariant_preserved` names by id (the expansion
renames them), selector and expanded rules.  Expanded ids change (`R5.docs` for R9), so `--fold` is
an import option, not a rewrite of a spec in use; order of rules does not matter downstream (D69).
On the corpus: draw 36 133 → 86 rules (one policy on 36 tables), draw 23 29 → 23.  `explain
--grouped` prints the selector line and the rule once, "as on" its first table.  Rejected: folding
the table name inside an opaque block's SQL into one block (needs a table-generic opaque construct).
- *Tests:* `tests/spec/test_fold.py`.

**D147. Lint `claim`: policies that trust a claim the user influences (#154).**  Staff access in
a real schema was `lower(auth.email()) like '%@example.com'`, sound only if nobody gets a session
with an address they do not own, which Auth settings decide, outside the database; nothing pointed
at the dependence.  Which claims a user influences is the identity service's business, so the
adapter says (generic Postgres has no claims): `Adapter.claim_trust(source)` returns "client"
(Supabase: `user_metadata`, written by `auth.updateUser`), "settings" with a checklist (`email`,
`phone`), or None (vouched for: `app_metadata`, `sub`, every value of the other adapters), and
`Adapter.sql_claims(sql)` names the claims an opaque block's SQL reads directly (`auth.email()`,
`-> 'email'`, `-> 'user_metadata'`, `raw_user_meta_data`; a `user_metadata` field named `email` is
user_metadata).  The lint groups the policies by claim source, says what they unlock (tables and
commands), puts client-set claims first with the fix, and lists the settings otherwise.  A finding,
not an assumption in the proof report: the proofs hold for whatever value the claim has; whether the
value names the right person is outside them, and so is the checklist.  On the corpus: one finding
(draw 51, `winners` writable by an email address).  Rejected: refusing such claims in the checker
(the email-domain rule is a real business rule; the user decides with the settings in hand).
- *Tests:* `tests/props/test_lint.py::test_claim_*`.

**D148. Lint levels within a kind; the default view never hides an unconditional line; `--fail-on`
(#158).**  Replaying the 1000-table schema on 0.3.0-alpha, the four "anon can select … every row"
lines sat at positions 73–193 of 334 exposure lines and the default view showed five opaque ones.
`Finding.level` is `unconditional` / `conditional` / `opaque` for the kinds that have one
(`exposure`: every / data / opaque; `membership`: sure / through an opaque block; `claim`: client-set
/ settings); `ranked` sorts by kind, then level, then the order found.  The default view shows every
unconditional line of a kind (up to fifty: more is a different problem, and `--all` has them), fills
to five with the rest, and counts the hidden lines per level.  `--fail-on kind[:level]` exits 2 when
a finding matches (a level and those above it), for CI; without it lint stays exit 0 (D49: findings
are not verdicts, a gate is the user's choice).  Exit 2 because `prove` and `diff` already use it for
"something to look at".
- *Tests:* `tests/props/test_lint.py::test_an_unconditional_line_is_never_hidden_behind_opaque_ones`,
  `test_fail_on`.

**D149. Baseline properties: recorded from today's rules, not counted as proofs (#159).**  On the
1000-table replay, `import --suggest-properties` appended `no_access anon except <all it reaches>`
and `least_privilege` with today's grants; both are true by construction, so `status` showed 694
tables `proved`, including the four anon could read and write in full.  `PropBase.baseline` (terse
`baseline` before `description`) marks a property recorded from the rules as they stood.  It proves
like any other (it still refutes a widening change, which is its use), but the report counts it
apart and tags its heading, the English says so, and `status` has a status `baseline` between
`unproved` and `proved` for a table every property of which is a baseline, naming the roles a
baseline `no_access` excepts there.  `suggest` marks `no_access` and `least_privilege` (not
`tenant_isolation`, which may be refuted and is a real claim), and writes each exception as a note
naming the rules that force it, every-row first: the exception list is the to-do list.  `suggest
--strict` writes `no_access` with no exceptions and no baseline flag, refuted where the role
reaches rows.  A flag on the property, not a separate section or template: it is still the same
property, and a reviewer who accepts today's access can drop the flag.  Rejected: refusing to
suggest a no_access whose exceptions include an every-row case (the baseline is still the guard
against the next change).
- *Tests:* `tests/test_suggest.py::test_status_does_not_count_a_baseline_as_proved`,
  `test_strict_no_access_is_refuted_where_the_role_reaches`, `test_cli`.

**D150. The `claim` finding says MLS does not probe the identity service (#161).**  The probe of
`auth.users` and `auth.sessions` asked for in #155 was declined (one platform, personal data, a
snapshot that sign-out empties), but the `claim` finding's checklist left a reader looking for a
command that runs it.  The finding now ends by saying MLS neither reads the settings nor queries the
service's accounts and sessions, so the checklist is checked by hand in the service's settings.
#161 is closed as a duplicate of #155.
- *Tests:* `tests/props/test_lint.py::test_claim_an_email_suffix_in_an_opaque_block_lists_the_auth_settings`.

**D151. Opaque blocks for each table, `{table}` in a selector rule's name; fold and explain
--grouped group by content (#160).**  Replaying the 1000-table schema, `import --fold` wrote 7
selector rules and `explain --grouped` printed 7150 lines against 7151: the ~300 copies of one
helper call each had their own policy name (`<table>_team_read`) and their own opaque block, so
nothing was the same.  Two language changes, both resolved at selector expansion or per use, so the
rest of the pipeline is unchanged.  `Opaque.table` may be left out (terse `on each`): the block is
for each table a rule reading it is on; the checker checks its columns against that table where a
rule reads it, and the encoder names its predicate per table (`opaque.<name>%<table>`): the argument
sorts depend on the table's nullabilities, and per-table predicates are the weaker, always sound,
reading (the SQL may behave differently per table only through its declared inputs, which differ).
A selector rule's `name` may say `{table}`, replaced per expansion, so each table keeps the policy
name the database has and drift and migrate line up.  The fold keys a rule by its body with
opaque references replaced by the blocks' content and the table's name in its name replaced by
`{table}` (an underscore counts as a boundary there: names join words with it); a group's blocks
become one `on each` block named after the first with the table taken out.  It names the tables
that have the selector's column but another rule (the deviations the issue asked for) and leaves out
rules whose block another rule reads.  `explain --grouped` folds first, so an unfolded spec reads
grouped too, and abbreviates long table lists.  On the corpus the fold now takes andpay 88 → 29
rules, studio-lili 133 → 76, vision-coders 388 → 327.  Not done: `mls diff` ties opaque blocks by
name, so a folded and an unfolded spec differ there (diff folded against folded); a block whose SQL
names its own table (`docs.team_id`) does not fold (that would need a placeholder in SQL).  Lean
models opaque blocks as arbitrary functions, so a predicate per table needs no transcription.
- *Tests:* `tests/spec/test_fold.py` (300 tables, deviations, render and prove, explain);
  differential `opaque_each` in `tests/templates/test_templates.py` with mutation `OPAQUE_INVERT`.

**D152. `suggest --strict` replaces a baseline `no_access`; a suggestion already made is a note
(#164).**  On a spec imported with `--suggest-properties`, `suggest --strict` appended nothing and
said nothing: the baseline `no_access anon except ...` already named the role, so the strict one was
skipped.  A baseline is generated from today's rules, so replacing it loses nothing written by hand:
with `--strict`, a baseline `no_access` with exceptions for exactly that role is replaced by the
strict form under its id (a note says so, `--out` counts it as replaced).  A hand-written
`no_access`, or a baseline without exceptions, stays.  Every suggestion skipped because the spec
already makes it is a note naming the property (`no no_access suggested for anon: S1 already states
it`), with the hint to use `--strict` when it is a baseline with exceptions.  Keeping both (a second
`no_access` beside the baseline) was the other option; it leaves two properties on one role, one
proved and one refuted, which reads as a contradiction.
- *Tests:* `tests/test_suggest.py::test_strict_replaces_a_baseline`, `test_nothing_is_suggested_twice`.

**D153. Fold makes same-content blocks one block for each table before grouping rules (#162).**  On
v0.4.0 the 1000-table replay still folded almost nothing: D151 left a rule alone when its opaque
block was read by another rule as well, and import splits one policy into a rule per role (`to anon,
authenticated`) and per command (a `for all` narrowed to the grants), all reading the table's one
block.  The issue suspected the block names (`<table>_<policy>` cut to 63 bytes at a different point
per table), but the fold already compared blocks by content; the shared reader was the cause.  Fold
now first replaces per-table blocks of identical content (columns, context, relations, SQL) on two or
more tables with one block `on each` table, renamed in every rule that reads them, then groups rules
as before; a block stays a table's own when some rule on another table reads it (renaming it would
change which predicate that rule names).  Identifying two identical blocks on one table is sound: the
same SQL on the same row is the same value.  The expansion check (content, not names) still guards
the result.  The generic block takes its name from the first table's block with the table's name
removed.
- *Tests:* `tests/spec/test_fold.py::test_a_block_several_rules_read_folds` (two roles × two
  commands × four tables, names truncated per table), `test_what_is_not_folded`.

**D154. Refutations have levels; the report ranks and truncates them and groups assumptions; `prove
--fail-on` (#163).**  A strict `no_access anon` on the 1000-table replay gave 1201 refutations, 7
real (`using true`) and the rest resting on an opaque helper the prover leaves unconstrained, all
alike, in table order, after 3430 lines of per-table assumptions.  D148 solved the same problem for
lint.  Each REFUTED obligation now gets a level by re-solving (`runner.refutation_levels`), with the
lint's names: `unconditional` when every case it speaks of is a counterexample: the assumptions
imply the goal's negation, or, for an obligation whose goal is FALSE (no_access, role_separation),
the background implies its `Obligation.claims` (the access asked about), which the obligation now
names; `opaque` when the obligation is proved with every opaque block UNKNOWN (`tvl.unknown_opaques`,
as the lint's exposure: no block literal is TRUE), so the counterexample needs a block to admit;
else `conditional`.  Propositional and witness refutations are facts, so unconditional.  The
obligations are rebuilt under `unknown_opaques` once per property, not per obligation.  A refutation
that needs a block to be FALSE stays conditional: UNKNOWN does not admit either, so the re-solve
still refutes; the opaque level claims only what it checks.  The report lists refuted obligations
first by level with a count line, shows every unconditional one (up to 50) and five in all by
default, and `--all` shows the rest; table assumptions shared by several tables are one line
(`english.grouped_assumption_lines`, short by default).  `--fail-on refuted[:level]` mirrors
lint's gate; UNKNOWN still fails, since nothing was shown.
Found on the way: `occurring_opaques` matched a block's symbols by `opaque.<name>.` or `@`, and a
block `on each` table (D151) is `opaque.<name>%<table>`, so a proof through one did not say it
was conditional on it; the prefix now includes `%`.
- *Tests:* `tests/props/test_report.py` (levels, order, counts, grouped assumptions, `--fail-on`,
  JSON, the `on each` dependency).

**D155. Long output is capped by default; a file error is one line (#165).**  On v0.4.1 the
1000-table replay still had a 192,000-character line in `explain` (a folded `named` selector
phrased as "is A or B or ..." and then listed again), 3090 lines of per-table assumptions in
explain's "Tables MLS did not create", a 24,700-character adopted-tables line in the proof report,
346 report lines before the first property, and a traceback for a missing spec.  Now every list of
tables in `explain` and the report is a count and the first five unless `--all`
(`english._tables`); a `named` selector reads "applies to the tables it names: ..."; explain uses the
grouped assumption lines (D154), and in both a kind of assumption with more than five lines
(`english.SHOWN_PER_KIND`) shows five and counts the rest per kind.  The opaque blocks relied on
stay named in full among the assumptions (invariant 4: every report lists them), but their SQL
lines move to a section after the properties, so the properties start near the top.  Moving all
assumptions after the properties was the other option; the report's first section stays what the
proofs are about.  `main` turns an `OSError` with a file name into `mls: <path>: no such file`
(exit 1); one without a file name is still raised.
- *Tests:* `tests/test_long_output.py` (120 adopted tables, three assumption kinds, a named
  selector: line length, first property within 50 lines, `--all`, missing spec for four commands).

**D156. A property's English lists tables per set of commands, capped (#166).**  After D155 the two
longest lines of `explain` on the 1000-table replay were the baselines `--suggest-properties`
writes: `no_access anon except ...` (330 clauses) and `least_privilege` (a clause per role and table,
about 192,000 characters).  Both now group the tables by their exact set of commands, in the order
first met (`english._by_commands`): one clause per role and set, `anon may only read 304 tables, a,
b, c, d, e and 299 more`; `explain` passes `short` unless `--all`.  The grouping applies with
`--all` and in the LLM loop's approval text as well, where it only shortens the sentence; the cap
does not (`prop(.., short=False)` by default).  The terse rendering is not capped: it is the spec
(`mls fmt`, round trip `parse(render(spec)) == spec`), and a shortened one would lose the data.
- *Tests:* `tests/test_long_output.py::test_baseline_lists_are_grouped_and_capped`, `tests/test_english.py`.

**D157. `explain` writes a `least_privilege` as a heading and one line per role (#167).**  D156's
grouping left the property one sentence of every role's clauses (12 roles: about 5,400 characters).
In `explain` it is now `No role gets more than declared:` followed by a line per role, its command
sets each with its tables (`english.least_privilege_lines`: `anon: read on 304 tables (a, b, c, d,
e and 299 more); no access to f`).  `english.prop` keeps the one-sentence form for the other
readers (the LLM loop's approval text, `generate`'s summary).  A `no_access` with several roles has
one set of exceptions for all of them, so it has no per-role split.
- *Tests:* `tests/test_long_output.py::test_baseline_lists_are_grouped_and_capped`.

**D158. A plpgsql `select e into v;` with no `from` is the assignment `v := e` (#168, part 1).**  On
the customer's schema one definer helper, `declare v boolean; begin select exists (select 1 from
members m where ..) into v; return v; end`, guarded about 300 tables; import stopped at the `select
.. into`, so 1194 of 1201 refutations of a strict `no_access anon` were at level `opaque`.  Without
a `from` the select returns exactly one row, so it means what the assignment means
(`lift._select_into`, in `plpgsql_body`'s loop).  A `select .. into` with a `from` stays unread: with
several rows it keeps the first, which a scalar subquery would refuse, so no expression of ours is
equivalent; so do several columns and an undeclared variable.  The issue's other parts (a declared
meaning checked by `mls test`, a cost line per opaque helper) are separate decisions.
- *Tests:* `tests/pg/test_lift.py::test_a_plpgsql_select_into_without_from_is_an_assignment`,
  `tests/templates/test_adopt.py::test_a_select_into_membership_helper_is_read_inline` (the strict
  `no_access anon` on the helper's table is proved with no opaque block).

**D159. A table named only in a comment of a definer function's body is no bypass path (#170, part
3).**  On the customer's project a `bypass` finding said a definer function reached a table its body
named only in a comment.  `catalog.bypass_paths` still narrows candidates in SQL by a match on the
whole body, then re-checks each in Python on the body with its comments blanked
(`catalog.without_comments`: `--` and nested `/* */`, outside quoted strings, quoted identifiers and
dollar-quoted text); `writes` is read the same way, and `reach._plain` uses it too (its regex took a
`--` inside a string for a comment).  String literals keep counting: a definer function may
`execute` a string, and dropping them would hide that path, which is the unsafe direction for a
hardening check.  The issue's proposal of a full parser (libpg_query) is not adopted for this: the
scan only has to tell comments from code, and a new compiled dependency is not needed for that.
The one-level caller match (a definer function naming another) is unchanged.
- *Tests:* `tests/pg/test_reach.py::test_comments_are_blanked_and_quoted_text_kept`,
  `tests/templates/test_bypass.py` (`mentions_docs()` names `docs` only in comments and is not found).

**D160. The proof report opens with what depends on each opaque helper (#168, part 3).**  On the
customer's schema one helper carried 1194 of 1201 refutations, and nothing in the report said so.
`report.opaque_costs` groups the spec's opaque blocks by the functions their SQL calls
(`helper_calls`: less SQL's own forms and the calls `Adapter.ctx_sql` compiles context values to, so
`auth.uid()` is no helper; a block calling none is its own group) and counts, per group, the
refutations of level `opaque` whose `opaque_deps` meet it (the ones that need a block to return
true; an unconditional or conditional refutation stands whatever the block returns) and the PROVED
properties whose `conditional_on` meets it.  Markdown: a section `## What depends on opaque blocks`
before the assumptions, most refutations first, five lines unless `--all`; JSON: `opaque_costs`.
The lines state facts and no advice ("inline it or declare its meaning", as the issue asked, is a
judgment the engine/content split proposed separately would move out of the engine); `lint`'s
shared-opaque finding stays as it is.  The issue's part 2 (a declared meaning checked by `mls
test`) is not decided here.
- *Tests:* `tests/props/test_report.py::test_what_depends_on_each_opaque_helper`.

**D161. `tenant_isolation` and `column_immutable` take a selector (#169, part 2).**  The customer's
question "does every table with `team_id` keep tenants apart?" took a property per table.  The two
templates that are a table and a column now share `SelectedProp` (`table` | `applies_to`, `from`,
validated as `RuleBase` is), and `selectors.expand_property_selectors` runs right after the rules'
expansion in `check_spec`: one property per governed table matched, id `<id>.<table>`, `from` the
selector property, the original path for every error (`Checker(.., prop_paths)`).  As for rules
(D48), nothing downstream sees a selector; no match is an error.  Terse: the table's place takes
`applies_to sel`, an expansion shows `TABLE from ID`.  `explain` states the selector once and the
property as on its first table, since the lines would differ only by the table (300 of them on the
customer's schema).  The other templates that name one table (`write_subset_read`, `must_allow`,
`custom`, `always_on_update`, `changes_only`, `role_separation`) keep `table`: their predicates name
columns of one table and nobody has asked; extending `SelectedProp` to them is mechanical.  The
engine expands what the user states; choosing to state it for a tenant column is the content side
of the issue, not decided here.
- *Tests:* `tests/spec/test_selectors.py::test_a_property_selector_expands_to_one_property_per_table`,
  `::test_a_property_selector_error_reports_under_the_selector_property`.

**D162. `mls depends --column C` (#169, part 1).**  The customer's questions were "does what role R
reaches on T depend on `team_id` at all?", across 300 tables.  `depends.py` asks the solver, per
governed table with C, role (`bounded_roles` by default) and command, whether two rows equal on every
other column (`net_terms` on images `r`/`old`/`new` and a renamed copy `r2`/`old2`/`new2`;
`net_terms(.., images=)` and `guard_terms(.., old, new)` take the names) can be one admitted and the
other not.  Answers: `no access` (no row at all; no permissive policy skips the solver),
`independent`, `dependent`, `opaque` (dependent, but independent once no block may return true,
`unknown_opaques`; the blocks named, invariant 4), `unknown`.  The issue's wording, "some row is
admitted whatever C is", needs a quantifier over C's values; the pair question is exact and
quantifier-free, and the other question is `tenant_isolation` with a selector (D161).  The output
groups tables with equal answers (count and first five unless `--all`), states facts only (no
ranking, no advice: the engine side of the engine/content split the issue follows), and has
`--json`.  A command of its own, not a lint mode: it answers a question the user names, and lint
findings are things nobody asked about.  The sign-up fact (part 3) is not decided here.
- *Tests:* `tests/test_depends.py`.

**D163. An opaque block may declare its meaning; `mls test --meanings` compares it with the SQL
(#168, part 2).**  Some helpers will never be read inline (a loop, dynamic SQL), and the tool's
verdicts on hundreds of tables then rest on an unknown predicate.  `Opaque.means` is a predicate
of the fragment over the block's own columns, context values and base relations (no `in_group`,
`now_between`, old/new, nested blocks: `check.check_meaning`, checked on each of the block's tables
with a scope that allows column-keyed and negated memberships, since it is never compiled into a
policy).  The encoder keeps the block's symbol and adds, per occurrence, `T ↔ T(means)` and
`F ↔ F(means)` (in `opaque_axioms`, so not a use): occurrence, `needed_opaques` (freeing drops the
meaning) and the report's block list work unchanged, so a proof through a meaning is still
conditional on the block and the report states the meaning as the assumption (invariants 4, 5).
Under `unknown_opaques` a block with a meaning stays its meaning, so a refutation through it is
`conditional`, not `opaque`.  The compiled policies still run the SQL: the meaning never weakens
enforcement, it only lets the proofs speak.  Checked, not trusted blindly: `mls test --meanings
--dsn DSN` (`pg/meanings.py`) needs a database with the SQL's functions, so it runs on the user's
schema-only copy, inside one transaction that is always rolled back, rows from the harness's
`ValueGen`, as the connecting user (the meaning's lookups as plain subqueries,
`SqlCompiler(plain=True)`, since MLS's helpers are not deployed there), comparing (T, F) pairs
exactly.  Considered and not taken: recording in the spec that a meaning was checked (a hash) and
refusing unchecked ones in proofs; the inlined-helper precedent (D73: assumed, stated, checked by
drift) is the same trade, and a check result stored in the spec would go stale silently.  Adapters
whose context is the session's role or a deployment function (`pg_roles`, `trusted_function`) are
refused by the check: it cannot set their context through settings.  Lean: known gap.
- *Tests:* `tests/templates/test_meanings.py` (round trip, checker, proofs and report without
  Postgres; on Postgres a right meaning agrees with a plpgsql loop helper and a wrong one fails with a
  counterexample, nothing written stays).

**D164. A bypass function's finding states what its filters read (#170, part 2).**  On the
customer's project a definer function `anon` could call picked rows by a user id from its
arguments, and the finding said only that it bypassed the policies.  `pg/funcfacts.py` reads the
body (comments stripped, D159): each `select` / `return query` / `perform` / `update` / `delete`
statement becomes `exists (select 1 from ... where ...)` for the lifter's parser, whose `where` and
join conditions give the comparisons on the table's columns, each other side classified as a
parameter (by name, or `$n`), a session value (a call `Adapter.ctx_sql` compiles a context value
to, so `auth.uid()` is `@uid`; `current_setting` is "a setting"), another table's column, a body
variable or a constant; an `insert ... values` gives each column's source.  `lint`'s bypass
finding appends one sentence per fact (`catalog.bypass_paths` now carries the body, language and
parameter names).  Facts only: "picks rows by a caller-supplied id" as a risk, and its ranking, are
content (the API-functions pack).  A statement the parser cannot read is counted, not guessed.
Not adopted: libpg_query (as in D159: a scan good enough for these facts, no new dependency); the
facts are not proofs and the functions are not yet in the model (the issue's part 1).
- *Tests:* `tests/pg/test_funcfacts.py`, `tests/templates/test_bypass.py::test_the_lint_states_what_a_bypass_functions_filter_reads`.

**D165. Triggers are in the spec, as a table assumption (#170, part 4).**  A hand-written trigger
was a drift `foreign` line and an import note; the spec, the reports and the lint's membership check
never saw it, though a definer trigger is a write path.  `TriggerAssumed`, `{"trigger": "<name>
<timing> <events> <level> executes <f>() [definer] [writes t1, t2]"}` (`model.TRIGGER`), is written
by import for every trigger on a governed table that is not MLS's own (function `mls_*`) and that it
does not read as a rule (`reach.trigger_assumption`: the head from `pg_get_triggerdef`, `writes` from
`body_reach`, comments ignored).  An assumption, not a construct: the proofs still do not model
triggers (D138's report line stays), so stating it is what the spec can honestly do, in the same
place as the other things the proofs take on trust (`inlined`, `bypass`).  Drift compares its head
(name, timing, events, level, function) with the live definition and replaces the `foreign` line
with `assumed` or `differs`; it does not compare the function's body (`writes`, `definer` are what
import read, as `inlined` records an md5; a body check can follow).  `lint.trigger_writers` adds to
the membership findings (level `opaque`): a `definer` trigger writing a relation's table, with the
roles whose permissive policies admit one of its events, so the definer-writer of D145 now covers
triggers without `--dsn`.  Considered: a `triggers` section of the spec with its own syntax; the
assumption carries the same facts and every consumer of assumptions (report, explain, grouped
lines, terse) already handles a new kind.
- *Tests:* `tests/templates/test_adopt.py::test_a_definer_trigger_is_in_the_spec_and_in_the_membership_check`
  (import, drift `assumed`, lint), `::test_import_of_the_brownfield_fixture` (its `tasks_touch`).

**D166. Functions a role can call are read from the catalog, not recorded in the spec (#170, parts 1 and 3).**
#170 asked for functions "in the model", so that `roles`, `prove` and `depends` cover "role R can
call F, which reaches T".  A definer function reaching a governed table is a bypass path (D54), and
import deliberately never assumes one: an unassumed path stays drift `hardening`, which is the
signal that it needs a decision.  Writing every such function into the spec (as D165 does for
triggers, which were only `foreign` lines) would turn that signal into an `assumed` line without
anyone deciding, and the proofs could still not model its body.  So the catalog is read where the
question is asked: `mls roles --dsn` adds per role the functions it may call (`roles.function_reach`
over `catalog.bypass_paths`, with D164's filter facts), and `mls depends --dsn` lists the functions
reaching a table with the column and whether their filters compare it (`depends.function_uses`).
`prove` is unchanged: its report already states the assumed paths, and an unassumed one is drift's.
Part 3 (a real parser, e.g. libpg_query): not taken.  Comments are blanked (D159) and the filter
facts parse statements with the lifter's parser (D164); a string literal still counts as a
reference because dynamic SQL executes strings, and a new native dependency is not worth the
remaining false positives.
- *Tests:* `tests/templates/test_bypass.py::test_roles_and_depends_name_the_functions_a_role_can_call`.

**D167. Roles anyone can obtain are a stated identity fact (#169, part 3).**  `Identity.open`
(terse `identity A { .. } open r1, r2`) names the roles anyone can get a session of without a
grant (an open sign-up).  It is generic (no platform concept; on Supabase it is GoTrue's sign-up
setting, which the database does not hold, so import never writes it).  Facts only, as #171 asks
of the engine: `english.open_line` states it with the identity assumptions (report, explain, diff),
`mls roles` adds it to the role's line, and no proof, lint finding, level or `--fail-on` reads it;
weighing `authenticated` like `anon` when sign-up is open is for a content pack.  Considered: a
table assumption (it is about sessions, not tables) and a context-value flag (it is about roles).
- *Tests:* `tests/test_roles.py::test_a_role_anyone_can_obtain_is_stated`.

**D168. The engine states facts; judgments are content packs (#171, phase 1: lint).**  This reverses
the parts of D141, D142, D145, D147 and D148 that put judgments in the engine: lint's kind order as
"severity" (D142), the unconditional-first cap (D148), the policy-name hint (D141), the drift and
`search_path` fix lines (D145, D152's "pin it"), the claim fix and checklist wording (D147) and the
inline-helper hint (D153).  The facts, the levels (they say how a finding was established, not how
much it matters) and the `--fail-on` mechanism stay.  `mls.packs`: a pack is TOML (stdlib
`tomllib`, comments, readable by an LLM), validated by pydantic with actionable errors; it orders
(`ranking.kinds`, `levels`, `show_first`, `by_fact`), annotates (`[[annotations]]`: a template over
the finding's `facts`, guarded by `when`/`unless`, repeated by `each`, joined by `sep`) and sets
the default gates (`fail_on`).  `Finding.facts` is what a template may read; `Finding.notes` what the
pack attached; `to_dict` keeps them apart (`message`/`facts` vs `annotations`).  The built-in
`default` pack reproduces the earlier output, with one change: the bypass line's `mls drift prints
the fix` now follows the facts (`; ...`) instead of sitting after `used by ...:`, since an
annotation is appended, never spliced.  The LLM loop's hints use the default pack.  Without a pack
kinds come by name and each in the order found: an order had to be chosen, and alphabetical claims
nothing.  Considered: YAML (a dependency), Python plugins (not readable or safe to load from an
LLM), annotation slots inside messages (every message would become a template).  Next phases:
properties and `mls suggest` from packs; the tenant pack (#172); the API-functions pack (#173).
Drift's `(fix: ...)` lines stay for now: they are the "allowed alternative" invariant 7 asks of a
failing check, not a judgment about importance.
- *Tests:* `tests/props/test_lint.py` (`dp` = the default pack; `test_without_a_pack_...`,
  `test_a_user_pack_adds_ranking_annotations_and_a_default_gate`, `test_a_pack_error_...`).

**D169. Packs carry properties; `mls suggest` proposes what the pack chooses (#171, phase 2).**  The
generators `mls suggest` had (D143: `no_access` baseline, `least_privilege` of today's grants,
`tenant_isolation` where a select policy reads a membership) stay engine code, since each is a
computation over the spec; which of them to propose, and the advice on a `no_access` exception, is
the pack's (`[suggest] generators`, `exception_note`; the `default` pack keeps all three and the
advice, `--pack none` proposes nothing).  A pack's `[[properties]]` are terse property lines with
`{param}` placeholders, `[params]` describing each, filled by `--param NAME=VALUE`; a value must be
an identifier, so filling cannot change the template's syntax (no injection of other clauses).
Terse, not JSON, because it is what an LLM and a reader of the pack already read, and it is parsed
by `syntax.parse_section` with the spec's own errors.  `mls prove --pack` proves them with the spec's
properties without writing the spec, names them in the report (`Properties .. come from content pack
..`) and in JSON (`pack`, `pack_properties`); `ranking.properties` orders the refuted properties of
the named templates first (`report.ordered`); without it the spec's order.  `import
--suggest-properties` uses the default pack.
- *Tests:* `tests/test_suggest.py::test_a_pack_adds_a_property_template_to_prove_and_ranks_it`,
  `::test_suggest_proposes_what_the_pack_chooses`.

**D170. The tenant-isolation pack (#172) and the report's pack hooks.**  Built-in
`packs/tenant_isolation.toml` (extends `default`): params `tenant_column`, `membership`, a property
`TENANT tenant_isolation applies_to has_column(..)` for all four commands; strict only (the
"baseline excepting today's violations" mode of the issue is not offered: `tenant_isolation` has no
exceptions, and a pack that added a baseline would need a construct, for a mode whose point is to
hide today's violations).  To rank and word a refuted property, packs got (1) the annotation kind
`refuted`, attached in the proof report (`report.pack_notes`, `> <pack>: <text>`; JSON property
`annotations`) with facts `id, template, table, roles, open_roles, open` (`report.refuted_facts`;
`ObligationResult.role` is new, from the obligation's encoder) and an optional `template` filter;
(2) `ranking.properties_first_if` and, for lint, `ranking.first_if` (true first; `by_fact` is false
first); (3) `--param` values readable by any annotation.  Sign-up weighting is `identity.open`
(D167) read only by this pack: the `open` fact on refuted properties and on `exposure`/`membership`
findings.  Not done: sensitivity hints (no engine concept of a sensitive table yet; table `tags`
could carry one).
- *Tests:* `tests/test_packs.py` (the acceptance: refuted, first, counterexample from another
  tenant; no pack: only `depends`' fact).

**D171. Packs derive findings; the API-functions pack (#173, closes #171).**  #173's judgments are
not annotations of an existing finding but findings of their own ("caller-supplied identity",
"callable writer").  A pack's `[[findings]]` makes one from each engine finding of kind `from`
whose facts meet `when` (all true) and `unless` (all false): a new kind name (not an engine kind),
an optional level, a text over the facts; `lint.derive` builds them after the engine's,
`Finding.source` names the pack (JSON `source`: `engine` | `pack <name>`), and ranking,
annotations and `fail_on` may name the new kinds (`packs._read` validates names after reading the
parents).  The engine side is facts only: `bypass` findings carry `function`, `visitor_callers`,
`open_callers` and, from `funcfacts`, `parameter_compares`, `session_compares`,
`parameter_filter`, `reads_session`, `unread` (`lint.function_filter_data`).  Built-in
`packs/api_functions.toml` (extends `default`).  Not done from #173: properties over callable
functions (functions are not in the model, D166), and the `search_path` fix line stays in
`default` (moving it would change the default output, which #171 keeps).  Conditions are flat
fact names, not an expression language: enough for these judgments, and nothing to evaluate.
- *Tests:* `tests/test_packs.py` (`test_the_api_pack_...`), `tests/templates/test_bypass.py::
  test_the_api_pack_through_lint_on_the_database`.
