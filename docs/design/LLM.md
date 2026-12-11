# The LLM loop: internals and evaluation

For contributors.  How `mls generate` works inside (the user's view is GUIDE §12), then how
`mls eval --llm` measures it: the corpus in `evals/cases`, its format, the metrics, and every
measured run.

## The loop, step by step

0. **Pass 0 — relations** (#28).  The model gets the language reference, the skeleton (identity,
   roles, tables, relations, hierarchies, opaques; the spec's `$comment` is an author's note and is
   not shown) and the contract of a `relations { relation ... }` section (or the schema of
   `{"relations": {name: relation}, "notes": ""}`), then the requirements, and answers with the
   relations the requirements need that the skeleton lacks, usually none.  A verbatim restatement
   of a skeleton relation is dropped; the same name with another definition is an error at
   `$.relations.<name>`; then the skeleton with the new relations goes through `check_spec`, so a
   hop through a column that is not a key is refused at its `through[i].value` with the fix.
   Errors go back to pass 0 within the repair budget; if they remain the loop ends `invalid`
   before pass 1.  The new relations join the skeleton both following passes are shown, after the
   skeleton's own, and `--out` writes them there.  Pass 0 is skipped when the loop starts from
   given rules or properties (the repair benchmark): they already name their relations.  The
   reason it exists: an import reads a membership table as a relation but not a path through
   keys, and on the Supabase starter the requirement about tasks needs `team_members . projects`
   (GUIDE §3).
1. **Pass 1 — properties.** The model gets the language reference, the skeleton (with pass 0's
   relations) and the output contract, then the requirements.  The contract is the grammar of a
   `properties { ... }` section and three examples (the default, terse syntax; below) or, with
   `--syntax json`, the JSON Schema of `{"properties": [...], "notes": ""}`.  It answers with properties and their plain-English
   descriptions: the approval artifact.
2. **Pass 2 — rules.** Same material, the contract of the rules (a `rules { ... }` section, or the
   schema of `{"rules": [...], "notes": ""}`), the same requirements; it never sees pass 1 (both
   see pass 0's relations: they are vocabulary, not an answer to grade against).
3. **Check.** Skeleton + rules + properties are validated (pydantic), checked (`mls check`:
   types, fragment, relation shapes) and the compiler's soundness obligations are run.  Every error
   carries a JSON path and a fix; errors under `$.properties` go back to pass 1, the rest to pass 2.
4. **Prove.** `run_all`.  Each refuted property goes back to the rules pass as its English
   statement, the failing obligation and the counterexample scenario in English, followed by the
   lint findings of the rule set (subsumed, redundant or contradictory policies, dead column
   rules) under a *Hints* heading, hygiene the model may act on, never a violation; a rule set
   that proves is never sent back for a finding.
5. **Repair budget.** `--max-repairs N` bounds the total number of repair requests (structural,
   checker, proof).  When it is spent: `invalid` if the spec still does not check, `escalated` if
   properties are still refuted (each with its scenario and the rules pass's notes, for a human to
   decide whether the rules or the property is wrong), otherwise `proved`.

Prompts: `src/mls/llm/prompts.py`.  The stable part (role, language reference, skeleton, schema) is
the system prompt and is cached; requirements and feedback follow.

## Fixed rules

A skeleton may already have rules: `mls import --policies discard` writes the
CHECKs and FK-shaped inclusions it read.  Passes 1 and 2 are shown them after the schema, under
*Rules the spec already has (read from the database)*, as JSON or as a terse `rules { ... }`
section, with the instruction not to restate or reuse them and the first free id (`number your
rules from R3`).  Step 3 checks the model's rules followed by the fixed ones it did not restate
verbatim; a model rule with a fixed rule's id, or its name on the same table, is an error at the
model's own path, so the feedback and its line:col point into the answer.  `mls eval` passes no
fixed rules (a case's skeleton is its reference without the rules), so the corpus is unaffected.

## The syntax flag

`--syntax json|terse` on `mls generate` and `mls eval --llm` chooses what the passes answer in.
With `terse` the system prompt carries the language reference in terse notation, the grammar and
three complete examples (`src/mls/llm/terse_prompt.py`; they parse, check and prove, and share no
table with the corpus) instead of the JSON Schema; the skeleton is shown in terse; the answer is
one `rules { ... }` or `properties { ... }` section, read with the same tolerance as JSON (a
fenced block, else the first section at a line start with balanced braces, else the whole text;
the prose outside it is the notes).  Repair requests quote the section as the model wrote it
and every checker error names the line and column in it and the offending line, so a
syntax error reads `at $.rules[0] (2:111: R1 policy ...): expected a term ..., found '='`.
Counterexample feedback is unchanged: English and scenarios.  The grader sees the
same JSON shape either way; transcripts keep `spec_terse` either way; `--out x.mls` writes the
terse spec.  The default is `terse`: on the eval corpus it scores as well as JSON or better, at a
third fewer output tokens ("The two syntaxes", below).

## Decoding

Decoding is not constrained by the schema: the API's structured outputs reject recursive schemas
(the predicate grammar is one) and a free-form envelope forces nested values to scalars.  The
answer is parsed tolerantly (bare JSON, a ```json``` fence, or the first JSON object in prose) and
validated locally; an unusable answer keeps the previous one in the next repair request.  When the
rules pass returns its rules unchanged after a counterexample, the loop stops and escalates: the
model is standing by its rules, usually because it judges the property wrong, and more rounds
would only repeat the exchange.

## Running the evals

    export ANTHROPIC_API_KEY=...            # or `ant auth login`; never commit it
    mls eval evals/cases --llm --transcripts out/   # metrics over the corpus
                                                    # (each transcript carries the generated spec as
                                                    # `spec_terse`, one line per rule and property, D44)
    mls eval evals/cases --llm --repair             # start from each case's (mutated) rules
    mls eval evals/cases --llm --syntax json        # the passes answer in JSON (the default is terse, D50)
    mls eval evals/cases --mutate evals/cases/synthetic   # regenerate solver-graded mutants

The default model is `claude-opus-5-5` with effort `high`; server-side refusal fallbacks are on
(`fallbacks: "default"`).  `MLS_LLM_SCRIPT=<json file>` replaces the model with a scripted client
(a list of answers): this is how the tests and offline runs work, and no network call is made.

## Eval case format

```json
{"id": "hd_good", "origin": "seed",
 "requirements": "Customers open support tickets ...",
 "expected_properties": ["A ticket is visible only to its customer and to agents of its organization.", "..."],
 "reference_spec": "specs/hd_good.mls.json",
 "expected_verdicts": {"P1": "PROVED", "...": "..."},
 "expected_loop": {"status": "proved"}}
```

`skeleton` (optional) overrides the schema given to the passes (default: the reference spec
without rules and properties).  `withheld_relations` (optional, #28) names reference relations
the skeleton leaves out, for pass 0 to write; a repair benchmark keeps them (it skips pass 0).
The grader matches a generated relation to the reference's by definition, not by name
(`llm/grade.py:align_relations`: base relations first, then composed ones over the renamed
bases), so `team_of` for the reference's `member_of` is not a difference.  `expected_loop.status` defaults to `proved`: requirements are
self-consistent, and what the reference properties say about the generated rules — REFUTED
included — is `expected_verdicts`.  Synthetic cases carry `origin: "synthetic"`, `base_case`,
`mutation`, the base reference inline, `start_rules` (the mutant rules) and `mutant_verdicts`;
they are repair benchmarks (`--repair`) and are skipped otherwise.  Cases whose reference does not
check (`expected_check_errors`) are checker cases and are skipped by `--llm`.

## Metrics (`mls eval --llm`)

| Metric | Meaning |
|---|---|
| outcome_match_rate | status equals the expected status (`proved` unless the case says otherwise) |
| spec_correctness_rate | outcome match, the reference properties have their expected verdicts on the generated rules, and every role can do exactly what the reference lets it do (net-effect diff + grant diff, D38) |
| net_equivalence_rate | the net-effect part alone |
| equivalence_rate | layer-by-layer equivalence (access, integrity, grants): informative only |
| reference_properties_hold_rate | the reference properties, re-based on the generated rules, have their expected verdicts |
| mean_repair_rounds | repair requests per case |
| human_escalation_rate | cases ending with at least one escalation |

The corpus: 36 seed cases in 15 schema families (`evals/make_cases.py` plus the hand-written
originals; 35 are generation cases, one is a checker case) and the solver-graded mutants of every
seed case (`evals/cases/synthetic`, 221 cases; mutation score 75 %, 221 of 295 mutants detected,
2026-11-05; a mutant counts as detected when a property the base proves no
longer proves — the lower-bound template `must_allow` (D40) is what makes a dropped grant count).
On 2026-11-13 (#24) `st_self_grant` and its three mutants were retired: its reference read the
membership relation in a policy on the membership table, which Postgres refuses at query time
("infinite recursion detected in policy", FINDINGS) and the checker now refuses, so the case had
no valid reference.  The corpus is now 35 seed cases and 218 mutants; the figures of the runs
below are those of the corpus at the time.

On 2026-11-15 (#28) family F12 added three seed cases whose skeleton lacks the reference's
relations, for pass 0: `pj_no_relation` (`pj_good` without its base relation) and `tt_good` /
`tt_comments_public` (teams, projects, tasks, comments: a base relation and two composed ones,
none in the skeleton; in the second every signed-in user reads every comment, so the reference's
comment isolation is REFUTED on the generated rules).  The corpus is now 38 seed cases and 229
mutants (mutation score 75 %, 229 of 306).  `tt_*` has two undetected mutants by design:
dropping the projects or the tasks read policy changes nothing, because the composed relations'
hop-visibility policies (D56) already let a member read the projects and tasks of their teams.
Writing the first refuted property over a composed relation also found a bug: the counterexample
renderer read a composed relation as a table's (key, value) pair and crashed; it now lists the
base relation's pairs, the hop rows being listed already (`props/scenario.py`).

## Measured (`claude-opus-5-5`, effort high, max 3 repairs)

| Metric | Seed corpus, 2026-11-02, before `must_allow` | Seed corpus, 2026-11-03, with `must_allow` (D40 as amended) |
|---|---|---|
| outcome_match_rate | 1.0 | 1.0 |
| spec_correctness_rate | 1.0 | 0.93 |
| net_equivalence_rate | 1.0 | 0.93 |
| equivalence_rate (layer by layer) | 0.77 | — |
| reference_properties_hold_rate | 1.0 | 1.0 |
| mean_repair_rounds | 0.1 (three cases needed one round) | 0.13 (four cases needed one round) |
| human_escalation_rate | 0.0 | 0.0 |

The 2026-11-03 run: 64 API calls, about 200k output tokens.  The two failures are not proof
failures: the marketplace hand-over case, where the model pins the listing id by its own property
(the judgement call of the repair benchmark below), and the project case, where the text said
"may move it to any project" and the reference also kept the assignee fixed; the text now says
so, and the case passes when rerun on its own (0 repair rounds).  Both were visible only as net-effect differences, with the reference properties
holding.

Repair benchmark (`--repair`, every synthetic case, same model and settings):

| Metric | 2026-11-02, 100 cases, before `must_allow` | 2026-11-03, 194 cases, with `must_allow` (D40 as amended) |
|---|---|---|
| outcome_match_rate | 1.0 | 1.0 |
| spec_correctness_rate | 0.99 | 0.96 (187/194) |
| net_equivalence_rate | 0.99 | 0.96 |
| reference_properties_hold_rate | 1.0 | 0.98 |
| mean_repair_rounds | 1.02 (98 cases one round, 2 cases two) | 1.07 (181 one round, 12 two, 1 three) |
| human_escalation_rate | 0.0 | 0.0 |

The mutant rules refute the model's properties and the counterexample in English is enough for
the repair.  The 2026-11-02 run (202 API calls, about 529k output tokens, 218k input tokens plus
1.2M cache reads) had one failure, a judgement call the net diff makes visible: the model's
property set pinned the listing id and its repair enforced it, while the reference leaves the key
writable because the text says nothing about it (FINDINGS).  The run also removed 16 synthetic
cases whose mutation had only dropped a planted leak (nothing to repair; see D39).

The 2026-11-03 run (402 API calls, about 1.24M output tokens) had seven failures, none a wrong
proof or an escalation: two are the listing-id judgement call again (both marketplace hand-over
mutants); one was a corpus leak — the skeleton carried the spec's `$comment`, which for a
bad-reference case names the planted defect ("classroom where students see unpublished
assignments"), and the model duly fixed the leak instead of reproducing it (the comment is no
longer shown); four were sentences that admit two readings, which the model's notes named
exactly: whether an invite may be created already expired (twice: write ⊆ read says no, the
reference said nothing), whether an assignee may hand a task over, and whether "see which groups
they belong to" is about the groups table or the membership rows.  The texts now say (FINDINGS),
and the five mutants plus the six seed cases of those families were rerun on their own: all
eleven pass (the mutants in one round, the seeds in none; 22 API calls).  The listing-id
judgement call was then settled the same way, after it had recurred in three runs: the text says
a listing keeps its id and the marketplace references pin it (a transition rule and a
`column_immutable` property; three new mutants, 197 in all).  The whole family rerun — 3 seeds,
23 mutants, 55 API calls — scores 25/26: the one failure is a new choice of the model's, named
in its own notes as such (a transition rule that lets a hand-over change nothing but the seller,
"drop R11 if combined edit-and-handover in one update must be allowed"); the text does not
suggest it and was left alone.

After these runs the properties prompt gained `must_allow` (D40).  The first re-measurement
(2026-11-03, same model and settings) scored 24/30: outcome match 0.87, spec correctness 0.80,
net equivalence 0.87, mean repair rounds 0.57, escalation rate 0.13.  Four failures were one
defect in D40's first semantics — the written image's CHECKs were part of the goal, so a lower
bound that did not restate them was refuted by a CHECK and the rules pass escalated or dropped
the CHECK (FINDINGS) — one was the primary-key judgement call of the repair benchmark, and one a
reading of "may move it to any project".  D40 was amended (the written row is assumed valid) and
the corpus re-measured: the table above; then the repair benchmark, also above.

### The two syntaxes, 2026-11-05 (`claude-opus-5-5`, effort high, max 3 repairs)

The whole corpus run once with each syntax on the same day, the same model and settings, the
same requirement texts (the selector family `st_*` had been added since the runs above, so the
corpus is 35 seed cases and 221 mutants):

| Metric | Seed, JSON | Seed, terse | Repair benchmark, JSON | Repair benchmark, terse |
|---|---|---|---|---|
| cases | 35 | 35 | 221 (220 measured) | 221 |
| outcome_match_rate | 1.0 | 1.0 | 0.995 | 0.995 |
| spec_correctness_rate | 0.914 (32/35) | 0.914 (32/35) | 0.968 (213/220) | 0.986 (218/221) |
| net_equivalence_rate | 0.914 | 0.914 | 0.973 | 0.991 |
| reference_properties_hold_rate | 1.0 | 1.0 | 1.0 | 1.0 |
| mean_repair_rounds | 0.23 (8 cases one round) | 0.26 (9 cases one round) | 1.02 (217 one, 3 two, 1 three) | 1.05 (212 one, 8 two, 1 three) |
| human_escalation_rate | 0.0 | 0.0 | 0.005 (1 case) | 0.005 (1 case) |
| API calls | 78 | 79 | 446 | 452 |
| output tokens | 248k | 163k | 1.41M | 0.90M |
| input tokens (uncached + cache reads) | 34k + 467k | 23k + 235k | 457k + 4.07M | 279k + 1.97M |

The seed failures are the same three cases in both syntaxes, and none is about the syntax:
`st_good` and `st_files_forgotten` because "Memberships are read-only to users" was read as a
grant (the model wrote a select policy on memberships where the reference has only the implicit
membership lookup), and `st_self_grant`, a bad-reference case whose text asks for self-granted
memberships and whose leak the model declines to reproduce in both syntaxes (it denies the
insert and update instead), the same behaviour as the classroom leak of 2026-11-03.  The
sentence now says "Users never change memberships, and there is no membership listing: the
membership lookup is all they get"; the two reworded seed cases pass in both syntaxes with no
repair round.  The repair benchmark's extra JSON failures are three mutants of those two cases
(the old sentence), the three `st_self_grant` mutants in both syntaxes, one JSON-only judgement
call (`sd_good__drop_R2`: the model added an id-immutability transition "read into the
requirement", named as such in its notes; left alone), and one JSON case that did not run at all
(an API credit error; "220 measured").  Rerun with the reworded sentence, the five `st_good` /
`st_files_forgotten` mutants pass in both syntaxes, and the unrun JSON case passes, all in one
repair round (22 API calls); that brings the benchmark to 217/221 for JSON and 218/221 for
terse.  In terse the model wrote valid sections at the first attempt in every case; no repair
round was spent on syntax.

Decision (D50): the default syntax is `terse`.  The proved and net-equivalent rates are not
worse than JSON's on either corpus (equal on the seed cases, one case better on the benchmark
after the reruns, a judgement call), inside the run-to-run spread recorded above (two to four
cases between runs of the same corpus), and the token cost is a third lower.  The run cost
about 2.7M output tokens in all; the transcripts are not committed.

Seed run: 63 API calls, about 158k output tokens and 87k input tokens (most of them cache reads).
This is the third run: the first two found a schema-decoding problem (D37), ambiguous requirement
sentences and three reference bugs, which were fixed in the corpus, not by tuning to the model
(FINDINGS).  A run over the same cases is not a free re-measurement: the model's choices vary
between runs on sentences that admit two readings, so a failing case should be read, and its
text made precise, before the number is believed.

### The relations pass, 2026-11-15 (`claude-opus-5-5`, effort high, max 3 repairs, terse)

The whole corpus with pass 0 (#28): 38 seed cases (37 generation cases and one checker case,
skipped) and 229 mutants.

| Metric | Seed | Repair benchmark |
|---|---|---|
| cases | 37 | 229 |
| outcome_match_rate | 1.0 | 1.0 |
| spec_correctness_rate | 1.0 (37/37) | 1.0 (229/229) |
| net_equivalence_rate | 1.0 | 1.0 |
| reference_properties_hold_rate | 1.0 | 1.0 |
| mean_repair_rounds | 0.16 (31 cases none, 6 one) | 1.05 |
| human_escalation_rate | 0.0 | 0.0 |
| API calls | 117 | 469 |
| output tokens | 191k | 922k |
| input tokens (uncached + cache reads) | 26k + 353k | 290k + 2.33M |

Pass 0 added relations in exactly the three cases that withhold them, and nothing in the other
34: `pj_no_relation` got `member_of = project_members(user_id, project_id)`, both `tt_*` cases the
base relation and both composed paths (`tt_good` named them `project_of` and `task_of`, which
`align_relations` matched to the reference's `in_project` and `in_task`).  Its answer never
needed a repair round.  It cost one call per seed case (37 of the 117) and is skipped by the
repair benchmark, whose calls are as before.

Every case is correct, against 32/35 and 218/221 on 2026-11-05.  The three seed cases that failed
then were fixed in the text or retired since (the `st_*` sentence, `st_self_grant`), so this is
the first run on a corpus with no known ambiguous sentence, not evidence that pass 0 improves the
other two passes; the run-to-run spread recorded above (two to four cases) still applies to the
next run.  The transcripts are not committed.
