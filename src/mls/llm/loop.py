"""The loop (D16): pass 0 completes the schema with the relations the requirements need (#28),
pass 1 writes properties, pass 2 writes rules without seeing pass 1 (both see pass 0's
relations); the checker and the solver judge; check errors and counterexamples (as English
scenarios) drive a bounded number of repair rounds; what is still refuted goes to a human as
scenarios."""
from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from pydantic import BaseModel, TypeAdapter, ValidationError

from mls import english
from mls.errors import CompileError, MlsError, SpecError
from mls.llm.client import Client, LlmError, Request
from mls.llm.prompts import (
    ROLE_PROPERTIES, ROLE_RELATIONS, ROLE_RULES, errors_text, next_rule_id, system_prompt, user_repair, user_requirements,
)
from mls.llm.schemas import properties_schema, relations_schema, rules_schema
from mls.spec import check_spec
from mls.spec.check import pydantic_errors_to_mls
from mls.spec.model import AnyRelation, Property, Rule, Spec
from mls.spec.syntax import Source, parse_section

DEFAULT_SYNTAX = "terse"  # D50 as amended 2026-11-05: the corpus run (docs/design/LLM.md) made terse the default


@dataclass
class Escalation:
    property_id: str
    statement: str           # the property in English
    verdict: str
    scenario: str            # the counterexample in English ("" for UNKNOWN)
    notes: str = ""          # what the rules pass said about the requirements

    def __str__(self) -> str:
        s = f"{self.property_id} ({self.verdict}): {self.statement}"
        if self.scenario:
            s += f"\n  counterexample: {self.scenario}"
        if self.notes:
            s += f"\n  the rules pass noted: {self.notes}"
        return s


@dataclass
class Step:
    stage: str               # relations | properties | rules | repair:<pass> | check | prove
    detail: str


@dataclass
class LoopResult:
    status: str              # proved | escalated | invalid | failed
    spec: Spec | None
    properties: list[dict]
    rules: list[dict]
    repair_rounds: int
    escalations: list[Escalation] = field(default_factory=list)
    verdicts: dict[str, str] = field(default_factory=dict)
    errors: list[MlsError] = field(default_factory=list)
    steps: list[Step] = field(default_factory=list)
    notes: dict[str, str] = field(default_factory=dict)
    syntax: str = "json"     # what the passes answered in (D50)
    relations: dict[str, dict] = field(default_factory=dict)  # the ones pass 0 added to the schema

    @property
    def escalated(self) -> bool:
        return bool(self.escalations)

    def to_dict(self) -> dict:
        return {"status": self.status, "syntax": self.syntax, "repair_rounds": self.repair_rounds,
                "verdicts": self.verdicts, "escalations": [str(e) for e in self.escalations],
                "errors": [e.to_dict() for e in self.errors],
                "steps": [{"stage": s.stage, "detail": s.detail} for s in self.steps],
                "notes": self.notes, "relations": self.relations,
                "spec": self.spec.model_dump(by_alias=True, exclude_none=True) if self.spec else None}


class _PropsWrap(BaseModel):
    properties: list[Property]


class _RulesWrap(BaseModel):
    rules: list[Rule]


class _RelationsWrap(BaseModel):
    relations: dict[str, AnyRelation]


_WRAP = {"properties": _PropsWrap, "rules": _RulesWrap, "relations": _RelationsWrap}


_FENCE = re.compile(r"```[a-zA-Z]*\s*\n(.*?)\n\s*```", re.S)


def _decode(text: str):
    """The answer as JSON: the whole text, else a ```json``` block, else the first decodable
    object in the text (models sometimes explain before or after the JSON; decoding is
    unconstrained, D37)."""
    try:
        return json.loads(text)
    except json.JSONDecodeError as first:
        err = first
    m = _FENCE.search(text)
    if m:
        try:
            return json.loads(m.group(1))
        except json.JSONDecodeError:
            pass
    dec = json.JSONDecoder()
    for i, ch in enumerate(text):
        if ch == "{":
            try:
                return dec.raw_decode(text, i)[0]
            except json.JSONDecodeError:
                continue
    raise err


def _section_in(text: str, key: str) -> tuple[str, int, int] | None:
    """The first `key {` at a line start and its balanced closing brace (quotes and `#` comments
    skipped): (section text, start, end), or None."""
    m = re.search(rf"(?m)^[ \t]*{key}\s*\{{", text)
    if m is None:
        return None
    i, depth, quote = m.start(), 0, None
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "#":
            i = text.find("\n", i)
            if i < 0:
                break
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[m.start():i + 1], m.start(), i + 1
        i += 1
    return None


def _terse_answer(text: str, key: str):
    """A terse answer (D50) -> (section text, notes, Parsed) or (None, "", errors).  The section
    is the fenced block that parses, else the first `key {` section at a line start (balanced
    braces), else the whole text; the prose outside it is the notes.  When nothing parses, the
    error of the candidate that was a section (a syntax error inside it, with its line:col)
    beats "no section found"."""
    candidates = [(m.group(1), text[:m.start()] + text[m.end():]) for m in _FENCE.finditer(text)]
    found = _section_in(text, key)
    if found is not None:
        body, s, e = found
        candidates.append((body, text[:s] + text[e:]))
    candidates.append((text, ""))
    inside: tuple[str, SpecError] | None = None
    for body, notes in candidates:
        try:
            parsed = parse_section(body, key, "<answer>")
        except SpecError as err:
            if inside is None and body.lstrip().startswith(key):
                inside = (body, err)
            continue
        return body, re.sub(r"\n{3,}", "\n\n", notes.strip()), parsed
    if inside is not None:
        return inside[0], "", inside[1].errors
    return None, "", [MlsError("$", f"the answer holds no `{key} {{ ... }}` section",
                               f"answer with one `{key} {{ ... }}` section (the grammar is in the system prompt); "
                               "any notes in prose outside it")]


def _parse_terse(text: str, key: str):
    """Terse text -> (items, notes, errors, (section text, Source) | None); items is None when
    the text is not usable (the section text is still kept when a section was found, so the
    repair quotes what the model wrote and the line:col of the syntax error point into it).
    Schema errors are located in the section text."""
    body, notes, res = _terse_answer(text, key)
    if isinstance(res, list):
        return None, "", res, ((body, Source("<answer>", body)) if body is not None else None)
    items = res.data[key]
    source = Source("<answer>", body, res.spans)
    try:
        _WRAP[key].model_validate({key: items})
    except ValidationError as e:
        return items, notes, source.locate(pydantic_errors_to_mls(e)), (body, source)
    return items, notes, [], (body, source)


def _parse(text: str, key: str) -> tuple[list[dict] | dict | None, str, list[MlsError]]:
    """JSON text -> (items, notes, errors); items is None when the text is not usable (a dict of
    relations for the relations pass)."""
    try:
        data = _decode(text)
    except json.JSONDecodeError as e:
        return None, "", [MlsError("$", f"the answer is not valid JSON: {e.msg}", "answer with a single JSON object")]
    shape = dict if key == "relations" else list
    if not isinstance(data, dict) or key not in data or not isinstance(data[key], shape):
        what, empty = ("object", "{...}") if shape is dict else ("array", "[...]")
        return None, "", [MlsError("$", f"the answer must be an object with a {key!r} {what}",
                                   f'{{"{key}": {empty}, "notes": "..."}}')]
    notes = str(data.get("notes") or "")
    try:
        _WRAP[key].model_validate({key: data[key]})
    except ValidationError as e:
        return data[key], notes, pydantic_errors_to_mls(e)
    return data[key], notes, []


_RULE = TypeAdapter(Rule)
_RELATION = TypeAdapter(AnyRelation)


def _normal(rule, adapter: TypeAdapter = _RULE) -> dict | None:
    """A rule (or relation) as its canonical JSON, to tell a verbatim restatement of a fixed one;
    None if invalid."""
    try:
        return adapter.dump_python(adapter.validate_python(rule), mode="json", by_alias=True, exclude_none=True)
    except ValidationError:
        return None


class Loop:
    def __init__(self, requirements: str, skeleton: dict, client: Client, max_repairs: int = 3,
                 timeout_ms: int = 20000, syntax: str = DEFAULT_SYNTAX, fixed_rules: list[dict] = (),
                 database_errors: Callable[[Spec], list[MlsError]] | None = None):
        """`fixed_rules` are the rules the skeleton already has (#26: what `mls import` read from
        the database, its CHECKs and FK-shaped inclusions): both passes are shown them, and they
        are added, as they are, after the rules the model writes.  The relations pass's relations
        (#28) are added to the skeleton the other two passes see.  `database_errors` (`mls
        generate --dsn`, `adopt.database_checks`) checks a spec that passes the checker against the
        database's own keys and triggers; what it finds is repaired like a checker error."""
        if syntax not in ("json", "terse"):
            raise ValueError(f"syntax is json or terse, not {syntax!r}")
        self.requirements = requirements
        self.skeleton = skeleton
        self.fixed = [_normal(r) or r for r in fixed_rules]
        self.database_errors = database_errors
        self.client = client
        self.max_repairs = max_repairs
        self.timeout_ms = timeout_ms
        self.syntax = syntax
        self.rounds = 0
        self.steps: list[Step] = []
        self.notes: dict[str, str] = {}
        self.added: dict[str, dict] = {}       # the relations pass's relations, as validated
        self._sys = {"relations": system_prompt(ROLE_RELATIONS, skeleton, relations_schema(), syntax)}
        self._prompts()
        self._schema = ({"properties": properties_schema(), "rules": rules_schema(),
                         "relations": relations_schema()} if syntax == "json" else {})
        self._texts: dict[str, str] = {}       # terse: the last usable section text per pass, as written
        self._sources: dict[str, Source] = {}  # terse: its spans, to locate the checker's errors in it

    def _schema_now(self) -> dict:
        """The skeleton with the relations pass's relations after its own."""
        if not self.added:
            return self.skeleton
        return {**self.skeleton, "relations": {**(self.skeleton.get("relations") or {}), **self.added}}

    def _prompts(self) -> None:
        """The system prompts of the properties and rules passes, on the schema as it is now."""
        sk = self._schema_now()
        self._sys["properties"] = system_prompt(ROLE_PROPERTIES, sk, properties_schema(), self.syntax, self.fixed)
        self._sys["rules"] = system_prompt(ROLE_RULES, sk, rules_schema(), self.syntax, self.fixed)

    # --- one pass, with bounded structural repair
    def _quoted(self, key: str, previous: list[dict]) -> list[dict] | str:
        """What a repair request quotes as the previous answer: the JSON, or (terse) the section
        as the model wrote it, else rendered from the items (the repair benchmark's start rules)."""
        if self.syntax == "json":
            return previous
        if key in self._texts:
            return self._texts[key]
        from mls.terse import section

        try:
            return section(key, getattr(_WRAP[key].model_validate({key: previous}), key))
        except ValidationError:
            return json.dumps(previous, indent=1)

    def _ask(self, key: str, previous, feedback: str | None) -> tuple[list[dict] | dict, list[MlsError]]:
        schema = self._schema.get(key)
        if previous is None:
            req = Request(key, self._sys[key], user_requirements(self.requirements), schema)
        else:
            req = Request(f"repair:{key}", self._sys[key],
                          user_repair(self.requirements, self._quoted(key, previous), feedback or "", key), schema)
            self.rounds += 1
        text = self.client.complete(req)
        if self.syntax == "json":
            items, notes, errors = _parse(text, key)
        else:
            items, notes, errors, src = _parse_terse(text, key)
            if src is not None:
                self._texts[key], self._sources[key] = src
        if notes:
            self.notes[key] = notes
        self.steps.append(Step(req.name, f"{len(items) if items is not None else 0} {key}; "
                                         f"{len(errors)} structural error(s)"))
        if items is None:  # unusable answer: keep the previous one so the next repair sees it
            items = previous or ({} if key == "relations" else [])
        return items, errors

    def _feedback(self, key: str, errors: list[MlsError]) -> str:
        """The errors as feedback; on a terse answer, located in the section the model wrote."""
        if key in self._sources:
            errors = self._sources[key].locate(errors)
        return errors_text(errors)

    def _pass(self, key: str) -> tuple[list[dict], list[MlsError]]:
        items, errors = self._ask(key, None, None)
        while errors and self.rounds < self.max_repairs:
            items, errors = self._ask(key, items, self._feedback(key, errors))
        return items, errors

    # --- pass 0: the relations the schema lacks
    def _relations(self) -> list[MlsError]:
        """Ask for the relations, check them against the schema, repair within the budget; the
        valid ones join the schema the other passes see.  Returns the errors left."""
        rels, errors = self._ask("relations", None, None)
        while True:
            if not errors:
                rels, errors = self._check_relations(rels)
                self.steps.append(Step("check relations", f"{len(errors)} error(s)"))
            if not errors or self.rounds >= self.max_repairs:
                break
            rels, errors = self._ask("relations", rels, self._feedback("relations", errors))
        if not errors:
            self.added = {n: _normal(r, _RELATION) for n, r in rels.items()}
            self._prompts()
        return errors

    def _check_relations(self, rels: dict) -> tuple[dict, list[MlsError]]:
        """The answer's relations without verbatim restatements of the schema's; a changed one
        or a clash of name is an error at its path; then the schema with them must check."""
        existing = self.skeleton.get("relations") or {}
        kept, errors = {}, []
        for name, r in rels.items():
            if name not in existing:
                kept[name] = r
            elif _normal(r, _RELATION) != _normal(existing[name], _RELATION):
                errors.append(MlsError(f"$.relations.{name}", f"relation '{name}' is already in the schema "
                                                              f"(kept as it is)",
                                       "do not restate or change the schema's relations; give a new relation "
                                       "another name, or leave it out"))
        if errors:
            return kept, errors
        data = {**self.skeleton, "relations": {**existing, **kept}, "rules": [], "properties": []}
        try:
            check_spec(Spec.model_validate(data))
        except ValidationError as e:
            return kept, pydantic_errors_to_mls(e)
        except SpecError as e:
            return kept, e.errors
        return kept, []

    # --- assemble and judge
    def _with_fixed(self, rules: list[dict]) -> tuple[list[dict], list[MlsError]]:
        """The model's rules followed by the fixed ones it did not restate verbatim; a model rule
        that takes a fixed rule's id, or its name on the same table, is an error at the model's
        own path (the fixed rules come after, so every path into the answer stays the model's)."""
        restated = [_normal(r) for r in rules]
        fixed = [f for f in self.fixed if f not in restated]
        ids = {f.get("id"): f for f in fixed}
        names = {(f.get("table"), f.get("name")): f for f in fixed if f.get("name")}
        errors = []
        for i, r in enumerate(rules):
            if not isinstance(r, dict):
                continue
            if r.get("id") in ids:
                errors.append(MlsError(f"$.rules[{i}].id", f"rule id '{r['id']}' is taken by a rule the spec "
                                                           f"already has (read from the database, kept as it is)",
                                       f"number your rules from {next_rule_id(self.fixed)}; do not restate "
                                       f"the existing rules"))
            elif r.get("name") and (r.get("table"), r.get("name")) in names:
                f = names[(r.get("table"), r.get("name"))]
                errors.append(MlsError(f"$.rules[{i}].name", f"rule name '{r['name']}' on '{r.get('table')}' is "
                                                             f"taken by rule {f.get('id')}, which the spec already "
                                                             f"has (kept as it is)",
                                       f"give the rule another name, or leave it out if it restates {f.get('id')}"))
        return rules + fixed, errors

    def _spec(self, rules: list[dict], props: list[dict]) -> tuple[Spec | None, list[MlsError]]:
        rules, errors = self._with_fixed(rules)
        if errors:
            return None, errors
        data = {**self._schema_now(), "rules": rules, "properties": props}
        try:
            spec = Spec.model_validate(data)
        except ValidationError as e:
            return None, pydantic_errors_to_mls(e)
        try:
            spec = check_spec(spec)
        except SpecError as e:
            return spec, e.errors
        from mls.compile.plan import soundness_errors
        try:
            errs = soundness_errors(spec)
        except CompileError as e:
            errs = e.errors
        if not errs and self.database_errors is not None:
            errs = self.database_errors(spec)
        return spec, errs

    def run(self, start_rules: list[dict] | None = None, start_properties: list[dict] | None = None) -> LoopResult:
        """The loop; the result's rules are the model's followed by the fixed rules (#26), and its
        relations the ones pass 0 added.  Pass 0 runs unless the run starts from given rules or
        properties (they already name the relations they use)."""
        if start_rules is None and start_properties is None:
            try:
                errors = self._relations()
            except LlmError as e:
                errors = [MlsError("$", str(e))]
                return LoopResult("failed", None, [], [], self.rounds, errors=errors, steps=self.steps,
                                  notes=self.notes, syntax=self.syntax)
            if errors:
                return LoopResult("invalid", None, [], [], self.rounds, errors=errors, steps=self.steps,
                                  notes=self.notes, syntax=self.syntax)
        res = self._run(start_rules, start_properties)
        res.rules = self._with_fixed(res.rules)[0]
        res.relations = self.added
        return res

    def _run(self, start_rules: list[dict] | None, start_properties: list[dict] | None) -> LoopResult:
        try:
            props, perrs = (start_properties, []) if start_properties is not None else self._pass("properties")
            rules, rerrs = (start_rules, []) if start_rules is not None else self._pass("rules")
        except LlmError as e:
            return LoopResult("failed", None, [], [], self.rounds, errors=[MlsError("$", str(e))], steps=self.steps,
                              syntax=self.syntax)
        errors = perrs + rerrs
        spec: Spec | None = None
        last = None  # the last checked spec that was proved against: (spec, rules, bad, verdicts)
        try:
            while True:
                if not errors:
                    spec, errors = self._spec(rules, props)
                    self.steps.append(Step("check", f"{len(errors)} error(s)"))
                if errors:
                    if self.rounds >= self.max_repairs:
                        if last is not None:
                            # the final repair did not check: hand the human the last rules that did
                            self.steps.append(Step("stop", "the last repair does not check; escalating the "
                                                           "last checked rules"))
                            spec, rules, bad, verdicts = last
                            esc = [self._escalation(spec, r) for r in bad]
                            return LoopResult("escalated", spec, props, rules, self.rounds, esc, verdicts,
                                              errors=errors, steps=self.steps, notes=self.notes, syntax=self.syntax)
                        return LoopResult("invalid", spec, props, rules, self.rounds, errors=errors,
                                          steps=self.steps, notes=self.notes, syntax=self.syntax)
                    perr = [e for e in errors if e.path.startswith("$.properties")]
                    rerr = [e for e in errors if not e.path.startswith("$.properties")]
                    errors = []
                    if perr:
                        props, errors = self._ask("properties", props, self._feedback("properties", perr))
                    if rerr and self.rounds < self.max_repairs:
                        rules, more = self._ask("rules", rules, self._feedback("rules", rerr))
                        errors += more
                    continue
                assert spec is not None
                from mls.props.runner import run_all
                results = run_all(spec, self.timeout_ms)
                verdicts = {r.id: r.verdict for r in results}
                bad = [r for r in results if r.verdict != "PROVED"]
                self.steps.append(Step("prove", ", ".join(f"{k}={v}" for k, v in verdicts.items())))
                if not bad:
                    return LoopResult("proved", spec, props, rules, self.rounds, verdicts=verdicts,
                                      steps=self.steps, notes=self.notes, syntax=self.syntax)
                last = (spec, rules, bad, verdicts)
                if self.rounds >= self.max_repairs:
                    esc = [self._escalation(spec, r) for r in bad]
                    return LoopResult("escalated", spec, props, rules, self.rounds, esc, verdicts,
                                      steps=self.steps, notes=self.notes, syntax=self.syntax)
                before = rules
                rules, errors = self._ask("rules", rules, self._counterexamples(spec, bad) + self._hints(spec))
                if not errors and rules == before:
                    # the rules pass stands by its rules (typically: it judges the property wrong);
                    # more rounds would only repeat the exchange, so escalate now
                    self.steps.append(Step("stop", "the rules pass returned its rules unchanged"))
                    esc = [self._escalation(spec, r) for r in bad]
                    return LoopResult("escalated", spec, props, rules, self.rounds, esc, verdicts,
                                      steps=self.steps, notes=self.notes, syntax=self.syntax)
        except LlmError as e:
            return LoopResult("failed", spec, props, rules, self.rounds, errors=[MlsError("$", str(e))],
                              steps=self.steps, notes=self.notes, syntax=self.syntax)

    # --- feedback
    def _counterexamples(self, spec: Spec, bad) -> str:
        lines = ["The rules violate these properties (each property restates a requirement; the rules "
                 "must be changed so that every property holds):"]
        for r in bad:
            lines.append(f"\n## {r.id}: {self._statement(spec, r.id)}  — {r.verdict}")
            for o in r.obligations:
                if o.verdict == "PROVED":
                    continue
                lines.append(f"- {o.name}: {o.verdict}" + (f" — {o.message}" if o.message else ""))
                if o.scenario:
                    lines.append(f"  counterexample: {english.scenario(spec, o.scenario)}")
        return "\n".join(lines)

    def _hints(self, spec: Spec) -> str:
        """Lint findings (D49) as hints: hygiene the model may act on, never a violation."""
        from mls.packs import load
        from mls.props.lint import KINDS, annotate, lint_spec, ranked

        pack = load(None, KINDS)
        findings = ranked(annotate(lint_spec(spec, self.timeout_ms), pack), pack)
        if not findings:
            return ""
        return ("\n\n# Hints (lint findings: hygiene, not violations; act on them only where it serves "
                "the properties)\n" + "\n".join(f"- {f}" for f in findings))

    @staticmethod
    def _statement(spec: Spec, pid: str) -> str:
        p = next(p for p in spec.properties if p.id == pid)
        return english.prop(spec, p)

    def _escalation(self, spec: Spec, r) -> Escalation:
        o = next((o for o in r.obligations if o.verdict != "PROVED"), None)
        sc = english.scenario(spec, o.scenario) if o is not None and o.scenario else ""
        return Escalation(r.id, self._statement(spec, r.id), r.verdict, sc, self.notes.get("rules", ""))


def generate(requirements: str, skeleton: dict, client: Client, max_repairs: int = 3, timeout_ms: int = 20000,
             start_rules: list[dict] | None = None, start_properties: list[dict] | None = None,
             syntax: str = DEFAULT_SYNTAX, fixed_rules: list[dict] = (),
             database_errors: Callable[[Spec], list[MlsError]] | None = None) -> LoopResult:
    """Run the loop.  `start_rules` / `start_properties` skip the corresponding pass (used to
    evaluate repair from a given rule set).  `syntax` is what the passes answer in (D50).
    `fixed_rules` are the skeleton's own rules, kept as they are (#26); `database_errors` checks a
    spec against the database's own keys and triggers (`mls generate --dsn`)."""
    return Loop(requirements, skeleton, client, max_repairs, timeout_ms, syntax,
                fixed_rules, database_errors).run(start_rules, start_properties)
