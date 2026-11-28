"""Compile a checked spec into an ordered DDL script of fixed templates.

Sections, in order: preamble, roles, tables, checks, fks, transitions, hierarchies, cardinalities,
rls, policies (on an adopted table, first the replacement of its policy set, D51), indexes, grants.  Before emitting, the compiler proves the soundness obligations that the targets need
(relation visibility: a membership subquery in a policy must not be filtered by RLS on the
relation's table) and refuses with an actionable error if any fails (invariant 4).
"""
from __future__ import annotations

import re

from dataclasses import dataclass, field

from mls.compile.adopted import adopted_constraint_ddl
from mls.compile.cardinality import cardinality_ddl
from mls.compile.check import check_ddl, check_def
from mls.compile.column import grant_ddl, privileges, relations_in
from mls.compile.hierarchy import hierarchy_ddl
from mls.compile.internal import internal_policies, internal_role_ddl, lookup_relations
from mls.compile.lookup import lookup_ddl
from mls.compile.fk import filtered_inclusion_ddl, fk_ddl, fk_def, is_filtered
from mls.compile.hardening import preamble_ddl, role_ddl, table_hardening_ddl
from mls.compile.index import index_ddl
from mls.compile.mutations import Mutation
from mls.compile.objects import objects
from mls.compile.policy import policy_ddl, replace_policies_ddl
from mls.compile.sql import SqlCompiler
from mls.compile.table import implied_key_ddl, implied_keys, table_ddl
from mls.compile.guard import guard_ddl
from mls.compile.transition import transition_ddl
from mls.errors import CompileError, MlsError
from mls.identity import get_adapter
from mls.props.effective import all_policies, all_transitions
from mls.spec.chain import levels, read_columns
from mls.spec.model import Spec
from mls.spec.recursion import is_routed


@dataclass
class Statement:
    section: str
    sql: str
    rule_id: str | None = None


@dataclass
class Script:
    statements: list[Statement] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)

    def add(self, section: str, sql: str | list[str] | None, rule_id: str | None = None) -> None:
        if sql is None:
            return
        for s in ([sql] if isinstance(sql, str) else sql):
            self.statements.append(Statement(section, s, rule_id))

    def sql(self) -> str:
        out = []
        section = None
        for st in self.statements:
            if st.section != section:
                section = st.section
                out.append(f"\n-- ==== {section} ====")
            tag = f"  -- {st.rule_id}" if st.rule_id else ""
            out.append(st.sql + ";" + tag)
        return "\n".join(out).strip() + "\n"

    def by_section(self, section: str) -> list[str]:
        return [s.sql for s in self.statements if s.section == section]


def soundness_errors(spec: Spec) -> list[MlsError]:
    """Obligations the compiler must discharge before emitting (see props/obligations.py)."""
    from mls.props.obligations import cascade_obligations, relation_visibility_obligations
    from mls.props.runner import run_obligation

    errors: list[MlsError] = []
    privs = privileges(spec)
    for i, p in enumerate(spec.policies()):
        rels = relations_in(p.using, set())
        relations_in(p.check, rels)
        for rname in sorted(rels):
            if is_routed(spec, p.table, rname):
                continue  # D67, #97: the helper reads it without the caller's privileges
            for table, cols in read_columns(spec, rname):
                g = privs.get((p.role, table), {}).get("select")
                if isinstance(g, set) and not cols <= g:
                    need = sorted(cols)
                    errors.append(MlsError(
                        path=f"$.rules[{spec.rules.index(p)}]",
                        message=f"policy '{p.name}' uses relation '{rname}' but a column rule limits "
                                f"role '{p.role}' to {sorted(g)} on '{table}'; the membership "
                                f"subquery needs SELECT on ({', '.join(need)})",
                        fix=f"add {', '.join(repr(c) for c in sorted(cols - g))} to the read column rule on "
                            f"'{table}'",
                        code="compile"))
    for ob in relation_visibility_obligations(spec) + cascade_obligations(spec):
        res = run_obligation(spec, ob)
        if res.verdict != "PROVED":
            errors.append(MlsError(
                path=ob.path, message=ob.failure_message, fix=ob.fix, code="compile"))
    return errors


def compile_spec(spec: Spec, mutations: frozenset[Mutation] | set[Mutation] = frozenset(),
                 prove_soundness: bool = True) -> Script:
    mutations = frozenset(mutations)
    if prove_soundness:
        errs = soundness_errors(spec)
        if errs:
            raise CompileError(errs)
    adapter = get_adapter(spec)
    sc = SqlCompiler(spec, adapter, mutations)
    from mls import english

    s = Script(assumptions=[f"identity ({adapter.name}): {adapter.assumption}",
                            "trusted roles: the owner of the MLS schema and superusers",
                            *english.assumption_lines(spec)])
    s.add("preamble", preamble_ddl(spec))
    s.add("roles", role_ddl(spec, mutations))
    s.add("roles", internal_role_ddl(spec))
    for name, t in spec.tables.items():
        if t.mode == "owned":
            s.add("tables", table_ddl(name, t))  # adopted tables exist; observed ones are not touched
    adopted = {n for n, t in spec.tables.items() if t.mode == "adopted"}
    if Mutation.PAIR_KEY_DROPPED not in mutations:
        for table, keys in implied_keys(spec).items():  # #59: before the foreign keys that reference them
            for kname, cols in keys.items():
                s.add("keys", implied_key_ddl(table, kname, cols, table in adopted))
    for r in spec.checks():  # on an adopted table the constraint may exist already (D52)
        s.add("checks", adopted_constraint_ddl(r.table, r.name, check_def(r, sc), mutations)
              if r.table in adopted else check_ddl(r, sc), r.id)
    for r in spec.inclusions():
        if is_filtered(spec, r):  # #54
            s.add("fks", filtered_inclusion_ddl(spec, r, sc), r.id)
            continue
        s.add("fks", adopted_constraint_ddl(r.table, r.name, fk_def(r, sc), mutations)
              if r.table in adopted else fk_ddl(r, sc), r.id)
    for r in all_transitions(spec):
        s.add("transitions", transition_ddl(r, sc), r.id)
    for r in spec.column_guards():  # #50
        s.add("transitions", guard_ddl(r, sc), r.id)
    for name in spec.hierarchies:
        s.add("hierarchies", hierarchy_ddl(spec, name, sc), f"hierarchy:{name}")
    for r in spec.cardinalities():
        s.add("cardinalities", cardinality_ddl(spec, r, sc), r.id)
    for rel in lookup_relations(spec):
        s.add("lookups", lookup_ddl(spec, rel, sc), f"lookup:{rel}")
    s.add("rls", table_hardening_ddl(spec, mutations))
    policies = all_policies(spec) + internal_policies(spec)
    for name, t in spec.governed().items():
        if t.mode == "adopted":
            s.add("policies", replace_policies_ddl(name, [p.name for p in policies if p.table == name], sc),
                  f"replace:{name}")
    for p in policies:
        if Mutation.HOP_VISIBILITY_DROPPED in mutations and p.id.startswith("implicit:hop:"):
            continue
        if Mutation.HOP_CONDITION_DROPPED in mutations and p.id.startswith("implicit:hop:") \
                and not hasattr(p.using, "member"):
            # #101: the hop's subquery ignores its condition, so its table must show every row
            p = p.model_copy(update={"using": p.using.and_[0]})
        if Mutation.HOP_NULL_KEY_MATCHES in mutations and p.id.startswith("implicit:hop:"):
            from mls.spec.model import IsNull, Or

            # #101: the hop's subquery takes rows with a NULL key, so its table must show them
            p = p.model_copy(update={"using": Or(**{"or": [p.using, IsNull(is_null=p.using.member.value)]})})
        s.add("policies", policy_ddl(p, sc), p.id)
    if Mutation.INDEX_NONE not in mutations:
        s.add("indexes", index_ddl(spec))
    s.add("grants", grant_ddl(spec, mutations))
    _revoke_platform_execute(s, spec, mutations)
    return s


_CREATE_FUNCTION = re.compile(r'^create (?:or replace )?function "([^"]+)"')


def _revoke_platform_execute(s: Script, spec: Spec, mutations: frozenset[Mutation]) -> None:
    """The platform's default EXECUTE grants on every MLS function (D55), taken back right after
    the function is created, in the same section (a test that deploys only some sections, or a
    template that emits no function under a mutation, stays consistent)."""
    revoke = {f.name: f for f in objects(spec, mutations).functions.values() if f.revoke}
    if not revoke:
        return
    out = []
    for st in s.statements:
        out.append(st)
        m = _CREATE_FUNCTION.match(st.sql)
        if m and m.group(1) in revoke:
            out.append(Statement(st.section, revoke[m.group(1)].platform_revoke_ddl(), st.rule_id))
    s.statements = out
