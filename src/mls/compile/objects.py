"""The compiled objects of a spec, by name: the unit of comparison for `migrate` and `drift`.

Everything here is produced by the same template functions `compile_spec` uses, so a migration
or a drift report talks about exactly the objects a fresh deploy would create.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace

from mls.compile.cardinality import (
    card_fn_ddl, card_fn_name, card_min_fn_ddl, card_min_fn_name, card_min_trigger_ddl, card_min_trigger_name,
    card_trigger_ddl,
)
from mls.compile.cardinality import parent_fk_def as card_parent_fk_def
from mls.compile.check import check_def
from mls.compile.column import privileges
from mls.compile.fk import (
    fk_def, incl_fn_ddl, incl_fn_name, incl_target_fn_ddl, incl_target_fn_name, incl_target_trigger_ddl,
    incl_target_trigger_name, incl_trigger_ddl, is_filtered,
)
from mls.compile.hardening import platform_revokes, revoke_platform_ddl
from mls.compile.hierarchy import (
    depth_check_def, depth_fn_ddl, depth_fn_name, depth_trigger_ddl, member_fk_def, parent_fk_def,
    reach_fn_ddl, reach_fn_name, reach_fn_sig,
)
from mls.compile.index import index_specs
from mls.compile.internal import (INTERNAL_ROLE, function_grant_ddl, function_owner_ddl, internal_grants,
                                  internal_policies, lookup_relations, needs_internal_role)
from mls.compile.lookup import lookup_fn_ddl, lookup_fn_name, lookup_fn_sig
from mls.compile.mutations import Mutation
from mls.compile.policy import policy_ddl
from mls.compile.sql import SqlCompiler, q, sql_type
from mls.compile.table import implied_keys, pk_name, unique_name
from mls.compile.guard import guard_fn_ddl, guard_fn_name, guard_trigger_ddl, guard_trigger_name
from mls.compile.transition import transition_fn_ddl, transition_fn_name, transition_trigger_ddl
from mls.identity import get_adapter
from mls.props.effective import all_policies, all_transitions
from mls.spec.model import Spec
from mls.sqltext import pg_name


@dataclass(frozen=True)
class ColumnObj:
    type: str       # SQL type
    notnull: bool


@dataclass
class TableObj:
    name: str
    columns: dict[str, ColumnObj]
    pk: tuple[str, ...] | None
    uniques: dict[str, tuple[str, ...]]   # constraint name -> columns
    mode: str = "owned"                   # owned | adopted (observed tables are not objects)


@dataclass(frozen=True)
class ConstraintObj:
    table: str
    name: str
    kind: str          # check | fk
    definition: str    # what follows `add constraint <name>`
    rule_id: str


@dataclass(frozen=True)
class FunctionObj:
    name: str
    signature: str     # "name"(argtypes)
    ddl: str           # create function ...
    owner: str | None  # mls_internal for the SECURITY DEFINER helpers
    execute: tuple[str, ...]  # roles granted EXECUTE (public revoked when non-empty)
    rule_id: str
    revoke: tuple[str, ...] = ()  # platform roles granted EXECUTE by default privileges (D55)

    def replace_ddl(self) -> str:
        return "create or replace function" + self.ddl[len("create function"):]

    def create_ddl(self) -> list[str]:
        out = [self.ddl]
        if self.owner:
            out.append(function_owner_ddl(self.signature, self.owner))
        if self.execute:
            out += function_grant_ddl(self.signature, list(self.execute))
        return out

    def platform_revoke_ddl(self) -> str | None:
        """The platform's default EXECUTE grants taken back (D55); None off such a platform."""
        return revoke_platform_ddl(f"function {self.signature}", list(self.revoke))


@dataclass(frozen=True)
class TriggerObj:
    table: str
    name: str
    fn: str            # function name (a FunctionObj)
    trigger_ddl: str
    rule_id: str


@dataclass(frozen=True)
class PolicyObj:
    table: str
    name: str
    ddl: str
    rule_id: str


@dataclass(frozen=True)
class IndexObj:
    table: str
    name: str
    columns: tuple[str, ...]


@dataclass(frozen=True)
class GrantObj:
    role: str
    table: str
    command: str
    columns: tuple[str, ...] | None   # None = whole table

    def sql(self, verb: str = "grant") -> str:
        cols = "" if self.columns is None else f" ({', '.join(q(c) for c in self.columns)})"
        prep = "to" if verb == "grant" else "from"
        return f"{verb} {self.command}{cols} on {q(self.table)} {prep} {q(self.role)}"


@dataclass
class Objects:
    roles: list[str]
    tables: dict[str, TableObj]
    constraints: dict[tuple[str, str], ConstraintObj] = field(default_factory=dict)
    functions: dict[str, FunctionObj] = field(default_factory=dict)
    triggers: dict[tuple[str, str], TriggerObj] = field(default_factory=dict)
    internal_role: bool = False
    policies: dict[tuple[str, str], PolicyObj] = field(default_factory=dict)
    indexes: dict[tuple[str, str], IndexObj] = field(default_factory=dict)
    grants: set[GrantObj] = field(default_factory=set)


def objects(spec: Spec, mutations: frozenset[Mutation] = frozenset()) -> Objects:
    sc = SqlCompiler(spec, get_adapter(spec), mutations)
    tables = {}
    implied = {} if Mutation.PAIR_KEY_DROPPED in mutations else implied_keys(spec)
    for name, t in spec.governed().items():
        tables[name] = TableObj(
            name, {c: ColumnObj(sql_type(col), not col.nullable) for c, col in t.columns.items()},
            tuple(t.primary_key) if t.primary_key else None,
            {unique_name(name, u): tuple(u) for u in t.unique} | implied.get(name, {}), t.mode)
    o = Objects(list(spec.roles), tables)
    for r in spec.checks():
        o.constraints[(r.table, r.name)] = ConstraintObj(r.table, r.name, "check", check_def(r, sc), r.id)
    for r in spec.inclusions():
        if is_filtered(spec, r):  # #54: two constraint triggers, no foreign key
            fn = incl_fn_name(r)
            o.functions[fn] = FunctionObj(fn, f"{q(fn)}()", incl_fn_ddl(spec, r, mutations), INTERNAL_ROLE, (), r.id)
            o.triggers[(r.table, r.name)] = TriggerObj(r.table, r.name, fn, incl_trigger_ddl(r, mutations), r.id)
            if Mutation.INCLUSION_TARGET_UNCHECKED not in mutations:
                fn, tg, target = incl_target_fn_name(r), incl_target_trigger_name(r), spec.relations[r.relation].table
                o.functions[fn] = FunctionObj(fn, f"{q(fn)}()", incl_target_fn_ddl(spec, r, mutations),
                                              INTERNAL_ROLE, (), r.id)
                o.triggers[(target, tg)] = TriggerObj(target, tg, fn, incl_target_trigger_ddl(spec, r, mutations), r.id)
            continue
        o.constraints[(r.table, r.name)] = ConstraintObj(r.table, r.name, "fk", fk_def(r, sc), r.id)
    for r in all_transitions(spec):
        fn = transition_fn_name(r)
        o.functions[fn] = FunctionObj(fn, f"{q(fn)}()", transition_fn_ddl(r, sc), None, (), r.id)
        o.triggers[(r.table, r.name)] = TriggerObj(r.table, r.name, fn, transition_trigger_ddl(r), r.id)
    for r in spec.column_guards():  # #50
        fn = guard_fn_name(r)
        o.functions[fn] = FunctionObj(fn, f"{q(fn)}()", guard_fn_ddl(r, sc), None, (), r.id)
        tg = guard_trigger_name(r, sc.mutations)
        o.triggers[(r.table, tg)] = TriggerObj(r.table, tg, fn, guard_trigger_ddl(r, sc.mutations), r.id)
    for name, h in spec.hierarchies.items():
        rid = f"hierarchy:{name}"
        rel = spec.relations[h.members]
        if Mutation.HIERARCHY_NO_DEPTH_CHECK not in mutations:
            o.constraints[(h.table, pg_name(f"mls_h_{name}_depth_max"))] = ConstraintObj(
                h.table, pg_name(f"mls_h_{name}_depth_max"), "check", depth_check_def(h), rid)
        o.constraints[(h.table, pg_name(f"mls_h_{name}_parent"))] = ConstraintObj(
            h.table, pg_name(f"mls_h_{name}_parent"), "fk", parent_fk_def(h), rid)
        o.constraints[(rel.table, pg_name(f"mls_h_{name}_member"))] = ConstraintObj(
            rel.table, pg_name(f"mls_h_{name}_member"), "fk", member_fk_def(spec, h), rid)
        dfn, rfn = depth_fn_name(name), reach_fn_name(name)
        o.functions[dfn] = FunctionObj(dfn, f"{q(dfn)}()", depth_fn_ddl(spec, name), INTERNAL_ROLE, (), rid)
        o.triggers[(h.table, dfn)] = TriggerObj(h.table, dfn, dfn, depth_trigger_ddl(spec, name), rid)
        o.functions[rfn] = FunctionObj(rfn, reach_fn_sig(spec, name), reach_fn_ddl(spec, name, mutations),
                                       INTERNAL_ROLE, tuple(spec.roles), rid)
    for r in spec.cardinalities():
        o.constraints[(r.table, pg_name(f"mls_card_{r.name}_parent"))] = ConstraintObj(
            r.table, pg_name(f"mls_card_{r.name}_parent"), "fk", card_parent_fk_def(spec, r), r.id)
        if r.max is not None:
            fn = card_fn_name(r)
            o.functions[fn] = FunctionObj(fn, f"{q(fn)}()", card_fn_ddl(spec, r, mutations), INTERNAL_ROLE, (), r.id)
            o.triggers[(r.table, r.name)] = TriggerObj(r.table, r.name, fn, card_trigger_ddl(r), r.id)
        if r.min is not None:  # #61
            fn, tg = card_min_fn_name(r), card_min_trigger_name(r)
            o.functions[fn] = FunctionObj(fn, f"{q(fn)}()", card_min_fn_ddl(spec, r, mutations), INTERNAL_ROLE, (),
                                          r.id)
            o.triggers[(r.table, tg)] = TriggerObj(r.table, tg, fn, card_min_trigger_ddl(r), r.id)
    platform = platform_revokes(spec)
    o.functions = {n: replace(f, revoke=tuple(r for r in platform if r not in f.execute))
                   for n, f in o.functions.items()}
    for rel in lookup_relations(spec):  # D67
        fn = lookup_fn_name(rel)
        o.functions[fn] = FunctionObj(fn, lookup_fn_sig(spec, rel), lookup_fn_ddl(spec, rel, sc),
                                      INTERNAL_ROLE, tuple(spec.roles), f"lookup:{rel}")
    o.internal_role = needs_internal_role(spec)
    for cmd, table in internal_grants(spec):
        o.grants.add(GrantObj(INTERNAL_ROLE, table, cmd, None))
    for p in all_policies(spec) + internal_policies(spec):
        ddl = policy_ddl(p, sc)
        if ddl is not None:
            o.policies[(p.table, p.name)] = PolicyObj(p.table, p.name, ddl, p.id)
    if Mutation.INDEX_NONE not in mutations:
        for name, table, cols in index_specs(spec):
            o.indexes[(table, name)] = IndexObj(table, name, cols)
    for (role, table), g in privileges(spec).items():
        for cmd, cols in g.items():
            whole = cols == "*" or Mutation.COLUMN_TABLE_GRANT in mutations
            o.grants.add(GrantObj(role, table, cmd, None if whole else tuple(sorted(cols))))
    return o
