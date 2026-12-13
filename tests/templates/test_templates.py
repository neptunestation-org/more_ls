"""Per-template differential tests against Postgres 15-18 (0 mismatches) and mutation tests
(each deliberately wrong compilation must produce mismatches).  Invariant 3."""
from __future__ import annotations

import random

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from mls.compile import Mutation, compile_spec
from mls.pg.harness import Harness, run_differential
from tests.templates import specs

pytestmark = pytest.mark.pg

CASES = {
    "policy": (specs.policy_spec, Mutation.POLICY_ALL_RESTRICTIVE, None),
    "policy_restrictive": (specs.policy_spec, Mutation.POLICY_DROP_RESTRICTIVE, None),
    "in": (specs.in_spec, Mutation.IN_DROP_LAST, None),
    "check": (specs.check_nullable_spec, Mutation.CHECK_NAIVE, None),
    "check_uuid_order": (specs.uuid_order_spec, Mutation.CHECK_NAIVE, None),  # #113
    "length": (specs.length_spec, Mutation.LENGTH_NULL_ZERO, None),  # #112
    "length_check": (specs.length_spec, Mutation.CHECK_NAIVE, None),  # #112
    "numeric": (specs.numeric_spec, Mutation.NUMERIC_CONST_TRUNCATED, None),  # #117
    "numeric_check": (specs.numeric_spec, Mutation.CHECK_NAIVE, None),  # #117
    "nested_claim": (specs.nested_claim_spec, Mutation.CLAIM_PATH_FLATTENED, None),  # #120
    "date_time": (specs.date_time_spec, Mutation.CHECK_NAIVE, None),  # #116
    "role_keyed": (specs.role_keyed_spec, Mutation.RELATION_CONDITION_DROPPED, None),  # #115
    "transition": (specs.transition_nullable_spec, Mutation.TRANSITION_NAIVE, None),
    "fk": (specs.fk_spec, Mutation.FK_MATCH_FULL, None),
    "fk_deferred": (specs.deferred_spec, Mutation.FK_MATCH_FULL, None),  # #35
    "fk_cascade": (specs.cascade_spec, Mutation.CASCADE_AS_RESTRICT, None),  # #60
    "fk_set_null": (specs.set_null_spec, Mutation.SET_NULL_BOTH, None),  # #62
    "fk_implied_key": (specs.implied_key_spec, Mutation.CASCADE_AS_RESTRICT, None),  # #59
    "column": (specs.column_rule_spec, Mutation.COLUMN_TABLE_GRANT, None),
    "time": (specs.time_spec, Mutation.TIME_NULL_CLOSED, None),
    "opaque": (specs.opaque_spec, Mutation.OPAQUE_INVERT, specs.opaque_impl),
    "opaque_each": (specs.each_opaque_spec, Mutation.OPAQUE_INVERT, specs.each_opaque_impl),  # #160
    "pg_roles": (specs.pg_roles_spec, Mutation.POLICY_ALL_RESTRICTIVE, None),
    "session_setting": (specs.session_spec, Mutation.POLICY_ALL_RESTRICTIVE, None),
    "trusted_function": (specs.function_spec, Mutation.POLICY_ALL_RESTRICTIVE, None),  # #72
    "optional": (specs.optional_spec, Mutation.CTX_IS_NULL_FOLDED, None),  # #75: signed-out callers
    "citext": (specs.citext_spec, Mutation.CITEXT_AS_TEXT, None),  # #73
    "composite": (specs.composite_spec, Mutation.FIELD_OTHER, None),  # #94
    "field_relation": (specs.field_relation_spec, Mutation.FIELD_OTHER, None),  # #97
    "role_claim": (specs.role_claim_spec, Mutation.IN_DROP_LAST, None),  # #89: an enum claim
    "grants": (specs.grants_spec, Mutation.MEMBER_CONST_ANY_VALUE, None),  # #90: authorize()
    "defaults": (specs.defaults_spec, Mutation.POLICY_ALL_RESTRICTIVE, None),  # #76
    "bigint": (specs.bigint_spec, Mutation.POLICY_ALL_RESTRICTIVE, None),  # D53
    "adopted": (specs.adopted_spec, Mutation.POLICY_ALL_RESTRICTIVE, None),
    "adopted_replace": (specs.adopted_spec, Mutation.REPLACE_KEEPS_FOREIGN, None),  # D51
    "adopted_constraint": (specs.adopted_spec, Mutation.ADOPTED_KEEPS_CONSTRAINT, None),  # D52
    "hierarchy": (specs.hierarchy_spec, Mutation.HIERARCHY_SHALLOW, None),
    "hierarchy_depth": (specs.hierarchy_spec, Mutation.HIERARCHY_NO_DEPTH_CHECK, None),
    "cardinality": (specs.cardinality_spec, Mutation.CARDINALITY_OFF_BY_ONE, None),
    "cardinality_min": (specs.min_count_spec, Mutation.CARDINALITY_MIN_OFF_BY_ONE, None),  # #61
    "cardinality_where": (specs.min_count_spec, Mutation.CARDINALITY_WHERE_DROPPED, None),  # #61
    "cardinality_exempt": (specs.exempt_count_spec, Mutation.RELATION_CONDITION_DROPPED, None),  # #127
    "cardinality_exempt_where": (specs.exempt_count_spec, Mutation.CARDINALITY_WHERE_DROPPED, None),  # #127
    "enum_lookup": (specs.enum_lookup_spec, Mutation.LOOKUP_KEY_DROPPED, None),  # a helper of enum values
    "timed_grant": (specs.timed_grant_spec, Mutation.RELATION_CONDITION_DROPPED, None),  # #132
    "not_own": (specs.not_own_spec, Mutation.MEMBER_NEGATION_DROPPED, None),  # #133
    "col_key": (specs.col_key_spec, Mutation.LOOKUP_KEY_DROPPED, None),  # #134
    "lower": (specs.lower_spec, Mutation.LOWER_DROPPED, None),  # #135
    "composed": (specs.composed_spec, Mutation.HOP_VISIBILITY_DROPPED, None),  # D56
    "mixed_case": (specs.mixed_case_spec, Mutation.IDENT_UNQUOTED, None),  # D58
    "enum": (specs.enum_spec, Mutation.IN_DROP_LAST, None),  # D59
    "enum_transition": (specs.enum_spec, Mutation.TRANSITION_NAIVE, None),  # #39
    "guard": (specs.guard_spec, Mutation.GUARD_ANY_ROW, None),  # #50
    "owner": (specs.owner_spec, Mutation.POLICY_ALL_RESTRICTIVE, None),  # D60
    "condition": (specs.condition_spec, Mutation.RELATION_CONDITION_DROPPED, None),  # D61
    "lookup": (specs.lookup_spec, Mutation.LOOKUP_KEY_DROPPED, None),  # D67
    "set": (specs.set_spec, Mutation.SET_HELPER_INVOKER, None),  # #63
    "staff_set": (specs.staff_set_spec, Mutation.SET_HELPER_INVOKER, None),  # #124: the user among a set
    "set_condition": (specs.set_spec, Mutation.RELATION_CONDITION_DROPPED, None),  # #63
    "nullable_member": (specs.nullable_member_spec, Mutation.MEMBER_NULL_PASSES, None),  # #42
    "up": (specs.up_spec, Mutation.HOP_VISIBILITY_DROPPED, None),  # #43
    "comember": (specs.comember_spec, Mutation.HOP_VISIBILITY_DROPPED, None),  # #33
    "storefront": (specs.storefront_spec, Mutation.LOOKUP_KEY_DROPPED, None),  # D70
    "nullable_relation": (specs.nullable_relation_spec, Mutation.RELATION_NULL_KEY_MATCHES, None),  # #49
    "nullable_hop": (specs.nullable_hop_spec, Mutation.HOP_NULL_KEY_MATCHES, None),  # #101
    "hop_condition": (specs.hop_condition_spec, Mutation.HOP_CONDITION_DROPPED, None),  # #101
    "some": (specs.some_spec, Mutation.SOME_ALWAYS_TRUE, None),  # #101
    "negated_member": (specs.negated_member_spec, Mutation.MEMBER_NEGATION_DROPPED, None),  # #101
    "element_hop": (specs.element_hop_spec, Mutation.ELEMENTS_FIRST_ONLY, None),  # #101: an array's elements
    "long_chain": (specs.long_chain_spec, Mutation.HOP_VISIBILITY_DROPPED, None),  # #101: five hops
    "up_hierarchy": (specs.up_hierarchy_spec, Mutation.UP_STEP_DROPPED, None),  # #101: up a hierarchy
    "lookup_condition": (specs.lookup_spec, Mutation.RELATION_CONDITION_DROPPED, None),
    "filtered_inclusion": (specs.filtered_inclusion_spec, Mutation.INCLUSION_CONDITION_DROPPED, None),  # #54
    "array": (specs.array_spec, Mutation.HAS_NULL_ELEMENT_FALSE, None),  # #65
    "ctx_array": (specs.ctx_array_spec, Mutation.CTX_ARRAY_FIRST_ONLY, None),  # #121: a column in a session's list
    "role_list": (specs.role_list_spec, Mutation.CTX_ARRAY_FIRST_ONLY, None),  # #123: a constant in a session's list
    "filtered_inclusion_target": (specs.filtered_inclusion_spec, Mutation.INCLUSION_TARGET_UNCHECKED, None),
}


@pytest.fixture(scope="module", params=list(CASES), ids=list(CASES))
def deployed(request, pg_dsn):
    name = request.param
    build, _, impl = CASES[name]
    spec = build()
    h = Harness(spec, compile_spec(spec), pg_dsn, f"mls_t_{name}", impl() if impl else None)
    h.deploy()
    yield name, spec, h
    h.close()


@settings(max_examples=6, deadline=None, database=None, derandomize=True,
          suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow])
@given(seed=st.integers(0, 10_000), rows=st.integers(2, 30), null_p=st.sampled_from([0.1, 0.3, 0.6]))
def test_differential(deployed, seed, rows, null_p):
    """Hypothesis chooses the seed and the data shape (row count, NULL rate); the harness fills in
    rows, contexts and statements from that seed, so a failure shrinks to a small shape."""
    name, spec, h = deployed
    res = run_differential(spec, h.script, h.dsn, h.dbname, harness=h, seed=seed, null_p=null_p,
                           rows_per_table=rows, n_contexts=6, ops_per_context=15)
    assert res.ok, f"{name}: {res.summary()}\n" + "\n".join(str(m) for m in res.mismatches[:10])
    assert res.outcomes["ok"] > 0 and res.outcomes["error"] > 0


def test_differential_seeded(deployed):
    """A larger seeded run (the hypothesis run above is small so it can shrink)."""
    name, spec, h = deployed
    res = run_differential(spec, h.script, h.dsn, h.dbname, harness=h, seed=1,
                           rows_per_table=30, n_contexts=16, ops_per_context=25)
    assert res.ok, f"{name}: {res.summary()}\n" + "\n".join(str(m) for m in res.mismatches[:10])
    assert res.visible_rows > 0 and res.outcomes["ok"] > 0 and res.outcomes["filtered"] > 0, res.summary()


@pytest.mark.parametrize("name", list(CASES))
def test_mutation_is_detected(name, pg_dsn):
    build, mutation, impl = CASES[name]
    spec = build()
    script = compile_spec(spec, {mutation})
    res = run_differential(spec, script, pg_dsn, f"mls_m_{name}", seed=1, rows_per_table=30,
                           n_contexts=16, ops_per_context=25, opaque_impl=impl() if impl else None)
    assert not res.ok, f"{name}: mutation {mutation.value} went undetected ({res.summary()})"
