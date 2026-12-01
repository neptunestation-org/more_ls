"""D14: every generated policy is index-driven at 1M rows (EXPLAIN FORMAT JSON), and dropping
the generated indexes is detected."""
from __future__ import annotations

import random

import pytest

from mls.compile import Mutation, Script, compile_spec
from mls.pg.explain import explain_checks, index_atoms, scale_load_sql
from mls.props.effective import effective
from mls.pg.harness import Harness, ValueGen

pytestmark = [pytest.mark.pg, pytest.mark.slow]

SCALE = 1_000_000


def _skinny(script: Script) -> Script:
    return Script([s for s in script.statements if s.section not in ("checks", "fks", "transitions", "cardinalities")],
                  script.assumptions)


def _run(pg_dsn, spec, mutations, big_table: str = "docs"):
    h = Harness(spec, _skinny(compile_spec(spec, mutations)), pg_dsn, "mls_explain")
    try:
        h.deploy()
        with h.conn.cursor() as cur:
            for s in scale_load_sql(spec, h.adapter, SCALE):
                cur.execute(s)
            cur.execute(f'select count(*) from "{big_table}"')
            assert cur.fetchone()[0] >= SCALE
        gen = ValueGen(spec, h.adapter, random.Random(0), n_users=100)
        return explain_checks(h.conn, spec, h.adapter, lambda role: gen.context(role))
    finally:
        h.close()


@pytest.mark.parametrize("adapter", ["supabase", "session_setting"])
def test_policies_are_index_driven_at_scale(pg_dsn, example_spec, adapter):
    from tests.templates import specs

    spec = example_spec if adapter == "supabase" else specs.session_spec()
    results = _run(pg_dsn, spec, set())
    assert results, "no plans checked"
    bad = [f"{r.table}/{r.role}: {r.problems}" for r in results if not r.ok]
    assert not bad, bad


def test_bigint_policies_are_index_driven_at_scale(pg_dsn):
    """D53: bigint keys, and an int column compared with a bigint context value, stay index
    conditions (the integer operator family is cross-type)."""
    from tests.templates import specs

    results = _run(pg_dsn, specs.bigint_spec(), set())
    assert results, "no plans checked"
    bad = [f"{r.table}/{r.role}: {r.problems}" for r in results if not r.ok]
    assert not bad, bad


def test_hierarchy_policies_are_index_driven_at_scale(pg_dsn, org_spec):
    results = _run(pg_dsn, org_spec, set(), "files")
    assert any(("in_group", "group_id") in index_atoms(effective(org_spec, r.table, r.role, "select", "using"), [])
               for r in results), "no in_group policy was checked"
    bad = [f"{r.table}/{r.role}: {r.problems}" for r in results if not r.ok]
    assert not bad, bad


def test_in_list_is_index_driven_at_scale(pg_dsn):
    """An `in` compiles to one IN list and the planner keeps it as an index condition (D14)."""
    from tests.templates import specs

    spec = specs.in_spec()
    results = _run(pg_dsn, spec, set())
    assert any(("in", "level") in index_atoms(effective(spec, r.table, r.role, "select", "using"), [])
               for r in results), "no in-list policy was checked"
    bad = [f"{r.table}/{r.role}: {r.problems}" for r in results if not r.ok]
    assert not bad, bad


def test_missing_indexes_are_detected(pg_dsn, example_spec):
    results = _run(pg_dsn, example_spec, {Mutation.INDEX_NONE})
    assert any(not r.ok for r in results)


def test_composed_relations_are_index_driven_at_scale(pg_dsn):
    """D56: tasks (one hop) and comments (two) at 1M rows each, projects and tasks as hop tables
    at 1M rows: each level is an index lookup, as FINDINGS "Ownership two tables away" measured;
    without the hop key indexes a hop table is scanned, and the check says so."""
    from tests.templates import specs

    spec = specs.composed_spec()
    results = _run(pg_dsn, spec, set(), "tasks")
    assert {r.table for r in results} >= {"tasks", "comments"}, [r.table for r in results]
    bad = [f"{r.table}/{r.role}: {r.problems}" for r in results if not r.ok]
    assert not bad, bad
    results = _run(pg_dsn, spec, {Mutation.INDEX_NONE}, "tasks")
    assert any("sequential scan of hop table projects" in p for r in results for p in r.problems), \
        [r.problems for r in results]


def test_a_chain_of_five_hops_is_index_driven_at_scale(pg_dsn):
    """#101: flags five hops from the membership, every table at 1M rows: each of the five nested
    levels is still an index lookup."""
    from tests.templates import specs

    results = _run(pg_dsn, specs.long_chain_spec(), set(), "flags")
    assert "flags" in {r.table for r in results}, [r.table for r in results]
    bad = [f"{r.table}/{r.role}: {r.problems}" for r in results if not r.ok]
    assert not bad, bad


def test_a_column_among_a_session_list_is_index_driven_at_scale(pg_dsn):
    """#121: `program_id = any((select ..)::uuid[])` keeps the column an index condition."""
    from tests.templates import specs

    spec = specs.ctx_array_spec()
    results = _run(pg_dsn, spec, set(), "batch")
    assert any(("list", "program_id") in index_atoms(effective(spec, r.table, r.role, "select", "using"), [])
               for r in results), "no list policy was checked"
    bad = [f"{r.table}/{r.role}: {r.problems}" for r in results if not r.ok]
    assert not bad, bad
