"""The lifter (D46) on real Postgres: compile a fixture, deploy, import, lift.  The lifted spec
has no opaque block, its drift against the deployment is clean, and it is net-equivalent to the
source per `behaviour_diff`, on PG 15-18.  The hand-written idioms are deployed as policies and
read back from the live catalog into the shapes `tests/pg/test_lift.py` pins; a policy calling a
user function stays opaque, a one-line SQL wrapper included."""
from __future__ import annotations

import json

import pytest

from mls.compile import compile_spec
from mls.pg.adopt import import_schema
from mls.spec.recursion import routed
from mls.pg.drift import drift
from mls.pg.harness import Harness
from mls.props.diff import behaviour_diff
from mls.spec import check_spec
from mls.spec.model import Spec
from tests.pg.test_lift import IDIOMS
from tests.templates import specs

pytestmark = pytest.mark.pg

ROUND_TRIP = {
    "policy": specs.policy_spec,
    "in": specs.in_spec,
    "enum": specs.enum_spec,  # D59
    "time": specs.time_spec,
    "check": specs.check_nullable_spec,
    "transition": specs.transition_nullable_spec,
    "column": specs.column_rule_spec,
    "fk": specs.fk_spec,
    "fk_cascade": specs.cascade_spec,  # #60: the ON DELETE CASCADE key reads back as a cascade inclusion
    "fk_set_null": specs.set_null_spec,  # #62: ON DELETE SET NULL (doc_id) reads back as a set_null inclusion
    "fk_implied_key": specs.implied_key_spec,  # #59: MLS's own key is recognized and added again
    "guard": specs.guard_spec,  # #57: the column guard trigger reads back as a column rule with its condition
    "session_setting": specs.session_spec,
    "trusted_function": specs.function_spec,  # #72: the calls read back as the context values, the md5 pins
    "optional": specs.optional_spec,  # #75: an optional value's `IS NULL` reads back, not folded
    "composite": specs.composite_spec,  # #94: fields of composite columns read back as `(c).f`
    "field_relation": specs.field_relation_spec,  # #97: a relation over fields, through its helper; a key on fields
    "citext": specs.citext_spec,  # #73: citext columns and their constants (`'x'::citext`) read back
    "role_claim": specs.role_claim_spec,  # #89: a claim cast to an enum type reads back as an enum value
    "grants": specs.grants_spec,  # #90: a membership with a constant value reads back
    "defaults": specs.defaults_spec,  # #76: the defaults read back (auth.uid(), false, now(), gen_random_uuid())
    "bigint": specs.bigint_spec,
    "pg_roles": specs.pg_roles_spec,
    "composed": specs.composed_spec,  # D56: the nested array shape reads back as composed relations
    "owner": specs.owner_spec,  # D60: a relation unique through its value column, and a chain from it
    "condition": specs.condition_spec,  # D61: the condition comes back from the subquery and the policy name
    "mixed_case": specs.mixed_case_spec,  # D58: quoted mixed-case tables, columns and role read back as such
    "lookup": specs.lookup_spec,  # D67: a helper call reads back as the membership its body holds
    "set": specs.set_spec,  # #63: a helper without a key reads back as a set relation (and one composed from it)
    "nullable_member": specs.nullable_member_spec,  # #42: a membership over a nullable column lifts
    "up": specs.up_spec,  # #43: chains up foreign keys read back as composed relations
    "comember": specs.comember_spec,  # #33: hops through membership tables (and the self-join) read back
    "nullable_relation": specs.nullable_relation_spec,  # #49: a relation over a nullable key
    "nullable_hop": specs.nullable_hop_spec,  # #101: hops over nullable columns
    "hop_condition": specs.hop_condition_spec,  # #101: a condition on a hop
    "some": specs.some_spec,  # #101: memberships that ask for some value
    "negated_member": specs.negated_member_spec,  # #101: negated memberships that read no column
    "element_hop": specs.element_hop_spec,  # #101: a hop to an array's elements
    "long_chain": specs.long_chain_spec,  # #101: a chain of five hops
    "storefront": specs.storefront_spec,  # D70: a constant-keyed helper call reads back as its relation
    "filtered_inclusion": specs.filtered_inclusion_spec,  # #54: the inclusion's triggers read back as the rule
    "array": specs.array_spec,  # #65: array columns, label tests in policies, a relation, a check and a transition
}


def renamed_like(source: Spec, imported: dict) -> Spec:
    """The imported spec with its context values named as the source names them (the import
    cannot know a name; the source is the value's identity)."""
    by_src = {cv.source: n for n, cv in source.identity.context.items()}
    text = json.dumps(imported)
    for n, cv in imported["identity"]["context"].items():
        want = by_src.get(cv["source"])
        if want and want != n:
            text = text.replace(json.dumps({"ctx": n}), json.dumps({"ctx": want}))
            text = text.replace(f'"{n}": {{"source"', f'"{want}": {{"source"')
    return check_spec(Spec.model_validate(json.loads(text)))


def deploy(spec: Spec, dsn: str, name: str) -> Harness:
    h = Harness(spec, compile_spec(spec), dsn, name)
    h.deploy()
    return h


@pytest.mark.parametrize("name", list(ROUND_TRIP))
def test_round_trip_per_template(name, pg_dsn):
    source = ROUND_TRIP[name]()
    h = deploy(source, pg_dsn, f"mls_lift_{name}")
    try:
        for t, tb in source.tables.items():  # the compiler never forces an adopted table: its owner does
            if tb.mode == "adopted":
                h.conn.execute(f'alter table "{t}" force row level security')
        res = import_schema(h.conn)
        assert res.spec["opaques"] == {}, res.notes
        imported = renamed_like(source, res.spec)
        d = drift(h.conn, imported, compile_spec(imported))
        assert d.ok and d.items == [], [str(i) for i in d.items]
        bad = [c for c in behaviour_diff(source, imported) if c.verdict != "PROVED"]
        assert bad == [], [str(c) for c in bad]
        # the compiler's own relation policies and grants are recognized, not re-imported as rules
        assert not any(p.name.startswith("mls_rel_") for p in imported.policies())
        helpers = {r for _, r in routed(source)}  # a relation read only through its helper has no such policy
        assert any("relation-visibility policy" in n for n in res.notes) or not set(source.relations) - helpers
        # what the source declares as rules comes back as rules of the same kind and name
        kinds = {(r.kind, r.name) for r in source.rules if r.kind != "column_rule"}
        assert kinds <= {(r.kind, r.name) for r in imported.rules}
    finally:
        h.close()


def test_a_column_guard_reads_back_as_a_column_rule(pg_dsn):
    """#57: the guard's trigger is read, not listed: its role, its columns and its condition (read
    of the row, the membership as a relation)."""
    source = specs.guard_spec()
    h = deploy(source, pg_dsn, "mls_lift_guard")
    try:
        res = import_schema(h.conn)
        assert not any("0_mls_cg_" in n for n in res.notes), res.notes
        imported = check_spec(Spec.model_validate(res.spec))
        (g,) = imported.column_guards()
        assert (g.name, g.table, g.role, sorted(g.columns)) == ("owner_edits", "docs", "authenticated",
                                                               ["archived", "level"])
        when = g.when.model_dump(mode="json", by_alias=True, exclude_none=True)
        assert when["and"][0] == {"cmp": [{"col": "owner_id"}, "=", {"ctx": "uid"}]}
        assert when["and"][1]["not"]["member"]["value"] == {"col": "tenant_id"}
    finally:
        h.close()


def test_opaque_block_whose_sql_is_in_the_fragment_is_lifted(pg_dsn):
    source = specs.opaque_spec()
    h = deploy(source, pg_dsn, "mls_lift_opaque")
    try:
        res = import_schema(h.conn)
        assert res.spec["opaques"] == {}
        imported = check_spec(Spec.model_validate(res.spec))
        gate = next(p for p in imported.policies() if p.name == "opaque_gate")
        assert gate.using.model_dump(mode="json", by_alias=True, exclude_none=True) == {
            "or": [{"cmp": [{"col": "level"}, "<", {"const": 1}]}, {"cmp": [{"ctx": "clearance"}, ">=", {"const": 3}]}]}
        d = drift(h.conn, imported, compile_spec(imported))
        assert d.ok and d.items == [], [str(i) for i in d.items]
        # net-equivalent to the source with the block replaced by what its SQL says
        src = json.loads(json.dumps(specs.base()))
        src = specs.opaque_spec().model_dump(by_alias=True, exclude_none=True, exclude_defaults=True)
        src["opaques"] = {}
        for r in src["rules"]:
            if r["name"] == "opaque_gate":
                r["using"] = gate.using.model_dump(mode="json", by_alias=True, exclude_none=True)
                r.pop("check", None)
        bad = [c for c in behaviour_diff(check_spec(Spec.model_validate(src)), imported) if c.verdict != "PROVED"]
        assert bad == [], [str(c) for c in bad]
    finally:
        h.close()


IDIOM_SQL = {
    "bare_auth_uid": "auth.uid() = owner_id",
    "bare_claim": "((auth.jwt() ->> 'clearance')::int >= level)",
    "in_subquery": "tenant_id in (select tenant_id from memberships where user_id = auth.uid())",
    "correlated_exists": "exists (select 1 from memberships m where m.tenant_id = docs.tenant_id and m.user_id = auth.uid())",
    "exists_unaliased": ("exists (select 1 from memberships where memberships.user_id = (select auth.uid()) "
                         "and memberships.tenant_id = docs.tenant_id)"),
    "in_list_keyword": "level in (2, 3)",
    "not_in_list": "level not in (2, 3)",
    "not_in_list_compiled": "not (level = any (array[2, 3]))",
    "bool_column": "not archived_flag",
    "claim_text_const": "(auth.jwt() ->> 'role') = 'editor'",
    "flipped_ctx": "(select (auth.jwt() ->> 'clearance')::int) >= level",
    "claim_cast_outside_select": "level <= ((select auth.jwt() ->> 'clearance'))::integer",
}


def test_idioms_read_back_from_the_live_catalog(pg_dsn):
    """Every hand-written idiom, deployed as a policy and deparsed by this version, lifts to the
    shape the golden test pins."""
    assert set(IDIOM_SQL) == set(IDIOMS)
    source = specs.policy_spec()
    h = deploy(source, pg_dsn, "mls_lift_idioms")
    try:
        with h.conn.cursor() as cur:
            cur.execute("alter table docs add column archived_flag boolean not null default false")
            cur.execute("alter table docs add column title text")
            for name, sql in IDIOM_SQL.items():
                cur.execute(f"create policy {name} on docs for select to authenticated using ({sql})")
            cur.execute("create policy like_title on docs for select to authenticated "
                        "using (owner_id = auth.uid() and title like 'draft%')")
        res = import_schema(h.conn)
        by_name = {r["name"]: r for r in res.spec["rules"] if r["kind"] == "policy"}
        for name, (_, expected, hint) in IDIOMS.items():
            assert by_name[name]["using"] == expected, (name, res.notes)
            if hint:
                assert any(n.startswith("lint: ") and name in n and hint in n for n in res.notes), (name, res.notes)
        like = by_name["like_title"]["using"]
        assert like["and"][0] == {"cmp": [{"col": "owner_id"}, "=", {"ctx": "uid"}]}
        block = res.spec["opaques"][like["and"][1]["opaque"]]
        assert block["columns"] == ["title"] and "~~" in block["sql"]
        assert list(res.spec["opaques"]) == [like["and"][1]["opaque"]]
        check_spec(Spec.model_validate(res.spec))
    finally:
        h.close()


def test_user_function_stays_opaque_even_as_a_one_line_wrapper(pg_dsn):
    source = specs.policy_spec()
    h = deploy(source, pg_dsn, "mls_lift_fn")
    try:
        with h.conn.cursor() as cur:
            cur.execute("create function is_member(u uuid, t integer) returns boolean language sql stable as $$ "
                        "select exists (select 1 from memberships where user_id = u and tenant_id = t) $$")
            cur.execute("grant execute on function is_member(uuid, integer) to authenticated")
            cur.execute("create policy wrapped on docs for select to authenticated "
                        "using (is_member((select auth.uid()), tenant_id) and level <= 2)")
        res = import_schema(h.conn)
        wrapped = next(r for r in res.spec["rules"] if r["name"] == "wrapped")
        assert wrapped["using"]["and"][1] == {"cmp": [{"col": "level"}, "<=", {"const": 2}]}
        block = res.spec["opaques"][wrapped["using"]["and"][0]["opaque"]]
        assert block["sql"].startswith("is_member(") and block["columns"] == ["tenant_id"] and block["context"] == ["uid"]
        assert any("wrapped" in n and "does not read" in n for n in res.notes)
        assert list(res.spec["opaques"]) == [wrapped["using"]["and"][0]["opaque"]]
    finally:
        h.close()


def test_hierarchy_helper_stays_opaque_until_the_hierarchy_is_declared(pg_dsn):
    source = specs.hierarchy_spec()
    h = deploy(source, pg_dsn, "mls_lift_hier")
    try:
        res = import_schema(h.conn)
        reads = [r for r in res.spec["rules"] if r["kind"] == "policy" and r["name"] == "group_read"]
        assert reads and "opaque" in reads[0]["using"]
        assert any("group_read" in n and "hierarchy the spec does not declare" in n for n in res.notes)
        assert any("trigger mls_h_org_depth" in n and "not imported" in n for n in res.notes)
    finally:
        h.close()


def test_a_hand_written_nested_in_lifts_to_a_composed_relation(pg_dsn):
    """D56 acceptance: the nested `IN (select .. where .. in (select ..))` most takeover schemas
    already have reads back as a composed relation, with an empty behaviour diff against the spec
    the deploy came from."""
    source = specs.composed_spec()
    h = deploy(source, pg_dsn, "mls_lift_nested_in")
    try:
        h.conn.execute("""
            drop policy member_reads_tasks on tasks;
            create policy member_reads_tasks on tasks as permissive for select to authenticated
              using (project_id in (select id from projects
                                    where team_id in (select team_id from team_members where user_id = auth.uid())));
        """)
        res = import_schema(h.conn)
        assert res.spec["opaques"] == {}, res.notes
        imported = renamed_like(source, res.spec)
        r2 = next(p for p in imported.policies() if p.name == "member_reads_tasks")
        rel = imported.relations[r2.using.member.relation]
        assert rel.of == "member_of" and [(x.table, x.key, x.value) for x in rel.through] == [("projects", "team_id", "id")]
        assert any("member_reads_tasks" in n and "lifted to a membership" in n for n in res.notes), res.notes
        bad = [c for c in behaviour_diff(source, imported) if c.verdict != "PROVED"]
        assert bad == [], [str(c) for c in bad]
    finally:
        h.close()


def test_a_way_up_a_hierarchy_stays_opaque_until_the_hierarchy_is_declared(pg_dsn):
    """#101: import declares no hierarchy (it cannot know the depth bound), so a policy reading
    one through a chain going up it stays opaque, with a note that says why."""
    h = deploy(specs.up_hierarchy_spec(), pg_dsn, "mls_lift_up")
    try:
        res = import_schema(h.conn)
        for name in ("notice_read", "report_read"):
            rule = next(r for r in res.spec["rules"] if r["kind"] == "policy" and r["name"] == name)
            assert "opaque" in json.dumps(rule["using"]), rule
            assert any(name in n and "WITH RECURSIVE" in n and "hierarchy" in n for n in res.notes), res.notes
    finally:
        h.close()
