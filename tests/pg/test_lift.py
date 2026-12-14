"""The lifter (D46) without Postgres: the deparsed text of every shape the compiler emits and of
every hand-written idiom, pinned to the predicate it lifts to.  The strings are what PG 15-18
deparse (identical across the four for these shapes; `tests/templates/test_lift.py` re-derives
them from a live catalog on every version).  The golden values are shapes (predicate JSON), not
strings (D30)."""
from __future__ import annotations

import json

import pytest

from mls.errors import SpecError
from mls.pg.lift import (
    Env, Unreadable, function_body, inline_functions, lift, now_between_shape, restore_calls, not_false, nullable_columns, parse, strip_check, transition_expr,
)
from mls.spec import check_spec
from mls.spec.model import Spec, load_spec
from tests.conftest import EXAMPLE
from tests.templates import specs

UID = "( SELECT auth.uid() AS uid)"
CLEARANCE = "( SELECT ((auth.jwt() ->> 'clearance'::text))::integer AS int4)"
MEMBER = ("(tenant_id = ANY (ARRAY( SELECT memberships.tenant_id\n   FROM memberships\n"
          "  WHERE (memberships.user_id = ( SELECT auth.uid() AS uid)))))")
MEMBER_ATOM = {"member": {"relation": "member_of", "key": {"ctx": "uid"}, "value": {"col": "tenant_id"}}}
LEVEL_LE = {"cmp": [{"col": "level"}, "<=", {"ctx": "clearance"}]}


def env_of(spec: Spec | None = None, **cols) -> Env:
    spec = spec or check_spec(Spec.model_validate(json.loads(EXAMPLE.read_text())))
    env = Env.of_spec(spec)
    for c, (ty, nullable) in cols.items():
        env.tables["docs"][c] = (ty, nullable)
    return env


class Sink:
    """Registers the opaque blocks and relations the lifter asks for, as the import does."""

    def __init__(self, env: Env, table: str = "docs"):
        self.env, self.table, self.blocks = env, table, {}

    def opaque(self, sql, cols, ctx, rels):
        name = f"op{len(self.blocks) + 1}"
        self.blocks[name] = {"table": self.table, "columns": cols, "context": ctx, "relations": rels, "sql": sql}
        self.env.opaques[name] = dict(self.blocks[name])
        return name

    def relation(self, table, key, value, where=None):
        for n, trip in self.env.relations.items():
            if trip == (table, key, value) and self.env.conditions.get(n) == where:
                return n
        name = f"{table}_{key}_{value}" + ("_where" if where else "")
        if where is not None:
            self.env.conditions[name] = where
        self.env.relations[name] = (table, key, value)
        return name


def do(text: str, scope: str = "policy", env: Env | None = None, top_is_true: bool = False, table: str = "docs"):
    env = env or env_of()
    sink = Sink(env, table)
    r = lift(text, table, env, scope, sink.opaque, sink.relation, top_is_true=top_is_true)
    return r, sink


# ----------------------------------------------------------------------------- compiler shapes
COMPILER_SHAPES = {
    "member_and_cmp": (f"({MEMBER} AND (level <= {CLEARANCE}))", {"and": [MEMBER_ATOM, LEVEL_LE]}),
    "not_cmp_const": ("(NOT (archived = 1))", {"not": {"cmp": [{"col": "archived"}, "=", {"const": 1}]}}),
    "in_list": ("(level = ANY (ARRAY[2, 3]))", {"in": [{"col": "level"}, [{"const": 2}, {"const": 3}]]}),
    "ctx_cmp_const": (f"((level < 1) OR ({CLEARANCE} >= 3))",
                      {"or": [{"cmp": [{"col": "level"}, "<", {"const": 1}]},
                              {"cmp": [{"ctx": "clearance"}, ">=", {"const": 3}]}]}),
    "is_null": ("(owner_id IS NULL)", {"is_null": {"col": "owner_id"}}),
    "is_not_null": ("(owner_id IS NOT NULL)", {"not": {"is_null": {"col": "owner_id"}}}),
    "lit": ("true", {"lit": True}),
    "uuid_const": ("(owner_id = '00000000-0000-0000-0000-000000000001'::uuid)",
                   {"cmp": [{"col": "owner_id"}, "=", {"const": "00000000-0000-0000-0000-000000000001"}]}),
    "negative_const": ("(level >= '-1'::integer)", {"cmp": [{"col": "level"}, ">=", {"const": -1}]}),
}


@pytest.mark.parametrize("name", list(COMPILER_SHAPES))
def test_compiler_shapes_lift_exactly(name):
    text, expected = COMPILER_SHAPES[name]
    r, sink = do(text)
    assert (r.kind, r.pred) == ("lifted", expected)
    assert not sink.blocks and not r.reasons and not r.hints


def test_now_between_folds_back():
    now = "( SELECT now() AS now)"
    text = (f"(((valid_from IS NULL) OR (valid_from <= {now})) AND "
            f"((valid_until IS NULL) OR ({now} < valid_until)))")
    r, _ = do(text, env=env_of(valid_from=("timestamp", True), valid_until=("timestamp", True)))
    assert r.pred == {"now_between": {"from": {"col": "valid_from"}, "until": {"col": "valid_until"}}}
    half = f"((valid_until IS NULL) OR ({now} < valid_until))"
    r, _ = do(half, env=env_of(valid_until=("timestamp", True)))
    assert r.pred == {"now_between": {"from": None, "until": {"col": "valid_until"}}}
    # the fold is a shape over the lifted predicate, so a hand-written half reads the same
    assert now_between_shape({"or": [{"is_null": {"col": "f"}}, {"cmp": [{"col": "f"}, "<=", {"ctx": "now"}]}]}) \
        == {"now_between": {"from": {"col": "f"}, "until": None}}


def test_check_template_is_read_with_its_is_true_stripped():
    d = "CHECK ((((level >= 0) AND (level <= 3)) IS TRUE))"
    expr = strip_check(d)
    r, _ = do(expr, scope="check", top_is_true=True)
    assert r.kind == "lifted"
    assert r.pred == {"and": [{"cmp": [{"col": "level"}, ">=", {"const": 0}]},
                              {"cmp": [{"col": "level"}, "<=", {"const": 3}]}]}
    # the compiled `in` inside a CHECK
    r, _ = do(strip_check("CHECK (((flag = ANY (ARRAY[0, 1])) IS TRUE))"), scope="check", top_is_true=True,
              env=env_of(flag=("int", True)))
    assert r.pred == {"in": [{"col": "flag"}, [{"const": 0}, {"const": 1}]]}
    # IS TRUE anywhere else is not read: the fragment is three-valued
    r, sink = do("(((level >= 0) IS TRUE) AND (level <= 3))", scope="check")
    assert r.kind == "partial" and "three-valued" in r.reasons[0]


def test_bare_check_reports_its_nullable_columns():
    assert nullable_columns("((level >= 0) AND (archived = 0))", env_of().tables["docs"]) == {"archived"}
    assert nullable_columns("(level >= 0)", env_of().tables["docs"]) == set()
    assert nullable_columns("(level >= 0 AND", env_of().tables["docs"]) is None


def test_in_group_lifts_when_the_hierarchy_is_declared():
    spec = specs.hierarchy_spec()
    text = "(group_id = ANY (( SELECT mls_reach_org(( SELECT auth.uid() AS uid)) AS mls_reach_org)::integer[]))"
    r, _ = do(text, env=Env.of_spec(spec), table="files")
    assert r.pred == {"in_group": {"hierarchy": "org", "key": {"ctx": "uid"}, "value": {"col": "group_id"}}}
    # the same text against a spec without the hierarchy: a helper of an undeclared hierarchy
    r, sink = do(text, table="docs", env=env_of(group_id=("int", False)))
    assert r.kind == "opaque" and "hierarchy the spec does not declare" in r.reasons[0]


def test_transition_template_is_read_back():
    tdef = 'CREATE TRIGGER tenant_immutable BEFORE UPDATE ON docs FOR EACH ROW EXECUTE FUNCTION mls_tr_docs_tenant_immutable()'
    body = ("\nbegin\n  if not ((new.\"tenant_id\" = old.\"tenant_id\") is true) then\n"
            "    raise exception 'MLS transition tenant_immutable on docs violated' using errcode = 'check_violation';\n"
            "  end if;\n  return new;\nend ")
    expr = transition_expr(tdef, "mls_tr_docs_tenant_immutable", body)
    assert expr == '(new."tenant_id" = old."tenant_id")'
    r, _ = do(expr, scope="transition")
    assert r.pred == {"cmp": [{"new": "tenant_id"}, "=", {"old": "tenant_id"}]}
    # a hand-written trigger, even on the template's shape with another function, is not read
    assert transition_expr(tdef.replace("mls_tr_docs_tenant_immutable", "touch"), "touch", body) is None
    assert transition_expr(tdef, "mls_tr_docs_tenant_immutable", "begin return new; end") is None


# ----------------------------------------------------------------------------- hand-written idioms
IDIOMS = {
    "bare_auth_uid": ("(auth.uid() = owner_id)", {"cmp": [{"col": "owner_id"}, "=", {"ctx": "uid"}]},
                      "index-friendly form"),
    "bare_claim": ("((auth.jwt() ->> 'clearance'::text))::integer >= level",
                   {"cmp": [{"col": "level"}, "<=", {"ctx": "clearance"}]}, "index-friendly form"),
    "in_subquery": ("(tenant_id IN ( SELECT memberships.tenant_id\n   FROM memberships\n"
                    "  WHERE (memberships.user_id = auth.uid())))", MEMBER_ATOM, "index-driven shape"),
    "correlated_exists": ("(EXISTS ( SELECT 1\n   FROM memberships m\n"
                          "  WHERE ((m.tenant_id = docs.tenant_id) AND (m.user_id = auth.uid()))))",
                          MEMBER_ATOM, "correlated EXISTS"),
    "exists_unaliased": ("(EXISTS ( SELECT 1\n   FROM memberships\n"
                         "  WHERE ((memberships.user_id = ( SELECT auth.uid() AS uid)) AND "
                         "(memberships.tenant_id = docs.tenant_id))))", MEMBER_ATOM, "correlated EXISTS"),
    "in_list_keyword": ("(level IN (2, 3))", {"in": [{"col": "level"}, [{"const": 2}, {"const": 3}]]}, None),
    "not_in_list": ("(level <> ALL (ARRAY[2, 3]))",
                    {"not": {"in": [{"col": "level"}, [{"const": 2}, {"const": 3}]]}}, None),
    "not_in_list_compiled": ("(NOT (level = ANY (ARRAY[2, 3])))",
                             {"not": {"in": [{"col": "level"}, [{"const": 2}, {"const": 3}]]}}, None),
    "bool_column": ("(NOT archived_flag)", {"not": {"cmp": [{"col": "archived_flag"}, "=", {"const": True}]}}, None),
    "claim_text_const": ("((auth.jwt() ->> 'role'::text) = 'editor'::text)",
                         {"cmp": [{"ctx": "role"}, "=", {"const": "editor"}]}, "index-friendly form"),
    "flipped_ctx": (f"({CLEARANCE} >= level)", LEVEL_LE, None),
    # #82 (midday): the cast outside the InitPlan's subselect
    "claim_cast_outside_select": ("(level <= (( SELECT (auth.jwt() ->> 'clearance'::text)))::integer)", LEVEL_LE, None),
}


@pytest.mark.parametrize("name", list(IDIOMS))
def test_idioms_lift_to_the_fragment_with_a_hint(name):
    text, expected, hint = IDIOMS[name]
    env = env_of(archived_flag=("bool", False))
    env.context["role"] = ("jwt.claims.role", "text")
    env.invalidate()
    r, sink = do(text, env=env)
    assert (r.kind, r.pred) == ("lifted", expected), r.reasons
    assert not sink.blocks
    if hint:
        assert any(hint in h for h in r.hints), r.hints
    else:
        assert not [h for h in r.hints if "index-friendly" not in h], r.hints


def test_like_stays_an_opaque_block_over_the_column():
    env = env_of(title=("text", True))
    r, sink = do("((owner_id = auth.uid()) AND (title ~~ 'draft%'::text))", env=env)
    assert r.kind == "partial"
    assert r.pred == {"and": [{"cmp": [{"col": "owner_id"}, "=", {"ctx": "uid"}]}, {"opaque": "op1"}]}
    assert sink.blocks["op1"] == {"table": "docs", "columns": ["title"], "context": [], "relations": [],
                                  "sql": "(title ~~ 'draft%'::text)"}
    assert "LIKE is not in the fragment" in r.reasons[0] and "leakproof lint" in r.reasons[0]


def test_like_is_never_authored(tmp_path):
    d = json.loads(EXAMPLE.read_text())
    d["rules"][0]["using"] = {"cmp": [{"col": "owner_id"}, "like", {"const": "a%"}]}
    (tmp_path / "s.json").write_text(json.dumps(d))
    with pytest.raises(SpecError) as ei:
        load_spec(tmp_path / "s.json")
    e = ei.value.errors[0]
    assert e.path == "$.rules[0].using.cmp[1]"
    assert "like" in e.message and "opaque" in e.fix and "leakproof" in e.fix


def test_user_function_is_never_inlined():
    r, sink = do("((level < 1) OR is_member(tenant_id, auth.uid()))")
    assert r.kind == "partial"
    assert r.pred == {"or": [{"cmp": [{"col": "level"}, "<", {"const": 1}]}, {"opaque": "op1"}]}
    assert sink.blocks["op1"]["sql"] == "is_member(tenant_id, auth.uid())"
    assert sink.blocks["op1"]["columns"] == ["tenant_id"] and sink.blocks["op1"]["context"] == ["uid"]
    assert "does not read" in r.reasons[0]
    # the whole expression unreadable: one block, the policy's text
    r, sink = do("is_member(tenant_id, auth.uid())")
    assert r.kind == "opaque" and r.pred == {"opaque": "op1"} and sink.blocks["op1"]["sql"].startswith("is_member")


def test_a_builtin_function_is_named_as_one_and_special_forms_parse():
    """#45: a call of a pg_catalog function says it is a built-in (the fragment calls no
    functions), not a user function; the SQL-standard special forms the deparser prints
    (`TRIM(BOTH FROM x)`, `POSITION(a IN b)`, `SUBSTRING(x FROM i FOR n)`, `EXTRACT(f FROM x)`)
    parse as calls, so the CHECK is kept with that reason instead of a parse error."""
    env = env_of(name=("text", True))
    env.builtins = frozenset({"length", "btrim", "trim", "position", "char_length", "substring", "extract"})
    for text, fn in [("((length(TRIM(BOTH FROM name)) >= 1) AND (level < 3))", "trim"),
                     ("(POSITION(('@'::text) IN (name)) > 1)", "position"),
                     ("(SUBSTRING(name FROM 1 FOR 3) = 'abc'::text)", "substring"),
                     ("(TRIM(LEADING 'x'::text FROM name) = 'a'::text)", "trim"),
                     ("(EXTRACT(year FROM now()) > (2000)::numeric)", "extract")]:
        r, _ = do(text, "check", env=env)
        assert r.kind in ("partial", "opaque"), (text, r)
        assert f"calls {fn}(), a Postgres built-in function" in r.reasons[0], (text, r.reasons)
    r, _ = do("((level < 1) OR is_member(tenant_id, auth.uid()))", env=env)
    assert "a function the lifter does not read" in r.reasons[0]
    r, _ = do("(public.length(name) > 1)", "check", env=env)  # a schema's own function of that name
    assert "a function the lifter does not read" in r.reasons[0]


def test_negated_membership_stays_opaque():
    r, sink = do(f"(NOT {MEMBER})")
    assert r.kind == "partial" and r.pred == {"not": {"opaque": "op1"}}
    assert "anti-join" in r.reasons[0]
    assert sink.blocks["op1"]["relations"] == ["member_of"] and sink.blocks["op1"]["context"] == ["uid"]


def test_membership_needs_a_key_pair_and_a_governed_table():
    env = env_of()
    text = "(tenant_id IN ( SELECT docs.tenant_id\n   FROM docs\n  WHERE (docs.owner_id = auth.uid())))"
    r, _ = do(text, env=env, table="memberships")
    assert r.kind == "opaque" and "(owner_id, tenant_id) is not unique in docs" in r.reasons[0]
    env.governed.discard("memberships")
    r, _ = do(MEMBER, env=env)
    assert r.kind == "opaque" and "observed" in r.reasons[0]


def test_proposed_relation_is_reused_by_pair():
    env = env_of()
    del env.relations["member_of"]
    env.invalidate()
    r, sink = do(f"({MEMBER} AND (level = ANY (ARRAY( SELECT memberships.level FROM memberships WHERE "
                 f"(memberships.user_id = auth.uid())))))", env=env)
    assert env.relations["memberships_user_id_tenant_id"] == ("memberships", "user_id", "tenant_id")
    assert r.pred["and"][0]["member"]["relation"] == "memberships_user_id_tenant_id"
    assert r.kind == "partial"  # (user_id, level) is not a key of memberships


def test_varchar_and_bigint_shapes():
    """D53: a varchar column read as text deparses with casts on the column and its constants;
    a bigint constant beyond 2³¹ deparses as a cast string, a bigint context as ::bigint."""
    env = env_of(status=("text", False), big=("bigint", False))
    r, _ = do("((status)::text = 'open'::text)", env=env)
    assert r.pred == {"cmp": [{"col": "status"}, "=", {"const": "open"}]}
    text = "((status)::text = ANY ((ARRAY['open'::character varying, 'closed'::character varying])::text[]))"
    r, _ = do(strip_check(f"CHECK ({text})"), scope="check", env=env)
    assert r.pred == {"in": [{"col": "status"}, [{"const": "open"}, {"const": "closed"}]]}
    r, _ = do("(big <> '3000000000'::bigint)", env=env)
    assert r.pred == {"cmp": [{"col": "big"}, "<>", {"const": 3000000000}]}
    # the text cast of a column that is not text is not dropped
    r, _ = do("((level)::text = '1'::text)", env=env)
    assert r.kind == "opaque"


def test_context_type_must_match_the_declaration():
    r, _ = do("(level <= ( SELECT ((auth.jwt() ->> 'clearance'::text))::text AS text))")
    assert r.kind == "opaque" and "declared int" in r.reasons[0]
    r, _ = do("(level <= ( SELECT ((auth.jwt() ->> 'other'::text))::integer AS int4))")
    assert r.kind == "opaque" and "not a declared context value" in r.reasons[0]


def test_other_adapters():
    env = Env.of_spec(specs.session_spec())
    text = ("(user_id = ( SELECT (NULLIF(current_setting('app.uid'::text, true), ''::text))::uuid AS \"nullif\"))")
    r, _ = do(text, env=env, table="memberships")
    assert r.pred == {"cmp": [{"col": "user_id"}, "=", {"ctx": "uid"}]} and not r.hints
    r, _ = do("(user_id = (current_setting('app.uid'::text, true))::uuid)", env=env, table="memberships")
    assert r.pred == {"cmp": [{"col": "user_id"}, "=", {"ctx": "uid"}]} and r.hints
    env = Env.of_spec(specs.pg_roles_spec())
    r, _ = do('(user_id = ( SELECT (CURRENT_USER)::text AS "current_user"))', env=env, table="memberships")
    assert r.pred == {"cmp": [{"col": "user_id"}, "=", {"ctx": "uid"}]} and not r.hints
    r, _ = do("(user_id = CURRENT_USER)", env=env, table="memberships")
    assert r.pred == {"cmp": [{"col": "user_id"}, "=", {"ctx": "uid"}]} and r.hints


def test_unparseable_text_is_one_block():
    r, sink = do("(CASE WHEN level > 1 THEN true ELSE false END)")
    assert r.kind == "opaque" and r.pred == {"opaque": "op1"}
    assert sink.blocks["op1"]["columns"] == ["level"]
    with pytest.raises(Unreadable):
        parse("(level >")


def test_a_subquery_over_a_nullable_column_is_a_relation():
    """#49: a lookup by a nullable column (a courier's `user_id`, set only once the courier has an
    account) is a relation; its NULL rows are no pairs (the scarpar takeover, where the import
    stopped on it)."""
    env = env_of()
    env.tables["memberships"]["user_id"] = (env.tables["memberships"]["user_id"][0], True)
    r, _ = do(MEMBER, env=env)
    assert r.pred == MEMBER_ATOM and r.kind != "opaque"


# ----------------------------------------------------------------------------- SQL helpers read inline (#52)
HELPERS = {
    "is_member": {"params": ["t"], "expr": function_body(
        "select exists (\n  select 1 from public.memberships\n  where tenant_id = t and user_id = auth.uid()\n);")},
    "has_role": {"params": ["t", "roles"], "expr": function_body(
        "select exists (select 1 from public.memberships where tenant_id = t and user_id = auth.uid() "
        "and role = any(roles))")},
    "is_member_pos": {"params": [""], "expr": function_body(
        "select exists (select 1 from memberships where tenant_id = $1 and user_id = auth.uid())")},
}


def inlined(text: str, table: str = "docs", env: Env | None = None):
    env = env or env_of()
    calls: list = []
    sql = inline_functions(text, table, set(env.tables[table]), HELPERS, calls)
    r, sink = do(sql, env=env, table=table)
    return r, sink, calls


def test_a_one_line_sql_helper_reads_as_its_body():
    """#52: `is_member(tenant_id)` is the EXISTS its body holds, the argument in place of the
    parameter (named or positional), so it lifts to the membership; the call is recorded."""
    for text in ("is_member(tenant_id)", "is_member_pos(tenant_id)"):
        r, _, calls = inlined(text)
        assert r.kind == "lifted" and r.pred == MEMBER_ATOM, (text, r.reasons)
        assert [c for _, c in calls] == [text]
    assert function_body("select 1; select 2") is None  # one statement only


def test_a_helper_argument_stays_the_outer_rows_column():
    """The argument is qualified with the policy's table and the helper's FROM is aliased, so on
    the membership table itself `tenant_id` inside the body is the membership's and the argument
    is the policy row's (SQL's scoping: an aliased table answers only to its alias)."""
    env = env_of()
    r, _, _ = inlined("is_member(tenant_id)", table="memberships", env=env)
    assert r.pred == MEMBER_ATOM, r.reasons


def test_a_helper_with_constant_arguments_reads_their_values():
    """An array of constants is an argument the body can hold (`role = any(roles)` becomes an `in`);
    an argument that computes from a column cannot be placed, and the call stays as written."""
    env = env_of()
    env.tables["memberships"]["role"] = ("text", True)
    r, sink, _ = inlined("has_role(tenant_id, ARRAY['admin'::text, 'owner'::text])", env=env)
    assert r.kind == "lifted", r.reasons
    rel = r.pred["member"]["relation"]
    assert env.conditions[rel] == {"in": [{"col": "role"}, [{"const": "admin"}, {"const": "owner"}]]} or \
        env.conditions[rel] == {"or": [{"cmp": [{"col": "role"}, "=", {"const": "admin"}]},
                                       {"cmp": [{"col": "role"}, "=", {"const": "owner"}]}]}
    r, sink, calls = inlined("is_member((tenant_id || ''::text))")
    assert calls == [] and r.kind == "opaque" and sink.blocks["op1"]["sql"] == "is_member((tenant_id || ''::text))"


def test_an_opaque_part_of_an_inlined_text_keeps_the_call():
    """An opaque block runs as the invoker: a SECURITY DEFINER body must never be placed in one, so
    a whole inlined helper is put back as its call, and a fragment of one means read it again
    without inlining."""
    body = HELPERS["is_member"]["expr"].replace("t ", "(tenant_id) ")
    calls = [(body, "is_member(tenant_id)")]
    assert restore_calls(f"(level < 1) OR ({body})", calls) == "(level < 1) OR is_member(tenant_id)"
    assert restore_calls("user_id = auth.uid()", calls) is None


# ----------------------------------------------------------------------------- composed relations (D56)
NESTED_ARRAY = ("(project_id = ANY (ARRAY( SELECT projects.id\n   FROM projects\n  WHERE (projects.team_id = ANY "
                "(ARRAY( SELECT team_members.team_id\n           FROM team_members\n          WHERE "
                "(team_members.user_id = ( SELECT auth.uid() AS uid))))))))")
NESTED_ARRAY_2 = ("(task_id = ANY (ARRAY( SELECT tasks.id\n   FROM tasks\n  WHERE (tasks.project_id = ANY (ARRAY( "
                  "SELECT projects.id\n           FROM projects\n          WHERE (projects.team_id = ANY (ARRAY( SELECT "
                  "team_members.team_id\n                   FROM team_members\n                  WHERE "
                  "(team_members.user_id = ( SELECT auth.uid() AS uid)))))))))))")
NESTED_IN = ("(project_id IN ( SELECT projects.id\n   FROM projects\n  WHERE (projects.team_id IN ( SELECT "
             "team_members.team_id\n           FROM team_members\n          WHERE (team_members.user_id = auth.uid())))))")


def composed_env() -> Env:
    env = Env.of_spec(specs.composed_spec())
    env.composed = {}  # what the import starts from: no composed relation declared yet
    env.invalidate()
    return env


@pytest.mark.parametrize("text, table, hops", [
    (NESTED_ARRAY, "tasks", [("projects", "team_id", "id")]),
    (NESTED_IN, "tasks", [("projects", "team_id", "id")]),
    (NESTED_ARRAY_2, "comments", [("projects", "team_id", "id"), ("tasks", "project_id", "id")]),
])
def test_nested_memberships_lift_to_a_composed_relation(text, table, hops):
    env = composed_env()
    r, _ = do(text, env=env, table=table)
    assert r.kind == "lifted", r.reasons
    name = r.pred["member"]["relation"]
    assert env.composed[name] == ("member_of", tuple(h + (None,) for h in hops))
    assert r.pred["member"]["key"] == {"ctx": "uid"}
    # the same chain read again is the same relation
    r2, _ = do(text, env=env, table=table)
    assert r2.pred["member"]["relation"] == name and len(env.composed) == 1


NESTED_LIVE = ("(project_id = ANY (ARRAY( SELECT projects.id\n   FROM projects\n  WHERE ((projects.team_id = ANY "
               "(ARRAY( SELECT team_members.team_id\n           FROM team_members\n          WHERE "
               "(team_members.user_id = ( SELECT auth.uid() AS uid))))) AND (projects.archived = false)))))")


def test_a_nested_membership_with_a_condition_on_its_hop_lifts_with_the_condition():
    """#101: the hop's other WHERE conditions are the hop's own `where`."""
    env = Env.of_spec(specs.hop_condition_spec())
    env.composed = {}
    env.invalidate()
    r, _ = do(NESTED_LIVE, env=env, table="tasks")
    assert r.kind == "lifted", r.reasons
    (t, k, v, w), = env.composed[r.pred["member"]["relation"]][1]
    assert (t, k, v) == ("projects", "team_id", "id")
    assert json.loads(w) == {"cmp": [{"col": "archived"}, "=", {"const": False}]}


def test_a_nested_membership_through_a_pair_that_is_not_unique_stays_opaque():
    env = composed_env()
    env.keys["projects"] = [frozenset({"id", "name"})]
    r, sink = do(NESTED_ARRAY, env=env, table="tasks")
    assert r.kind == "opaque" and env.composed == {}
    assert any("selects projects.id by projects.team_id, and no primary key" in x for x in r.reasons), r.reasons
    env = composed_env()
    env.keys["projects"] = [frozenset({"id", "team_id"})]  # #33: the pair is the key, a membership table
    r, _ = do(NESTED_ARRAY, env=env, table="tasks")
    assert r.kind == "lifted", r.reasons
    env = composed_env()
    env.tables["projects"]["team_id"] = ("bigint", True)  # #101: a nullable hop column is read too
    r, _ = do(NESTED_ARRAY, env=env, table="tasks")
    assert r.kind == "lifted", r.reasons


OWNED_PROJECT = ("(EXISTS ( SELECT 1\n   FROM projects\n  WHERE ((projects.id = tasks.project_id) AND "
                 "(projects.owner_id = ( SELECT auth.uid() AS uid)))))")
JOINED_OWNER = ("(EXISTS ( SELECT 1\n   FROM (tasks\n     JOIN projects ON ((projects.id = tasks.project_id)))\n"
                "  WHERE ((tasks.id = comments.task_id) AND (projects.owner_id = ( SELECT auth.uid() AS uid)))))")
JOINED_TEAM = ("(EXISTS ( SELECT 1\n   FROM ((tasks t\n     JOIN projects p ON ((p.id = t.project_id)))\n"
               "     JOIN team_members tm ON ((tm.team_id = p.team_id)))\n"
               "  WHERE ((t.id = comments.task_id) AND (tm.user_id = ( SELECT auth.uid() AS uid)))))")


def owner_env() -> Env:
    env = composed_env()
    env.tables["projects"]["owner_id"] = ("uuid", False)
    env.invalidate()
    return env


def test_the_owner_of_the_parent_row_is_a_relation():
    """D60: the correlated EXISTS on the parent row's owner reads (owner_id, id) of projects,
    unique because id is the primary key."""
    env = owner_env()
    r, _ = do(OWNED_PROJECT, env=env, table="tasks")
    assert r.kind == "lifted", r.reasons
    name = r.pred["member"]["relation"]
    assert env.relations[name] == ("projects", "owner_id", "id")
    assert r.pred["member"]["key"] == {"ctx": "uid"} and r.pred["member"]["value"] == {"col": "project_id"}


@pytest.mark.parametrize("text, base, hops", [
    (JOINED_OWNER, ("projects", "owner_id", "id"), [("tasks", "project_id", "id")]),
    (JOINED_TEAM, ("team_members", "user_id", "team_id"), [("projects", "team_id", "id"), ("tasks", "project_id", "id")]),
])
def test_an_exists_over_a_join_lifts_to_a_composed_relation(text, base, hops):
    """D60: an EXISTS over inner joins that step from the key's table to the row's through keys is
    the composed relation of that chain, whatever order the joins are written in."""
    env = owner_env()
    r, _ = do(text, env=env, table="comments")
    assert r.kind == "lifted", r.reasons
    name = r.pred["member"]["relation"]
    of, chain = env.composed[name]
    assert env.relations[of] == base and [h[:3] for h in chain] == hops
    assert r.pred["member"]["key"] == {"ctx": "uid"} and r.pred["member"]["value"] == {"col": "task_id"}


CO_MEMBERS = ("(EXISTS ( SELECT 1\n   FROM (team_members a\n     JOIN team_members b ON ((b.team_id = a.team_id)))\n"
              "  WHERE ((a.user_id = ( SELECT auth.uid() AS uid)) AND (b.user_id = profiles.user_id))))")
CO_MEMBERS_ARRAY = ("(user_id = ANY (ARRAY( SELECT team_members.user_id\n   FROM team_members\n  WHERE "
                    "(team_members.team_id = ANY (ARRAY( SELECT team_members_1.team_id\n           FROM team_members "
                    "team_members_1\n          WHERE (team_members_1.user_id = ( SELECT auth.uid() AS uid))))))))")


@pytest.mark.parametrize("text", [CO_MEMBERS, CO_MEMBERS_ARRAY])
def test_users_who_share_a_team_are_a_composed_relation(text):
    """#33: the self-join of a membership table (users who share a team with the caller), as an
    EXISTS over a join or as nested subqueries, is the base relation followed back through the same
    table, a hop whose pair alone is unique."""
    env = Env.of_spec(specs.comember_spec())
    env.composed = {}
    env.invalidate()
    r, _ = do(text, env=env, table="profiles")
    assert r.kind == "lifted", r.reasons
    of, chain = env.composed[r.pred["member"]["relation"]]
    assert env.relations[of] == ("team_members", "user_id", "team_id")
    assert list(chain) == [("team_members", "team_id", "user_id", None)]
    assert r.pred["member"]["key"] == {"ctx": "uid"} and r.pred["member"]["value"] == {"col": "user_id"}


@pytest.mark.parametrize("text, reason", [
    (JOINED_OWNER.replace("(tasks.id = comments.task_id) AND ", ""), "without both a key filter and a correlation"),
    (JOINED_OWNER.replace("(projects.owner_id = ( SELECT auth.uid() AS uid))",
                          "(projects.owner_id = ( SELECT auth.uid() AS uid)) AND (tasks.title = 'x'::text)"),
     "filters a table other than the key's"),
    (JOINED_OWNER.replace("(projects.owner_id = ( SELECT auth.uid() AS uid))",
                          "(projects.owner_id = ( SELECT auth.uid() AS uid)) AND (projects.name = comments.body)"),
     "comments.body"),
    (JOINED_OWNER.replace("JOIN projects", "LEFT JOIN projects"), "other than an inner join"),
    (JOINED_TEAM.replace("(tm.team_id = p.team_id)", "(tm.team_id = t.project_id)"),
     "not one chain from the key's table to the row's"),
])
def test_a_joined_exists_outside_the_chain_shape_stays_opaque(text, reason):
    r, _ = do(text, env=owner_env(), table="comments")
    assert r.kind == "opaque" and any(reason in x for x in r.reasons), r.reasons


# ----------------------------------------------------------------------------- relation conditions (D61)
ADMIN_EXISTS = ("(EXISTS ( SELECT 1\n   FROM team_members\n  WHERE ((team_members.team_id = projects.team_id) AND "
                "(team_members.user_id = ( SELECT auth.uid() AS uid)) AND (team_members.role = ANY "
                "(ARRAY['lead'::text, 'owner'::text])))))")
ADMIN_ARRAY = ("(team_id = ANY (ARRAY( SELECT team_members.team_id\n   FROM team_members\n  WHERE "
               "((team_members.user_id = ( SELECT auth.uid() AS uid)) AND (team_members.role = ANY "
               "(ARRAY['lead'::text, 'owner'::text]))))))")
ADMIN_JOIN = ("(EXISTS ( SELECT 1\n   FROM (projects p\n     JOIN team_members tm ON ((tm.team_id = p.team_id)))\n"
              "  WHERE ((p.id = tasks.project_id) AND (tm.user_id = ( SELECT auth.uid() AS uid)) AND "
              "(tm.role = ANY (ARRAY['lead'::text, 'owner'::text])))))")
LEAD_OR_OWNER = {"in": [{"col": "role"}, [{"const": "lead"}, {"const": "owner"}]]}


def role_env() -> Env:
    env = owner_env()
    env.tables["team_members"]["role"] = ("text", True)
    env.invalidate()
    return env


@pytest.mark.parametrize("text, table", [(ADMIN_EXISTS, "projects"), (ADMIN_ARRAY, "projects")])
def test_a_condition_on_the_relation_table_is_the_relations_condition(text, table):
    """D61: what the subquery's WHERE says about the relation's own rows besides the key and the
    correlation is the relation's condition; read twice, it is one relation, apart from the
    relation without a condition on the same pair."""
    env = role_env()
    r, _ = do(text, env=env, table=table)
    assert r.kind == "lifted", r.reasons
    name = r.pred["member"]["relation"]
    assert name != "member_of" and env.relations[name] == ("team_members", "user_id", "team_id")
    assert env.conditions[name] == LEAD_OR_OWNER
    r2, _ = do(ADMIN_ARRAY if text is ADMIN_EXISTS else ADMIN_EXISTS, env=env, table=table)
    assert r2.pred["member"]["relation"] == name
    r3, _ = do(MEMBER.replace("tenant_id", "team_id").replace("memberships", "team_members"), env=env, table=table)
    assert r3.pred["member"]["relation"] == "member_of"


def test_a_joined_exists_with_a_condition_is_composed_over_the_condition():
    env = role_env()
    r, _ = do(ADMIN_JOIN, env=env, table="tasks")
    assert r.kind == "lifted", r.reasons
    of, chain = env.composed[r.pred["member"]["relation"]]
    assert env.relations[of] == ("team_members", "user_id", "team_id") and env.conditions[of] == LEAD_OR_OWNER
    assert list(chain) == [("projects", "team_id", "id", None)]


@pytest.mark.parametrize("cond, reason", [
    ("(team_members.user_id <> ( SELECT auth.uid() AS uid))", "context values are not allowed"),
    ("(team_members.role ~~ 'l%'::text)", "LIKE"),
    ("(team_members.team_id IN ( SELECT projects.team_id FROM projects))", "not a relation lookup"),
])
def test_a_condition_outside_the_relation_fragment_keeps_the_whole_membership_opaque(cond, reason):
    text = ADMIN_EXISTS.replace("(team_members.role = ANY (ARRAY['lead'::text, 'owner'::text]))", cond)
    env = role_env()
    r, sink = do(text, env=env, table="projects")
    assert r.kind == "opaque" and any(reason in x for x in r.reasons), r.reasons
    assert env.conditions == {}


def test_a_constant_key_reads_the_rows_in_one_state():
    """D60: with no context value in the subquery, its one constant comparison is the key; with
    two, which one is the key is not determined, and the membership stays opaque."""
    env = role_env()
    text = ("(EXISTS ( SELECT 1\n   FROM tasks\n  WHERE ((tasks.id = comments.task_id) AND (tasks.done = true))))")
    r, _ = do(text, env=env, table="comments")
    assert r.kind == "lifted", r.reasons
    assert env.relations[r.pred["member"]["relation"]] == ("tasks", "done", "id")
    assert r.pred["member"]["key"] == {"const": True}
    r, _ = do(text.replace("(tasks.done = true)", "(tasks.done = true) AND (tasks.title = 'x'::text)"), env=env,
              table="comments")
    assert r.kind == "opaque" and "which one is the key is not determined" in r.reasons[0]


def test_quoted_names_keep_their_case_and_bare_names_fold():
    """Postgres deparses a mixed-case name quoted and folds a bare one (D58): `"isArchived"` is the
    column isArchived, a bare `isArchived` is `isarchived`, another column of the fixture."""
    from tests.templates.specs import mixed_case_spec

    env = Env.of_spec(mixed_case_spec())
    r, _ = do('(NOT ("isArchived" = 1))', env=env, table="Doc")
    assert (r.kind, r.pred) == ("lifted", {"not": {"cmp": [{"col": "isArchived"}, "=", {"const": 1}]}})
    r, _ = do('("ownerId" IS NULL)', env=env, table="Doc")
    assert r.pred == {"is_null": {"col": "ownerId"}}
    r, _ = do("(isArchived = 1)", env=env, table="Doc")
    assert r.pred == {"cmp": [{"col": "isarchived"}, "=", {"const": 1}]}


def test_enum_label_shapes():
    """D59: Postgres deparses a label compared with an enum column as a cast to the type, quoted
    when its name is mixed-case; an IN list as = ANY over an array of such casts, NOT IN as <> ALL.
    A cast to a type the spec does not declare, or a label of none, stays opaque."""
    from tests.templates.specs import enum_spec

    env = env_of(enum_spec())
    r, _ = do("""(status = 'Draft'::"DocStatus")""", env=env)
    assert r.pred == {"cmp": [{"col": "status"}, "=", {"const": "Draft"}]}
    r, _ = do("""(status = ANY (ARRAY['Draft'::"DocStatus", 'it''s'::"DocStatus"]))""", env=env)
    assert r.pred == {"in": [{"col": "status"}, [{"const": "Draft"}, {"const": "it's"}]]}
    r, _ = do("""(status <> ALL (ARRAY['Draft'::"DocStatus", 'In review'::"DocStatus"]))""", env=env)
    assert r.pred == {"not": {"in": [{"col": "status"}, [{"const": "Draft"}, {"const": "In review"}]]}}
    r, _ = do("""(status = 'draft'::"DocStatus")""", env=env)
    assert r.kind == "opaque"
    r, _ = do("""(status = 'Draft'::docstatus)""", env=env)
    assert r.kind == "opaque"


def test_a_long_policy_name_keeps_its_role_suffix():
    """A policy for two roles is imported as one rule per role, the second suffixed with its role.
    Names are cut at 63 characters, so the suffix goes on a shortened name, never past the cut
    (chatbot-ui's 'Allow view access to collection files for non-private collections')."""
    from mls.pg.adopt import ident, suffixed

    name = "Allow view access to collection files for non-private collections"
    first, second = ident(name), suffixed(name, "authenticated")
    assert len(first) == len(second) == 63 and first != second
    assert second.endswith("_authenticated")
    assert suffixed("short", "anon") == "short_anon"


def shared_env() -> Env:
    env = composed_env()
    env.tables["projects"]["sharing"] = ("text", True)
    env.invalidate()
    return env


NOT_PRIVATE = {"cmp": [{"col": "sharing"}, "<>", {"const": "private"}]}


@pytest.mark.parametrize("text, table, hops", [
    ("(project_id IN ( SELECT projects.id FROM projects WHERE (projects.sharing <> 'private'::text)))", "tasks", []),
    ("(EXISTS ( SELECT 1 FROM projects p WHERE ((p.id = tasks.project_id) AND (p.sharing <> 'private'::text))))",
     "tasks", []),
    ("(task_id IN ( SELECT tasks.id FROM tasks WHERE (tasks.project_id IN ( SELECT projects.id FROM projects "
     "WHERE (projects.sharing <> 'private'::text)))))", "comments", [("tasks", "project_id", "id")]),
])
def test_rows_of_a_parent_that_meet_a_condition_are_a_set(text, table, hops):
    """#63: chatbot-ui's sharing: `col in (select id from parent where cond)` names no key, only the
    parent rows its condition keeps, so it is a set relation (no key) of the parent's own key; its
    correlated EXISTS twin is the same set, and a nested subquery is composed from it."""
    env = shared_env()
    r, _ = do(text, env=env, table=table)
    assert r.kind == "lifted", r.reasons
    assert "key" not in r.pred["member"]
    name = r.pred["member"]["relation"]
    of = env.composed[name][0] if hops else name
    assert env.relations[of] == ("projects", None, "id") and env.conditions[of] == NOT_PRIVATE
    assert [h[:3] for h in env.composed[name][1]] == hops if hops else name not in env.composed


def test_a_parent_condition_on_a_column_that_is_no_key_stays_opaque():
    """A set's value must be a key of its table on its own: `team_id` of projects is not."""
    r, _ = do("(team_id IN ( SELECT projects.team_id FROM projects WHERE (projects.sharing <> 'private'::text)))",
              env=shared_env(), table="tasks")
    assert r.kind == "opaque" and "no key of its own" in " ".join(r.reasons)


@pytest.mark.parametrize("text, expected", [
    ("(('owner'::text IS NULL) OR (level = 1))", {"cmp": [{"col": "level"}, "=", {"const": 1}]}),
    ("((NULL::text IS NULL) OR (level = 1))", {"lit": True}),
    ("((NULL::text IS NOT NULL) AND (level = 1))", {"lit": False}),
    ("((level = 1) = true)", {"cmp": [{"col": "level"}, "=", {"const": 1}]}),
    ("((level = 1) = false)", {"not": {"cmp": [{"col": "level"}, "=", {"const": 1}]}}),
    ("(true <> (level = 1))", {"not": {"cmp": [{"col": "level"}, "=", {"const": 1}]}}),
])
def test_constant_parts_fold_and_a_predicate_compared_with_true_is_the_predicate(text, expected):
    """#64: once an inlined helper's arguments are in place, `<constant> IS NULL` is TRUE or FALSE and
    an `and` / `or` drops (or is decided by) its constant parts; `p = true` is p, `p = false` not p,
    in three values as in two."""
    r, _ = do(text)
    assert r.kind == "lifted", r.reasons
    assert r.pred == expected


@pytest.mark.parametrize("text, expected", [
    (f"({UID} IS NOT NULL)", {"lit": True}),
    (f"({UID} IS NULL)", {"lit": False}),
    ("(auth.uid() IS NOT NULL)", {"lit": True}),
    (f"(({UID} IS NOT NULL) AND (level = 1))", {"cmp": [{"col": "level"}, "=", {"const": 1}]}),
    (f"(({CLEARANCE} IS NULL) OR (level = 1))", {"cmp": [{"col": "level"}, "=", {"const": 1}]}),
])
def test_a_context_value_is_never_null(text, expected):
    """#66: the model takes a context value as never NULL (an adapter's assumption), so `auth.uid()
    IS NOT NULL` is TRUE and `IS NULL` FALSE, and they fold like a constant's: supabase-tenant-rbac's
    "any signed-in user creates a group" is `with check ((select auth.uid()) is not null)`."""
    r, _ = do(text)
    assert r.kind == "lifted", r.reasons
    assert r.pred == expected
    assert any("context value is always set" in h for h in r.hints), r.hints


def test_a_helper_body_with_its_own_alias_defaults_and_qualified_parameters_inlines():
    """#64: the short call takes the parameter's default; the body's alias gives way to the inlined
    one, and a parameter written `fn.param` is the parameter."""
    from mls.pg.adopt import _qualified_params
    from mls.pg.lift import inline_functions, split_args

    expr = _qualified_params("exists(select 1 from members m where m.team_id = has_role_on.team_id "
                             "and (m.role = has_role_on.role or has_role_on.role is null))",
                             "has_role_on", ["team_id", "role"])
    assert "has_role_on." not in expr
    fns = {"has_role_on": {"params": ["team_id", "role"], "expr": expr, "definer": True,
                           "defaults": [None, "NULL::text"]}}
    out = inline_functions("(has_role_on(team_id) = true)", "tickets", {"team_id"}, fns)
    assert "from members mls_definer" in out and "mls_definer.team_id = (\"tickets\".\"team_id\")" in out
    assert "(NULL::text) is null" in out and " m." not in out
    assert split_args("NULL::text, 'a, b'::text, ARRAY[1, 2]") == ["NULL::text", "'a, b'::text", "ARRAY[1, 2]"]


ROLES = {"has": [{"col": "roles"}, {"const": "lead"}]}


@pytest.mark.parametrize("text, expected", [
    ("('lead'::text = ANY (roles))", ROLES),
    ("('lead'::text <> ALL (roles))", {"not": ROLES}),
    ("('lead'::text = ANY ((roles)::text[]))", ROLES),  # a varchar[] column
    ("(('lead'::text = ANY (roles)) AND (level = 1))", {"and": [ROLES, {"cmp": [{"col": "level"}, "=", {"const": 1}]}]}),
])
def test_a_label_among_an_array_columns_elements(text, expected):
    """#65: `'x' = ANY (col)` over an array column is `has`, and `'x' <> ALL (col)` its negation (in
    three values too: both are UNKNOWN on a NULL array, or on a NULL element without a match)."""
    r, _ = do(text, env=env_of(roles=("text[]", True)))
    assert r.kind == "lifted", r.reasons
    assert r.pred == expected


@pytest.mark.parametrize("text, reason", [
    ("(roles @> ARRAY['lead'::text])", "a NULL element"),
    ("(roles && ARRAY['lead'::text, 'admin'::text])", "a NULL element"),
    ("(level = ANY (roles))", "a text constant"),
])
def test_other_array_tests_stay_opaque(text, reason):
    """#65: `@>` and `&&` read a NULL element as no match (FALSE where `= ANY` is UNKNOWN), so they
    are not `has`; nor is a label taken from a column."""
    r, _ = do(text, env=env_of(roles=("text[]", True)))
    assert r.kind == "opaque" and reason in " ".join(r.reasons), r.reasons


def test_is_true_or_false_on_a_not_null_boolean_is_a_comparison():
    """#71: on a NOT NULL boolean column `b IS FALSE` is `b = false` (never UNKNOWN), as in
    graphile/starter's `CHECK ((is_primary IS FALSE) OR is_verified)`."""
    env = env_of(primary=("bool", False), maybe=("bool", True))
    r, _ = do("((\"primary\" IS FALSE) OR (level >= 0))", scope="check", env=env)
    assert r.kind == "lifted", r.reasons
    assert r.pred == {"or": [{"cmp": [{"col": "primary"}, "=", {"const": False}]},
                             {"cmp": [{"col": "level"}, ">=", {"const": 0}]}]}
    r, _ = do("(\"primary\" IS NOT TRUE)", scope="check", env=env)
    assert r.pred == {"not": {"cmp": [{"col": "primary"}, "=", {"const": True}]}}
    # a nullable boolean can be NULL, where IS FALSE is FALSE and `= false` UNKNOWN: not read
    r, _ = do("(maybe IS FALSE)", scope="check", env=env)
    assert r.kind != "lifted"


def test_a_column_tested_only_for_null_does_not_make_a_check_unknown():
    """#71: `(user_id IS NULL) <> (email IS NULL)` is never UNKNOWN, so the import's note must not
    say it passes when user_id is NULL."""
    env = env_of(owner=("int", True))
    assert nullable_columns("((owner IS NULL) <> (level IS NULL))", env.tables["docs"]) == set()
    assert nullable_columns("((owner IS NULL) OR (owner > 0))", env.tables["docs"]) == {"owner"}


def test_two_null_tests_compared_are_two_valued():
    """#109: `(a IS NULL) = (b IS NULL)` is never UNKNOWN: both hold or neither does; `<>` is
    exactly one."""
    env = env_of(owner=("int", True))
    a, b = {"is_null": {"col": "owner"}}, {"is_null": {"col": "level"}}
    r, _ = do("((owner IS NULL) = (level IS NULL))", scope="check", env=env)
    assert r.kind == "lifted" and r.pred == {"or": [{"and": [a, b]}, {"and": [{"not": a}, {"not": b}]}]}
    r, _ = do("((owner IS NULL) <> (level IS NOT NULL))", scope="check", env=env)
    assert r.pred == {"or": [{"and": [a, {"not": {"not": b}}]}, {"and": [{"not": a}, {"not": b}]}]}


def test_not_false_states_where_a_check_passes_on_null():
    """#139: a CHECK passes where it is UNKNOWN; `not_false` guards each atom by its nullable
    columns' IS NULL tests (IS NOT NULL under a NOT), and gives up on a part that is UNKNOWN for
    another reason."""
    kind_in = {"in": [{"col": "kind"}, [{"const": "a"}, {"const": "b"}]]}
    assert not_false(kind_in, {"kind"}) == {"or": [{"is_null": {"col": "kind"}}, kind_in]}
    lt = {"cmp": [{"col": "lo"}, "<", {"col": "hi"}]}
    gt = {"cmp": [{"col": "n"}, ">", {"const": 0}]}
    assert not_false({"and": [lt, gt]}, {"lo", "n"}) == {"and": [
        {"or": [{"is_null": {"col": "lo"}}, lt]}, {"or": [{"is_null": {"col": "n"}}, gt]}]}
    assert not_false({"not": gt}, {"n"}) == {"not": {"and": [{"not": {"is_null": {"col": "n"}}}, gt]}}
    assert not_false({"or": [gt, kind_in]}, {"n", "kind"}) == {"or": [
        {"is_null": {"col": "n"}}, gt, {"is_null": {"col": "kind"}}, kind_in]}
    assert not_false({"and": [gt, {"has": [{"col": "tags"}, {"const": "x"}]}]}, {"n"}) is None


def test_a_trusted_function_call_is_its_context_value():
    """#72: on the trusted_function adapter, a call of the function a context value comes from is
    that value, qualified or not (the import reads with the table's schema on the search path)."""
    from tests.templates import specs

    env = Env.of_spec(specs.function_spec())
    for call in ("mls_ident.current_uid()", "current_uid()", "( SELECT mls_ident.current_uid() AS current_uid)"):
        r, _ = do(f"(owner_id = {call})", env=env)
        assert r.kind == "lifted", (call, r.reasons)
        assert r.pred == {"cmp": [{"col": "owner_id"}, "=", {"ctx": "uid"}]}, call
    r, _ = do("(owner_id = other_uid())", env=env)
    assert r.kind != "lifted"


def test_an_optional_context_values_null_test_is_kept():
    """#75: a caller may lack an optional context value (graphile/starter's signed-out visitor),
    so `current_user_id() IS NULL` is read as the test it is, not folded."""
    env = env_of()
    env.optional = {"uid"}
    r, _ = do(f"(({UID} IS NOT NULL) AND (level = 1))", env=env)
    assert r.kind == "lifted", r.reasons
    assert r.pred == {"and": [{"not": {"is_null": {"ctx": "uid"}}}, {"cmp": [{"col": "level"}, "=", {"const": 1}]}]}
    assert not r.hints, r.hints


def test_a_user_null_test_is_kept_when_some_roles_sessions_lack_it():
    """#85 (nextbase), #98: Supabase's anon has no user id, and import declares `uid` never set in
    anon's sessions, so `auth.uid() IS NOT NULL` is the test it is (FALSE for anon, TRUE for a
    signed-in user), not folded to TRUE."""
    env = env_of()
    env.roles = [*env.roles, "anon"]
    env.optional = {"uid"}
    env.availability = {"uid": {"unset_for": ["anon"]}}
    env.invalidate()
    r, _ = do("(auth.uid() IS NOT NULL)", env=env)
    assert r.kind == "lifted", r.reasons
    assert r.pred == {"not": {"is_null": {"ctx": "uid"}}}
    assert not [h for h in r.hints if "always set" in h], r.hints


@pytest.mark.parametrize("text, role, expected", [
    ("(auth.role() = 'service_role'::text)", "authenticated", {"lit": False}),
    ("(auth.role() = 'authenticated'::text)", "authenticated", {"lit": True}),
    ("(auth.role() <> 'anon'::text)", "anon", {"lit": False}),
    ("((select auth.role()) = ANY (ARRAY['anon'::text, 'authenticated'::text]))", "anon", {"lit": True}),
    ("(NOT (auth.role() = 'anon'::text))", "authenticated", {"lit": True}),
    ("((level = 1) OR (auth.role() = 'service_role'::text))", "authenticated",
     {"cmp": [{"col": "level"}, "=", {"const": 1}]}),
])
def test_auth_role_is_the_rules_role(text, role, expected):
    """#86 (nextbase): Supabase's auth.role() is the caller's role, so in a rule of one role a test
    of it is TRUE or FALSE: `author_id = auth.uid() or auth.role() = 'service_role'` is the owner
    test for authenticated."""
    env = env_of()
    env.roles = ["anon", "authenticated"]
    env.role = role
    env.invalidate()
    r, _ = do(text, env=env)
    assert r.kind == "lifted", r.reasons
    assert r.pred == expected


def test_auth_role_without_a_role_is_not_read():
    r, _ = do("(auth.role() = 'service_role'::text)")
    assert r.kind != "lifted"


AUTHORIZE = """
declare
  bind_permissions int;
begin
  select count(*)
  from public.role_permissions
  where role_permissions.permission = authorize.requested_permission
    and role_permissions.role = (auth.jwt() ->> 'user_role')::public.app_role
  into bind_permissions;

  return bind_permissions > 0;
end;
"""


def test_the_counting_helper_is_its_exists():
    """#90: Supabase's documented `authorize()` counts matching rows into a variable and returns
    whether the count is positive: the EXISTS it means.  Any other plpgsql body is not read."""
    from mls.pg.lift import count_body

    assert count_body(AUTHORIZE) == (
        "exists (select 1 from public.role_permissions\n  where role_permissions.permission = "
        "authorize.requested_permission\n    and role_permissions.role = (auth.jwt() ->> 'user_role')::public.app_role)")
    assert count_body(AUTHORIZE.replace("count(*)\n  from public.role_permissions", "count(*) into bind_permissions "
                                        "from public.role_permissions").replace("\n  into bind_permissions;", ";")) \
        is not None
    for other in (AUTHORIZE.replace("> 0", "> 1"), AUTHORIZE.replace("return bind_permissions", "return other"),
                  AUTHORIZE.replace("begin", "begin perform 1;"), "begin return true; end;"):
        assert count_body(other) is None, other


def test_a_field_of_a_composite_column_is_read_as_the_field_column():
    """#94: `(metadata).owner`, as the compiler writes it and as a hand-written policy does (also
    qualified, `(docs.metadata).owner`), is the field column `metadata.owner`; a field of anything
    but a column stays opaque with a note that says so."""
    from tests.templates.specs import composite_spec

    env = Env.of_spec(composite_spec())
    want = {"cmp": [{"col": "metadata.owner"}, "=", {"ctx": "uid"}]}
    for text in ('(("metadata")."owner" = ( SELECT auth.uid() AS uid))', "((metadata).owner = auth.uid())",
                 "((endpoints.metadata).owner = auth.uid())"):
        r, sink = do(text, env=env, table="endpoints")
        assert (r.kind, r.pred) == ("lifted", want), text
    r, sink = do("((metadata).workspace IS NOT NULL)", env=env, table="endpoints")
    assert r.pred == {"not": {"is_null": {"col": "metadata.workspace"}}}
    # #96: what was not read, and why, named in the note
    for text, note in [("((row(1, 2)).f1 = 1)", "reads field f1 of `(row(1, 2))`, which is not a column"),
                       ("((metadata).owner.x = auth.uid())", "reads field x of `(metadata).owner`, which is not a column"),
                       ("((metadata).labels = auth.uid())", "field labels of composite column metadata is not modelled"),
                       ("(metadata IS NULL)", "column metadata is a composite column of endpoints: MLS reads its fields")]:
        r, sink = do(text, env=env, table="endpoints")
        assert r.kind == "opaque" and any(note in x for x in r.reasons), (text, r.reasons)


def test_a_plpgsql_body_of_guards_and_one_return_is_its_expression():
    """#95: guards fold from the end, `false` as `is not true and`, `true` as `is true or`; anything
    else in the body (a declaration, an assignment, a CASE) is not read."""
    from mls.pg.lift import plpgsql_body

    assert plpgsql_body("BEGIN\n  RETURN TRUE;\nEND;") == "TRUE"
    assert plpgsql_body("""begin
        if a is null then return false; end if;  -- no user
        if b then return true; end if;
        return c = 1;
    end""") == "((a is null) is not true and (((b) is true or (c = 1))))"
    for body in ("begin x := 1; return x = 1; end", "declare x int; begin return x = 1; end",
                 "declare r record; begin select * into r from t; return true; end",
                 "begin if a then raise notice 'hi'; end if; return b; end",
                 "begin return case when a then b end; end", "begin if a then return null; end if; return b; end",
                 "begin return a; return b; end"):
        assert plpgsql_body(body) is None, body


def test_a_plpgsql_body_with_declarations_assignments_and_raise_guards():
    """#140: declared variables take their defaults and assignments, substituted into what follows
    (an undeclared name, or a variable read before it holds a value, is not read); a guard that
    raises is read as returning false, and `plpgsql_raises` says so for the import's note."""
    from mls.pg.lift import plpgsql_body, plpgsql_raises

    body = """declare v_uid uuid;
    begin
      v_uid := (select auth.uid());
      if v_uid is null then raise exception 'not signed in; sign in'; end if;
      if p_company_id is null then return false; end if;
      return exists (select 1 from company_members m where m.company_id = p_company_id and m.user_id = v_uid);
    end"""
    assert plpgsql_body(body) == (
        "((((select auth.uid())) is null) is not true and (((p_company_id is null) is not true and (exists (select 1 "
        "from company_members m where m.company_id = p_company_id and m.user_id = ((select auth.uid())))))))")
    assert plpgsql_raises(body) and not plpgsql_raises("begin return true; end")
    assert plpgsql_body("declare x int := 2; begin x := x + 1; return x = 3; end") == "((2) + 1) = 3"
    assert plpgsql_body("declare x int; begin return true; end") == "true"  # an unused declaration
    # a quoted name and a qualified column are not the variable
    assert plpgsql_body("declare uid uuid := auth.uid(); begin return m.uid = uid and 'uid' <> ''; end") == \
        "m.uid = (auth.uid()) and 'uid' <> ''"


def test_a_plpgsql_select_into_without_from_is_an_assignment():
    """#168: `select e into v;` (or `select into strict v e;`) with no FROM returns one row, so it is
    `v := e`; one with a FROM, several columns, or an undeclared variable is not read, and `why`
    quotes the statement."""
    from mls.pg.lift import plpgsql_body

    body = """declare v boolean;
    begin
      select exists (select 1 from members m where m.team_id = p_team_id and m.user_id = auth.uid())
      into v;
      return v;
    end"""
    assert plpgsql_body(body) == \
        "(exists (select 1 from members m where m.team_id = p_team_id and m.user_id = auth.uid()))"
    assert plpgsql_body("declare v boolean; begin select into strict v exists (select 1 from t); return v; end") == \
        "(exists (select 1 from t))"
    for body, stop in [("declare v boolean; begin select exists (select 1) into v from t; return v; end",
                        "select exists (select 1) into v from t"),
                       ("declare v boolean; begin select a, b into v; return v; end", "select a, b into v"),
                       ("begin select exists (select 1) into v; return v; end", "select exists (select 1) into v")]:
        why: list[str] = []
        assert plpgsql_body(body, why) is None and why == [stop], (body, why)


def test_is_true_reads_only_over_a_test_that_is_never_unknown():
    """#95: `(x is null) is not true` is `not (x is null)` (IS NULL is never UNKNOWN); over a
    comparison, which may be UNKNOWN, IS [NOT] TRUE stays out of the fragment."""
    owner_null = {"is_null": {"col": "owner_id"}}
    for text, want in [("((owner_id IS NULL) IS NOT TRUE)", {"not": owner_null}),
                       ("((owner_id IS NULL) IS TRUE)", owner_null),
                       ("((owner_id IS NULL) IS FALSE)", {"not": owner_null}),
                       ("(((owner_id IS NULL) IS NOT TRUE) IS NOT FALSE)", {"not": owner_null})]:
        r, _ = do(text)
        assert (r.kind, r.pred) == ("lifted", want), (text, r.reasons)
    r, _ = do("((level > 1) IS NOT TRUE)")
    assert r.kind == "opaque" and any("IS TRUE / IS FALSE inside an expression" in x for x in r.reasons)


def test_a_hand_written_subquery_over_fields_is_a_membership():
    """#97: neutree's shapes, an EXISTS correlated on fields of both tables and an IN over a field,
    with a condition on a third field: a relation over the assignments' fields, keyed by the unique
    index on them."""
    from tests.templates.specs import field_relation_spec

    d = field_relation_spec().model_dump(mode="json", by_alias=True, exclude_none=True)
    d["relations"], d["rules"], d["properties"] = {}, [], []
    env = Env.of_spec(Spec.model_validate(d))
    want = {"key": {"ctx": "uid"}, "value": {"col": "metadata.workspace"}}
    for text, where in [
        ("(EXISTS ( SELECT 1 FROM assignments ra WHERE (((ra.spec).user_id = auth.uid()) AND "
         "((ra.spec).workspace = (endpoints.metadata).workspace))))", None),
        ("((metadata).workspace IN ( SELECT (assignments.spec).workspace FROM assignments "
         "WHERE ((assignments.spec).user_id = auth.uid())))", None),
        ("(EXISTS ( SELECT 1 FROM assignments ra WHERE (((ra.spec).user_id = auth.uid()) AND "
         "((ra.spec).workspace = (endpoints.metadata).workspace) AND ((ra.spec).role <> 'viewer'::text))))",
         {"cmp": [{"col": "spec.role"}, "<>", {"const": "viewer"}]})]:
        r, sink = do(text, env=env, table="endpoints")
        assert r.kind == "lifted", (text, r.reasons)
        m = r.pred["member"]
        assert {k: m[k] for k in want} == want
        assert sink.env.relations[m["relation"]] == ("assignments", "spec.user_id", "spec.workspace")
        assert sink.env.conditions.get(m["relation"]) == where


# ----------------------------------------------------------------------------- unions of membership subqueries
UNION_IN = ("(tenant_id IN ( SELECT memberships.tenant_id\n   FROM memberships\n  WHERE (memberships.user_id = "
            f"{UID})\nUNION ALL\n SELECT admins.tenant_id\n   FROM admins\n  WHERE (admins.user_id = {UID})))")
UNION_EXISTS = ("(EXISTS ( SELECT 1\n   FROM memberships m\n  WHERE ((m.tenant_id = docs.tenant_id) AND "
                f"(m.user_id = {UID}))\nUNION\n SELECT 1\n   FROM admins a\n  WHERE ((a.tenant_id = docs.tenant_id) "
                f"AND (a.user_id = {UID}))))")
UNION_ANY = (f"(tenant_id = ANY (ARRAY( SELECT memberships.tenant_id\n   FROM memberships\n  WHERE "
             f"(memberships.user_id = {UID})\nUNION ALL\n SELECT admins.tenant_id\n   FROM admins\n  WHERE "
             f"(admins.user_id = {UID}))))")


@pytest.mark.parametrize("text", [UNION_IN, UNION_EXISTS, UNION_ANY], ids=["in", "exists", "any"])
def test_a_union_of_membership_subqueries_is_the_or_of_its_arms(text):
    """#100: a value is in a UNION [ALL] of subqueries when it is in one of them, and an EXISTS over
    one holds when one arm has a row, so each arm is read as its own membership."""
    env = env_of()
    r, sink = do(text, env=env)
    assert r.kind == "lifted", r.reasons
    arms = r.pred["or"]
    assert [sink.env.relations[a["member"]["relation"]] for a in arms] == \
        [("memberships", "user_id", "tenant_id"), ("admins", "user_id", "tenant_id")]
    assert all(a["member"]["key"] == {"ctx": "uid"} and a["member"]["value"] == {"col": "tenant_id"} for a in arms)


def test_a_union_with_an_unreadable_arm_stays_one_opaque_block():
    """One arm the lifter cannot read keeps the whole union opaque (an opaque block is a policy's
    own text, and an arm alone is not), and the reason names the arm; INTERSECT and EXCEPT are
    no union of memberships."""
    r, sink = do(UNION_IN.replace("(admins.user_id = ", "((admins.user_id)::text ~~ 'x%'::text) AND (admins.user_id = "))
    assert r.kind == "opaque" and len(sink.blocks) == 1, r.reasons
    assert any("UNION" in x for x in r.reasons), r.reasons
    nested = (f"(id IN ( SELECT docs_1.id\n   FROM docs docs_1\n  WHERE (docs_1.tenant_id IN {UNION_IN[13:-1]})))")
    r, _ = do(nested)
    assert r.kind == "opaque" and any("UNION is read only as the whole subquery" in x for x in r.reasons), r.reasons
    for op in ("INTERSECT", "EXCEPT"):
        r, _ = do(UNION_IN.replace("UNION ALL", op))
        assert r.kind == "opaque" and any(op in x for x in r.reasons), r.reasons


def test_a_set_returning_helper_whose_body_is_a_union_reads_as_its_arms():
    """#100: `tenant_id in (select my_tenants())`, the helper's body a UNION of two lookups, is
    inlined arm by arm (each arm's FROM aliased) and read as the or of two memberships."""
    helpers = {"my_tenants": {"params": [], "set": True, "expr": function_body(
        "select tenant_id from memberships where user_id = auth.uid()\n"
        "union all select a.tenant_id from admins a where a.user_id = auth.uid()")}}
    env = env_of()
    sql = inline_functions("(tenant_id IN ( SELECT my_tenants() AS my_tenants))", "docs", set(env.tables["docs"]),
                           helpers, [])
    r, sink = do(sql, env=env)
    assert r.kind == "lifted", (sql, r.reasons)
    assert [sink.env.relations[a["member"]["relation"]] for a in r.pred["or"]] == \
        [("memberships", "user_id", "tenant_id"), ("admins", "user_id", "tenant_id")]


# ----------------------------------------------------------------------------- a scalar membership subquery
def logto_env() -> Env:
    """#104 (Logto): `tenants(db_user, id)`, `db_user` unique, and a tenant table."""
    spec = check_spec(load_spec(EXAMPLE.parent / "pg_roles_docs.mls"))
    d = spec.model_dump(mode="json", by_alias=True, exclude_none=True)
    d["tables"] = {"tenants": {"mode": "adopted", "columns": {"id": {"type": "text", "nullable": False},
                                                              "db_user": {"type": "text", "nullable": True},
                                                              "name": {"type": "text", "nullable": False}},
                               "primary_key": ["id"], "unique": [["db_user"]]},
                   "roles": {"mode": "adopted", "columns": {"id": {"type": "text", "nullable": False},
                                                            "tenant_id": {"type": "text", "nullable": False}},
                             "primary_key": ["id"]}}
    d["relations"], d["rules"], d["properties"], d["opaques"] = {}, [], [], {}
    return Env.of_spec(Spec.model_validate(d))


SCALAR = ("((tenant_id)::text = (( SELECT tenants.id\n   FROM tenants\n  WHERE ((tenants.db_user)::text = "
          "CURRENT_USER)))::text)")


def test_a_column_equal_to_a_scalar_subquery_on_a_unique_key_is_a_membership():
    """#104: with `db_user` unique the subquery has at most one row, and it differs from the
    membership only when it has none (UNKNOWN, where the membership is FALSE).  A policy passes a
    row only on TRUE, so in a policy, outside a NOT, the two are one policy."""
    env = logto_env()
    ctx = next(iter(env.context))
    r, sink = do(SCALAR, env=env, table="roles")
    assert r.kind == "lifted", r.reasons
    m = r.pred["member"]
    assert (m["key"], m["value"]) == ({"ctx": ctx}, {"col": "tenant_id"})
    assert sink.env.relations[m["relation"]] == ("tenants", "db_user", "id")


@pytest.mark.parametrize("text, scope, reason", [
    (f"(NOT {SCALAR})", "policy", "outside a NOT"),
    (SCALAR, "check", "outside a NOT"),
    (SCALAR.replace("tenants.db_user", "tenants.name").replace("(tenants.name)::text", "tenants.name"),
     "policy", "not unique"),
])
def test_a_scalar_subquery_stays_opaque_where_no_row_would_differ(text, scope, reason):
    """Under a NOT, or in a CHECK (which passes on UNKNOWN), a subquery with no row is not the
    membership's FALSE; on a key that is not unique Postgres raises an error where the membership
    would pass the row."""
    r, _ = do(text, env=logto_env(), table="roles", scope=scope)
    assert r.kind in ("opaque", "partial") and "member" not in json.dumps(r.pred), r.pred
    assert any(reason in x for x in r.reasons), r.reasons


def test_a_variadic_argument_is_the_array_it_passes():
    """#105 (Logto): `f(x, VARIADIC ARRAY[..])` passes the array as the variadic parameter itself,
    so it parses as the plain call, and a helper inlines with the array in the parameter's place."""
    tree = parse("check_type(level, VARIADIC ARRAY[1, 2])")
    assert tree.name == "check_type" and [type(a).__name__ for a in tree.args] == ["Col", "ArrayLit"]
    assert [x.text for x in tree.args[1].items] == ["1", "2"]
    helpers = {"level_in": {"params": ["l", "allowed"], "expr": function_body("select l = any(allowed)")}}
    env = env_of()
    sql = inline_functions("level_in(level, VARIADIC ARRAY[2, 3])", "docs", set(env.tables["docs"]), helpers, [])
    r, _ = do(sql, env=env)
    assert r.kind == "lifted" and r.pred == {"in": [{"col": "level"}, [{"const": 2}, {"const": 3}]]}, (sql, r.reasons)


def test_a_check_ordering_two_uuid_columns_lifts():
    """#113 (tokenqube's `dm_rooms`): `CHECK (user1_id < user2_id)` stores each unordered pair once;
    uuids are ordered (by their bytes), and a check may compare two columns of its row."""
    env = env_of(user1_id=("uuid", False), user2_id=("uuid", False))
    r, _ = do("(user1_id < user2_id)", scope="check", env=env)
    assert r.kind == "lifted" and r.pred == {"cmp": [{"col": "user1_id"}, "<", {"col": "user2_id"}]}, r.reasons


def test_the_length_of_a_text_column_lifts():
    """#112 (tokenqube): `CHECK (char_length(content) <= 500)`; `length` of text is the same function,
    a varchar column deparses with a cast, and a constant on the left flips."""
    env = env_of(content=("text", True))
    want = {"cmp": [{"char_length": {"col": "content"}}, "<=", {"const": 500}]}
    for text in ("(char_length(content) <= 500)", "(length(content) <= 500)",
                 "(char_length((content)::text) <= 500)", "(500 >= char_length(content))"):
        r, _ = do(text, scope="check", env=env)
        assert r.kind == "lifted" and r.pred == want, (text, r.reasons)
    r, _ = do("(char_length(level) <= 5)", scope="check", env=env)
    assert r.kind != "lifted"


def test_date_and_time_columns_and_their_order_lift():
    """#116 (the salon app): `date` and `time` columns are ordered types; a check orders two of them."""
    from mls.pg.lift import mls_type

    assert mls_type("date") == "date" and mls_type("time without time zone") == "time"
    env = env_of(open_time=("time", False), close_time=("time", False), start_date=("date", True),
                 end_date=("date", True))
    for text, want in (("(close_time > open_time)", [{"col": "close_time"}, ">", {"col": "open_time"}]),
                       ("(end_date >= start_date)", [{"col": "end_date"}, ">=", {"col": "start_date"}])):
        r, _ = do(text, scope="check", env=env)
        assert r.kind == "lifted" and r.pred == {"cmp": want}, (text, r.reasons)


def test_numeric_columns_and_their_checks_lift():
    """#117 (the finance app): `numeric(10,2)` is modelled with its precision and scale; a CHECK
    against `(0)::numeric` or a decimal literal lifts."""
    from mls.pg.lift import mls_type, numeric_parts

    assert mls_type("numeric(10,2)") == "numeric" and numeric_parts("numeric(10,2)") == (10, 2)
    assert mls_type("numeric") is None  # unconstrained: no fixed scale to encode at
    env = env_of(valor=("numeric", False))
    env.numeric_cols["docs"] = {"valor": (10, 2)}
    for text, want in (("(valor > (0)::numeric)", {"const": 0}), ("(valor >= 12.50)", {"const": "12.50"})):
        r, _ = do(text, scope="check", env=env)
        assert r.kind == "lifted" and r.pred["cmp"][2] == want, (text, r.reasons)


ADMIN = "COALESCE(((auth.jwt() -> 'app_metadata'::text) ->> 'role'::text) = 'admin'::text, false)"


def test_a_nested_claim_lifts_and_coalesce_false_is_the_test_in_a_policy():
    """#120 (the toy shop's `is_admin()`): `auth.jwt() -> 'app_metadata' ->> 'role'` is the claim path
    `app_metadata.role`; `coalesce(p, false)` is p in a policy (both deny on UNKNOWN), and only outside
    a NOT (there `not coalesce(p, false)` passes a row where `not p` is UNKNOWN)."""
    env = env_of()
    env.context["app_metadata_role"] = ("jwt.claims.app_metadata.role", "text")
    r, _ = do(ADMIN, env=env)
    assert r.kind == "lifted", r.reasons
    assert r.pred == {"cmp": [{"ctx": "app_metadata_role"}, "=", {"const": "admin"}]}
    r, _ = do(f"(NOT {ADMIN})", env=env)
    assert r.kind != "lifted"
    r, _ = do(f"({ADMIN} OR (level = 1))", env=env)
    assert r.kind == "lifted", r.reasons


def test_import_finds_a_nested_claim_in_the_deparsed_text():
    """#120: the claim scan reads the path of `((auth.jwt() -> 'app_metadata'::text) ->> 'role'::text)`."""
    from mls.pg.adopt import JWT_CLAIM

    text = "COALESCE((((auth.jwt() -> 'app_metadata'::text) ->> 'role'::text) = 'admin'::text), false)"
    assert [(o.count("->"), last) for o, last, _ in JWT_CLAIM.findall(text)] == [(1, "role")]
    assert [last for _, last, _ in JWT_CLAIM.findall("((auth.jwt() ->> 'clearance'::text))::integer")] == ["clearance"]


def test_a_column_among_a_session_list_lifts():
    """#121 (andpay): `program_id = ANY ((current_setting('app.program_ids', true))::uuid[])`, bare or
    through `nullif(.., '')` and the compiler's InitPlan, is the column among the array context
    value's elements; a scalar read of the array value, or an array read of a scalar one, is not."""
    from tests.templates.specs import ctx_array_spec

    env = Env.of_spec(ctx_array_spec())
    atom = {"has": [{"ctx": "program_ids"}, {"col": "program_id"}]}
    for text in ["(program_id = ANY ((current_setting('app.program_ids'::text, true))::uuid[]))",
                 "(program_id = ANY ((NULLIF(current_setting('app.program_ids'::text, true), ''::text))::uuid[]))",
                 "(program_id = ANY (( SELECT (NULLIF(current_setting('app.program_ids'::text, true), "
                 "''::text))::uuid[] AS nullif)))"]:
        r, _ = do(text, env=env, table="batch")
        assert r.kind == "lifted" and r.pred == atom, (text, r.reasons)
    r, _ = do("(NOT (vendor_id = ANY ((current_setting('app.vendor_ids'::text, true))::uuid[])))", env=env, table="batch")
    assert r.kind == "lifted" and r.pred == {"not": {"has": [{"ctx": "vendor_ids"}, {"col": "vendor_id"}]}}, r.reasons
    r, _ = do("(program_id = (current_setting('app.program_ids'::text, true))::uuid)", env=env, table="batch")
    assert r.kind != "lifted" and "an array of uuid" in " ".join(r.reasons), r.reasons
    r, _ = do("(program_id = ANY ((current_setting('app.program_id'::text, true))::uuid[]))", env=env, table="batch")
    assert r.kind != "lifted" and "holds one value" in " ".join(r.reasons), r.reasons





def test_a_key_compared_with_itself_lifts_as_equal_and_among_the_set():
    """`x in (select id from T where id = k)`: no relation pairs a column with itself, so it is
    `x = k` and x among T's keys (`profile_id in (select id from profiles where auth.uid() = id)`)."""
    from tests.templates.specs import staff_set_spec

    env = Env.of_spec(staff_set_spec())
    r, _ = do("(user_id IN ( SELECT staff.uid FROM staff WHERE (staff.uid = (current_setting('app.uid'::text, true))::uuid)))",
              env=env, table="orders")
    assert r.kind == "lifted", r.reasons
    assert r.pred == {"and": [{"cmp": [{"col": "user_id"}, "=", {"ctx": "uid"}]},
                              {"member": {"relation": "staff", "value": {"col": "user_id"}}}]}, r.pred

def test_the_user_among_a_role_table_lifts_as_a_set():
    """#124 (cs308's `EXISTS (SELECT 1 FROM sales_managers WHERE uid = auth.uid())`): an uncorrelated
    EXISTS whose one filter puts the user's value on a key of the table is the user among the set of
    that column's values; a filter on a column that is no key is not read."""
    from tests.templates.specs import staff_set_spec

    env = Env.of_spec(staff_set_spec())
    r, _ = do("(EXISTS ( SELECT 1 FROM staff WHERE (staff.uid = (current_setting('app.uid'::text, true))::uuid)))",
              env=env, table="orders")
    assert r.kind == "lifted" and r.pred == {"member": {"relation": "staff", "value": {"ctx": "uid"}}}, r.reasons
    r, _ = do("(EXISTS ( SELECT 1 FROM orders o WHERE (o.user_id = (current_setting('app.uid'::text, true))::uuid)))",
              env=env, table="orders")
    assert r.kind != "lifted", r.pred

def test_a_constant_among_a_session_list_lifts():
    """#123 (stark-os's `'admin' = ANY(get_user_roles())`): a constant among the array context
    value's elements lifts as `has` with the constant, also under NOT."""
    from tests.templates.specs import ctx_array_spec

    env = Env.of_spec(ctx_array_spec())
    u = "00000000-0000-0000-0000-000000000001"
    atom = {"has": [{"ctx": "program_ids"}, {"const": u}]}
    r, _ = do(f"('{u}'::uuid = ANY ((current_setting('app.program_ids'::text, true))::uuid[]))", env=env, table="batch")
    assert r.kind == "lifted" and r.pred == atom, r.reasons
    r, _ = do(f"(NOT ('{u}'::uuid = ANY ((current_setting('app.program_ids'::text, true))::uuid[])))", env=env, table="batch")
    assert r.kind == "lifted" and r.pred == {"not": atom}, r.reasons

def test_import_declares_a_session_list_an_array():
    """#121: the setting scan keeps the `[]` of `::uuid[]`, so import declares an array value."""
    from mls.pg.adopt import APP_SETTING

    text = ("(program_id = ANY ((NULLIF(current_setting('app.program_ids'::text, true), ''::text))::uuid[])) "
            "AND (id = (current_setting('app.program_id'::text, true))::uuid)")
    assert APP_SETTING.findall(text) == [("program_ids", "uuid", "[]"), ("program_id", "uuid", "")]


def test_a_text_column_in_lower_case_lifts():
    """#135 (THIX-ID): `lower(m.role) = any (array['admin', ...])`; lower of anything but a text column
    stays unread."""
    env = env_of(role=("text", False), level=("int", False))
    r, _ = do("(lower(role) = 'admin'::text)", scope="check", env=env)
    assert r.kind == "lifted" and r.pred == {"cmp": [{"lower": {"col": "role"}}, "=", {"const": "admin"}]}, r.reasons
    r, _ = do("(lower(role) = ANY (ARRAY['admin'::text, 'owner'::text]))", scope="check", env=env)
    assert r.kind == "lifted", r.reasons
    r, _ = do("(lower((level)::text) = '1'::text)", scope="check", env=env)
    assert r.kind != "lifted"

