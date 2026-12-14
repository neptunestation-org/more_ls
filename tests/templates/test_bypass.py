"""D54 on real Postgres: bypass paths over a governed table.  Found: a view that is not
`security_invoker` (directly, or over an invoker view), a materialized view, a SECURITY DEFINER
function a superuser owns whose body names the table, and one the table's owner owns while row
level security is not forced.  Not found: an invoker view, a view no app role may use, a function
that is not SECURITY DEFINER, one whose body does not name the table (or names it only in a comment), one whose EXECUTE is
revoked, one whose owner the policies bind, a view or function in a schema the app role has no
USAGE on (unless a definer function it reaches calls that function), a trigger function.  Drift reports the found ones as `hardening` with the
fix, `assumed` when the table assumes them (a stale assumption is a note); `mls status --dsn`
fails on them; `mls import` lists them."""
from __future__ import annotations

import json

import psycopg
import pytest

from mls.cli import main
from mls.compile import compile_spec
from mls.pg.adopt import import_schema
from mls.pg.catalog import bypass_paths
from mls.pg.drift import drift
from mls.pg.harness import Harness
from mls.props.report import to_markdown
from mls.props.runner import run_all
from tests.templates import specs

pytestmark = pytest.mark.pg

DB = "mls_bypass"
FOUND = {"view doc_titles": "view", "view outer_titles": "view", "view doc_counts": "materialized view",
         "function count_docs()": "function", "function private.count_reached()": "function"}
OBJECTS = """
create view doc_titles as select id, tenant_id from docs;
create view inner_titles with (security_invoker = true) as select id from docs;
create view outer_titles as select id from inner_titles;
create materialized view doc_counts as select tenant_id, count(*) from docs group by tenant_id;
create view invoker_titles with (security_invoker = true) as select id from docs;
create view hidden_titles as select id from docs;
grant select on doc_titles, inner_titles, outer_titles, doc_counts, invoker_titles to authenticated;

create function count_docs() returns bigint language sql security definer as $$ select count(*) from docs $$;
create function count_docs_invoker() returns bigint language sql as $$ select count(*) from docs $$;
create function unrelated() returns int language sql security definer as $$ select 1 $$;
create function mentions_docs() returns int language plpgsql security definer as $$
  begin -- replaces count_docs: reads docs
    return 1; /* insert into docs was removed */ end $$;
create function count_docs_revoked() returns bigint language sql security definer as $$ select count(*) from docs $$;
revoke execute on function count_docs_revoked() from public;
do $$ begin
  if not exists (select 1 from pg_roles where rolname = 'mls_plain') then create role mls_plain nologin; end if;
end $$;
create function count_docs_plain() returns bigint language sql security definer as $$ select count(*) from docs $$;
alter function count_docs_plain() owner to mls_plain;

create schema private;
create view private.titles as select id from docs;
grant select on private.titles to authenticated;
create function private.count_hidden() returns bigint language sql security definer as $$ select count(*) from docs $$;
create function private.count_reached() returns bigint language sql security definer as $$ select count(*) from docs $$;
create function reach() returns bigint language sql security definer as $$ select private.count_reached() $$;
create function stamp_docs() returns trigger language plpgsql security definer as $$
  begin update docs set id = id where false; return new; end $$;
"""


@pytest.fixture(scope="module")
def bypassed(pg_dsn):
    spec = specs.adopted_spec([{"rls": "not_forced"}])
    h = Harness(spec, compile_spec(spec), pg_dsn, DB)
    h.deploy()
    h.conn.execute(OBJECTS)
    yield spec, h, psycopg.conninfo.make_conninfo(pg_dsn, dbname=DB)
    h.close()


def _found(conn) -> dict[str, str]:
    paths = bypass_paths(conn, "public", ["docs", "memberships", "admins"], ["authenticated"])
    assert paths["memberships"] == [] and paths["admins"] == []
    assert all(f["roles"] == ["authenticated"] for f in paths["docs"])
    return {f["path"]: f["kind"] for f in paths["docs"]}


def test_the_bypass_paths_and_only_those_are_found(bypassed):
    _, h, _ = bypassed
    assert _found(h.conn) == FOUND


def test_a_fixed_path_is_no_longer_found(bypassed):
    _, h, _ = bypassed
    with h.conn.transaction(force_rollback=True):
        h.conn.execute("alter view doc_titles set (security_invoker = true)")
        h.conn.execute("revoke execute on function count_docs() from public")
        assert set(_found(h.conn)) == set(FOUND) - {"view doc_titles", "function count_docs()"}


def test_the_table_owner_bypasses_unless_row_level_security_is_forced(bypassed):
    _, h, _ = bypassed
    with h.conn.transaction(force_rollback=True):
        h.conn.execute("alter table docs owner to mls_plain")
        assert _found(h.conn)["function count_docs_plain()"] == "function"
        h.conn.execute("alter table docs force row level security")
        assert "function count_docs_plain()" not in _found(h.conn)


def test_drift_reports_them_as_hardening_with_the_fix(bypassed):
    spec, h, _ = bypassed
    res = drift(h.conn, spec, compile_spec(spec))
    assert not res.ok
    hard = sorted(i.object for i in res.by_kind("hardening"))
    assert len(hard) == len(FOUND) and all(" reaches table docs without its policies" in o for o in hard), hard
    assert ("view doc_titles reaches table docs without its policies: it runs as its owner (it is not "
            "security_invoker), and authenticated may use it (fix: alter view doc_titles set (security_invoker = "
            "true), or revoke its privileges from authenticated; or assume {\"bypass\": \"view doc_titles\"} on "
            "docs)") in hard
    assert any(o.startswith("function count_docs() reaches table docs without its policies: it is SECURITY "
                            "DEFINER, owned by ") and "fix: revoke execute on function count_docs() from public, "
                                                      "authenticated" in o for o in hard), hard


def test_assumed_paths_are_assumed_and_stated_in_the_proof_report(bypassed):
    _, h, _ = bypassed
    assume = [{"rls": "not_forced"}] + [{"bypass": p} for p in FOUND] + [{"bypass": "view gone"}]
    spec = specs.adopted_spec(assume)
    res = drift(h.conn, spec, compile_spec(spec))
    assert res.ok, [str(i) for i in res.items]
    assert len([i for i in res.by_kind("assumed") if "reaches table docs" in i.object]) == len(FOUND)
    assert any("view gone is not a bypass path now" in n for n in res.notes), res.notes
    report = to_markdown(spec, run_all(spec))
    assert "assumed: view doc_titles runs as its owner and reads `docs` without its policies" in report


def test_status_fails_on_an_unassumed_path_and_import_lists_them(bypassed, tmp_path, capsys):
    spec, h, dsn = bypassed
    p = tmp_path / "s.json"
    p.write_text(json.dumps(spec.model_dump(mode="json", by_alias=True, exclude_none=True)))
    assert main(["status", str(p), "--dsn", dsn]) == 2
    out = capsys.readouterr().out
    assert ("docs: proved (P1, P2, P3, P4, P5, P6, P7, P8, P9, P10); bypassed by view doc_counts, view doc_titles, "
            "view outer_titles, function private.count_reached(), function count_docs()") in out, out
    assert out.strip().endswith("status: 3 proved; 1 bypassed (see mls drift)")
    notes = import_schema(h.conn).notes
    assert {n.split(" reaches")[0] for n in notes if n.startswith("bypass path: ")} == {
        f"bypass path: {p}" for p in FOUND}


def test_lint_reports_an_unassumed_path_as_a_bypass_finding(bypassed, tmp_path, capsys):
    """#151: `mls lint --dsn` lists the same paths as findings, still exiting 0."""
    spec, _, dsn = bypassed
    p = tmp_path / "s.json"
    p.write_text(json.dumps(spec.model_dump(mode="json", by_alias=True, exclude_none=True)))
    assert main(["lint", str(p), "--dsn", dsn, "--json"]) == 0
    found = [f for f in json.loads(capsys.readouterr().out)["findings"] if f["kind"] == "bypass"]
    assert {f["message"].split(" reaches")[0] for f in found} == set(FOUND)
    assert all(f["table"] == "docs" for f in found)


def test_lint_reports_definer_functions_writing_a_membership_and_unpinned_search_paths(bypassed, tmp_path, capsys):
    """#152: a SECURITY DEFINER function that inserts into the table a relation reads says that its
    callers get the relation's access if its own checks let them; definer functions that do not pin
    search_path are listed, callable ones first and the trigger function last; a pinned one is not."""
    spec, h, dsn = bypassed
    h.conn.execute("""
        create function join_tenant(t int) returns void language sql security definer as $f$
          insert into memberships (user_id, tenant_id) values (auth.uid(), t) $f$;
        create function pinned_count() returns bigint language sql security definer
          set search_path = pg_catalog, public as $f$ select count(*) from docs $f$;""")
    try:
        p = tmp_path / "s.json"
        p.write_text(json.dumps(spec.model_dump(mode="json", by_alias=True, exclude_none=True)))
        assert main(["lint", str(p), "--dsn", dsn, "--json"]) == 0
        found = json.loads(capsys.readouterr().out)["findings"]
        joins = [f["message"] for f in found if f["kind"] == "bypass" and f["message"].startswith("function join_tenant")]
        assert joins == ["function join_tenant(integer) reaches the rows of memberships without its policies, used "
                         "by authenticated, every other role (it is granted to public); it writes this table, which relation member_of "
                         "reads, so whoever can call it gets the access the policies grant through it if its own "
                         "checks let them; join_tenant(integer) inserts into memberships user_id = @uid, tenant_id = "
                         "parameter t; it reads @uid"], joins
        definers = [f["message"].split(" runs as")[0] for f in found if f["kind"] == "definer"]
        assert "function join_tenant(integer)" in definers and "function count_docs()" in definers
        assert not any("pinned_count" in d for d in definers)
        assert definers[-1] == "trigger function stamp_docs()", definers
        assert all(f["annotations"] == ["mls drift prints the fix"] for f in found if f["kind"] == "bypass")
        count = next(f for f in found if f["message"].startswith("function count_docs() runs as"))
        assert count["message"].endswith("(authenticated may call it)")  # the default pack's fix line is apart
        assert count["annotations"][0].startswith("pin it: alter function count_docs() set search_path = ")
    finally:
        h.conn.execute("drop function join_tenant(int); drop function pinned_count()")


def test_a_mixed_case_path_is_named_as_sql_spells_it(bypassed):
    """A view named "DocTitles" is reported quoted (D58), so the fix runs as printed and an
    assumption written the same way matches it."""
    spec, h, _ = bypassed
    with h.conn.transaction(force_rollback=True):
        h.conn.execute('create view "DocTitles" as select id from docs; grant select on "DocTitles" to authenticated')
        assert _found(h.conn)['view "DocTitles"'] == "view"
        hard = [i.object for i in drift(h.conn, spec, compile_spec(spec)).by_kind("hardening")]
        fix = 'alter view "DocTitles" set (security_invoker = true)'
        assert any(fix in o for o in hard), hard
        h.conn.execute(fix)
        assert 'view "DocTitles"' not in _found(h.conn)


OUTSIDER = """
do $$ begin
  if not exists (select 1 from pg_roles where rolname = 'mls_outsider') then create role mls_outsider nologin; end if;
end $$;
"""


def test_the_lint_states_what_a_bypass_functions_filter_reads(bypassed):
    """#170: a definer function that picks rows by a parameter: its bypass finding states that its
    filter on the table compares a column with that parameter and reads no session value."""
    from mls.props.lint import bypass_findings

    spec, h, _ = bypassed
    with h.conn.transaction(force_rollback=True):
        h.conn.execute("""
            create function docs_of(p_tenant int) returns setof docs language sql security definer as $f$
              -- docs of one tenant
              select d.* from docs d where d.tenant_id = p_tenant
            $f$""")
        found = bypass_findings(spec, bypass_paths(h.conn, "public", ["docs"], ["authenticated"]))
    msg = next(f.message for f in found if f.message.startswith("function docs_of(integer)"))
    assert "; docs_of(integer) filters docs by tenant_id = parameter p_tenant; it reads no session value" in msg, msg


def test_roles_and_depends_name_the_functions_a_role_can_call(bypassed):
    """#170: `mls roles --dsn` lists per role the definer functions it may call, with the tables they
    reach and their filter facts; `mls depends --dsn` says whether such a function's filter on a
    table compares the column."""
    from mls.depends import function_uses
    from mls.roles import role_reach, table_lines

    spec, h, _ = bypassed
    with h.conn.transaction(force_rollback=True):
        h.conn.execute("""
            create function docs_of(p_tenant int) returns setof docs language sql security definer as $f$
              select d.* from docs d where d.tenant_id = p_tenant
            $f$""")
        paths = bypass_paths(h.conn, "public", ["docs"], list(spec.roles))
    r = next(x for x in role_reach(spec, paths) if x.role == "authenticated")
    assert ("function docs_of(integer): runs as its owner, reads docs without the policies; docs_of(integer) "
            "filters docs by tenant_id = parameter p_tenant; it reads no session value") in table_lines(r)
    assert ("function count_docs(): runs as its owner, reads docs without the policies; count_docs() reaches "
            "docs with no condition on its columns") in table_lines(r)
    assert not any("mentions_docs" in x for x in table_lines(r))  # its only mention is a comment
    assert "can call" in r.line(spec) and "that reach 1 table without the policies" in r.line(spec)
    uses = {u.path: u.line("tenant_id") for u in function_uses(spec, "tenant_id", paths)}
    assert uses["function docs_of(integer)"].endswith(
        "callable by authenticated): its filter compares tenant_id = parameter p_tenant"), uses
    assert uses["function count_docs()"].endswith("its filters do not compare tenant_id"), uses


def test_the_roles_and_depends_commands_read_the_database(bypassed, tmp_path, capsys):
    from mls.cli import main

    spec, _, dsn = bypassed
    path = tmp_path / "spec.mls.json"
    path.write_text(spec.model_dump_json(by_alias=True, exclude_none=True))
    assert main(["roles", str(path), "--role", "authenticated", "--dsn", dsn]) == 0
    out = capsys.readouterr().out
    assert "function count_docs(): runs as its owner, reads docs without the policies" in out, out
    assert main(["depends", str(path), "--column", "tenant_id", "--dsn", dsn]) == 0
    out = capsys.readouterr().out
    assert "Functions that reach these tables without their policies" in out, out
    assert "- function count_docs() reaches docs without its policies (callable by authenticated): its filters " \
           "do not compare tenant_id" in out, out


def test_the_api_pack_through_lint_on_the_database(bypassed, tmp_path, capsys):
    """#173: `mls lint --dsn --pack api_functions` derives a caller-supplied identity from the
    engine's facts on a live definer function; `--pack none` gives the bypass line alone."""
    spec, h, dsn = bypassed
    h.conn.execute("""
        create function docs_of(p_tenant int) returns setof docs language sql security definer as $f$
          select d.* from docs d where d.tenant_id = p_tenant $f$""")
    try:
        p = tmp_path / "s.json"
        p.write_text(json.dumps(spec.model_dump(mode="json", by_alias=True, exclude_none=True)))
        assert main(["lint", str(p), "--dsn", dsn, "--pack", "api_functions", "--json"]) == 0
        found = json.loads(capsys.readouterr().out)["findings"]
        mine = [f for f in found if f["kind"] == "caller-supplied identity"]
        assert [(f["level"], f["source"], f["facts"]["parameter_compares"]) for f in mine] == [
            ("conditional", "pack api_functions", ["tenant_id = parameter p_tenant"])], mine
        assert found[0]["kind"] == "caller-supplied identity"
        assert main(["lint", str(p), "--dsn", dsn, "--pack", "none", "--json"]) == 0
        found = json.loads(capsys.readouterr().out)["findings"]
        assert all(f["source"] == "engine" and f["annotations"] == [] for f in found)
        assert any(f["kind"] == "bypass" and f["facts"].get("parameter_filter") for f in found)
    finally:
        h.conn.execute("drop function docs_of(int)")


def test_a_path_only_a_role_outside_the_spec_may_use_is_found(bypassed):
    """#91: the roles asked about are every role not trusted with the table, not only the spec's."""
    spec, h, _ = bypassed
    with h.conn.transaction(force_rollback=True):
        h.conn.execute(OUTSIDER + """
            create function count_docs_outside() returns bigint language sql security definer as $$ select count(*) from docs $$;
            revoke execute on function count_docs_outside() from public;
            grant execute on function count_docs_outside() to mls_outsider""")
        paths = bypass_paths(h.conn, "public", ["docs"], ["authenticated"])["docs"]
        f = next(f for f in paths if f["path"] == "function count_docs_outside()")
        assert (f["roles"], f["outside"], f["grantees"], f["public"]) == ([], ["mls_outsider"], ["mls_outsider"], False)
        hard = [i.object for i in drift(h.conn, spec, compile_spec(spec)).by_kind("hardening")]
        assert any(o.startswith("function count_docs_outside() reaches table docs without its policies")
                   and "and mls_outsider (not roles of the spec) may use it (fix: revoke execute on function "
                       "count_docs_outside() from public, mls_outsider;" in o for o in hard), hard


def test_a_view_whose_owner_the_policies_bind_is_a_delegation(bypassed):
    """#92: a view owned by an app role the policies bind is no bypass path: its users act as the
    owner.  Drift notes it until the table assumes it, import writes the assumption, the proof report
    states it; a view owned by a bound role outside the spec is neither."""
    _, h, _ = bypassed
    with h.conn.transaction(force_rollback=True):
        h.conn.execute(OUTSIDER + """
            grant create on schema public to authenticated, mls_plain;
            create view lent_titles as select id from docs;
            alter view lent_titles owner to authenticated;
            create view plain_titles as select id from docs;
            alter view plain_titles owner to mls_plain;
            grant select on lent_titles, plain_titles to mls_outsider""")
        paths = bypass_paths(h.conn, "public", ["docs"], ["authenticated"])["docs"]
        assert "view plain_titles" not in {f["path"] for f in paths}
        f = next(f for f in paths if f["path"] == "view lent_titles")
        assert (f["kind"], f["owner"], f["outside"]) == ("delegation", "authenticated", ["mls_outsider"])
        plain = specs.adopted_spec([{"rls": "not_forced"}])
        res = drift(h.conn, plain, compile_spec(plain))
        assert not any("lent_titles" in i.object for i in res.items), [str(i) for i in res.items]
        assert any("view lent_titles runs as its owner authenticated, whom the policies bind" in n
                   and '{"delegate": "view lent_titles as authenticated to mls_outsider"}' in n for n in res.notes)
        spec = specs.adopted_spec([{"rls": "not_forced"},
                                   {"delegate": "view lent_titles as authenticated to mls_outsider"}])
        res = drift(h.conn, spec, compile_spec(spec))
        assert ("view lent_titles lets mls_outsider (not roles of the spec) act as authenticated on table docs "
                "(its owner is bound by the policies)") in [i.object for i in res.by_kind("assumed")]
        assert not any("lent_titles" in n for n in res.notes), res.notes
        assert ("assumed: `mls_outsider` reach `docs` through view lent_titles, which runs as its owner "
                "`authenticated`; the policies bind `authenticated`") in to_markdown(spec, run_all(spec))
        imported = import_schema(h.conn)
        assert {"delegate": "view lent_titles as authenticated to mls_outsider"} in imported.spec["tables"]["docs"]["assume"]
        assert not any("lent_titles" in n for n in imported.notes if n.startswith("bypass path: "))
