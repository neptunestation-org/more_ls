"""#54 on real Postgres: an inclusion into a relation with a condition is two constraint triggers
checked at commit (mutation INCLUSION_NOT_DEFERRED refuses a project written before its lead's
row), they follow the rows the transaction keeps, and the referencing side reads the referenced
row FOR SHARE: a writer that demotes a lead while another names them on a new project waits for
neither without it (mutation INCLUSION_NO_LOCK), and both commit."""
from __future__ import annotations

import threading
import time

import psycopg
import pytest

from mls.compile import compile_spec
from mls.compile.mutations import Mutation
from mls.pg.harness import Harness
from tests.templates import specs

pytestmark = pytest.mark.pg

LEAD = "insert into team_members (user_id, team_id, role) values (%s, 1, %s)"
PROJECT = "insert into projects (id, team_id, name, lead_id) values (%s, 1, 'p', %s)"


def deployed(pg_dsn, mutations=frozenset()) -> Harness:
    spec = specs.filtered_inclusion_spec()
    h = Harness(spec, compile_spec(spec, set(mutations)), pg_dsn, "mls_filtered_incl")
    h.deploy()
    h.conn.autocommit = True
    return h


def outcome(conn: psycopg.Connection, *statements: tuple[str, tuple]) -> str:
    """'ok', or 'refused' when an inclusion's trigger raised (at the statement or at commit)."""
    try:
        with conn.transaction():
            for sql, args in statements:
                conn.execute(sql, args)
    except psycopg.errors.ForeignKeyViolation:
        return "refused"
    return "ok"


@pytest.mark.parametrize("mutated", [False, True])
def test_a_project_and_its_lead_go_together_in_one_transaction(pg_dsn, mutated):
    h = deployed(pg_dsn, {Mutation.INCLUSION_NOT_DEFERRED} if mutated else set())
    u, v = h.adapter.harness_user_values(2)
    try:
        assert outcome(h.conn, (PROJECT, (1, u)), (LEAD, (u, "a"))) == ("refused" if mutated else "ok")
        if mutated:
            return
        # still enforced at commit: a lead who is a member but not with role 'a', and a demotion
        assert outcome(h.conn, (LEAD, (v, "b")), (PROJECT, (2, v))) == "refused"
        assert outcome(h.conn, ("update team_members set role = null where user_id = %s", (u,)),) == "refused"
        assert outcome(h.conn, ("delete from team_members where user_id = %s", (u,)),) == "refused"
        # what the transaction leaves is what counts: demoted and promoted back, or a project
        # without a lead that is gone again by commit
        assert outcome(h.conn, ("update team_members set role = 'b' where user_id = %s", (u,)),
                       ("update team_members set role = 'a' where user_id = %s", (u,))) == "ok"
        assert outcome(h.conn, (PROJECT, (3, v)), ("delete from projects where id = %s", (3,))) == "ok"
        # the lead moves to another member along with the role
        assert outcome(h.conn, (LEAD, (v, "a")), ("update projects set lead_id = %s where id = 1", (v,)),
                       ("update team_members set role = 'b' where user_id = %s", (u,))) == "ok"
    finally:
        h.close()


def _demote_while_naming(pg_dsn: str, dbname: str, lead) -> dict[str, str]:
    """Writer `demote` changes the lead's role and runs its checks at once (no project names the
    lead yet), then holds its transaction open; writer `name` then adds a project led by them and
    runs its checks.  The outcomes, by writer."""
    db_dsn = psycopg.conninfo.make_conninfo(pg_dsn, dbname=dbname)
    checked = threading.Event()
    out: dict[str, str] = {}

    def demote():
        with psycopg.connect(db_dsn, autocommit=True) as conn:
            try:
                with conn.transaction():
                    conn.execute("update team_members set role = 'b' where user_id = %s", (lead,))
                    conn.execute("set constraints all immediate")
                    checked.set()
                    time.sleep(0.5)
                out["demote"] = "ok"
            except psycopg.errors.ForeignKeyViolation:
                out["demote"] = "refused"
            finally:
                checked.set()

    def name():
        checked.wait()
        with psycopg.connect(db_dsn, autocommit=True) as conn:
            out["name"] = outcome(conn, (PROJECT, (1, lead)), ("set constraints all immediate", ()))

    threads = [threading.Thread(target=demote), threading.Thread(target=name)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return out


@pytest.mark.parametrize("mutations,holds", [(set(), True), ({Mutation.INCLUSION_NO_LOCK}, False)])
def test_a_lead_demoted_while_named_on_a_project(pg_dsn, mutations, holds):
    """The demotion's check sees no project (the other is not committed); the naming's check reads
    the lead's row FOR SHARE, so it waits for the demotion to commit and then finds no lead.
    Without the lock it reads the committed row, still a lead, and both commit."""
    h = deployed(pg_dsn, mutations)
    lead = h.adapter.harness_user_values(1)[0]
    try:
        h.conn.execute(LEAD, (lead, "a"))
        out = _demote_while_naming(pg_dsn, h.dbname, lead)
        led = h.conn.execute("select count(*) from projects p join team_members m on m.user_id = p.lead_id "
                             "and m.team_id = p.team_id and m.role = 'a'").fetchone()[0]
        projects = h.conn.execute("select count(*) from projects").fetchone()[0]
    finally:
        h.close()
    if holds:
        assert out == {"demote": "ok", "name": "refused"} and projects == 0, out
    else:
        assert out == {"demote": "ok", "name": "ok"} and projects == 1 and led == 0, out


def test_preflight_reads_the_rows_the_triggers_would_refuse_and_drift_is_clean(pg_dsn):
    """A trigger, unlike a foreign key's VALIDATE, never reads the rows already there, so preflight
    does: a project whose lead is a member with another role, before the inclusion is added.  The
    deployed triggers and functions are what drift expects."""
    from mls.pg.drift import drift
    from mls.pg.preflight import preflight

    base, full = specs.filtered_inclusion_base_spec(), specs.filtered_inclusion_spec()
    h = Harness(base, compile_spec(base), pg_dsn, "mls_filtered_incl")
    h.deploy()
    h.conn.autocommit = True
    u = h.adapter.harness_user_values(1)[0]
    try:
        h.conn.execute(LEAD, (u, "b"))
        h.conn.execute(PROJECT, (1, u))
        v = preflight(h.conn, full, base).violations
        assert [(x.rule_id, x.table, x.count) for x in v] == [("I1", "projects", 1)], [str(x) for x in v]
        assert "not in lead_of" in v[0].what
        h.conn.execute("update team_members set role = 'a'")
        assert preflight(h.conn, full, base).violations == []
    finally:
        h.close()
    h = deployed(pg_dsn)
    try:
        d = drift(h.conn, full, compile_spec(full))
        assert d.ok, [str(i) for i in d.items]
    finally:
        h.close()


LONG = "projects_with_a_name_long_enough_to_overflow_generated_names"  # 60 characters


def _long(spec, condition: str = "a"):
    """#102: the fixture with `projects` renamed to LONG, the lead's role `condition`: the
    inclusion's two functions, `mls_incl_<table>_<name>` and `..._target`, are over 63 bytes."""
    from mls.spec import check_spec
    from mls.spec.model import Spec

    d = spec.model_dump(mode="json", by_alias=True, exclude_none=True)

    def walk(v):
        if isinstance(v, str):
            return LONG if v == "projects" else v
        if isinstance(v, list):
            return [walk(x) for x in v]
        if isinstance(v, dict):
            return {(LONG if k == "projects" else k): walk(x) for k, x in v.items()}
        return v
    d = walk(d)
    d["relations"]["lead_of"]["where"] = {"cmp": [{"col": "role"}, "=", {"const": condition}]}
    return check_spec(Spec.model_validate(d))


def test_an_inclusion_on_a_long_table_name_deploys_migrates_and_still_refuses(pg_dsn):
    """#102: Postgres cuts names at 63 bytes, so the inclusion's two functions were one name and the
    deploy failed (`DuplicateFunction`).  Bounded names keep them two objects: the deploy and drift
    agree, a migration changing both functions applies, and a project naming a member who is no
    lead under the new condition is refused."""
    from mls.compile.migrate import migrate
    from mls.pg.apply import apply_migration
    from mls.pg.drift import drift

    v1, v2 = _long(specs.filtered_inclusion_spec()), _long(specs.filtered_inclusion_spec(), "b")
    h = Harness(v1, compile_spec(v1), pg_dsn, "mls_long_incl")
    h.deploy()
    h.conn.autocommit = True
    u = h.adapter.harness_user_values(1)[0]
    project = PROJECT.replace("projects", f'"{LONG}"')
    try:
        assert drift(h.conn, v1, compile_spec(v1)).ok
        apply_migration(h.conn, migrate(v1, v2, allow_destructive=True))
        assert drift(h.conn, v2, compile_spec(v2)).ok
        h.conn.execute(LEAD, (u, "a"))
        assert outcome(h.conn, (project, (1, u))) == "refused"  # 'a' leads no more
        h.conn.execute("update team_members set role = 'b'")
        assert outcome(h.conn, (project, (2, u))) == "ok"
    finally:
        h.close()


def test_preflight_names_an_object_the_deploy_would_collide_with(pg_dsn):
    """#107 (Logto): the inclusion's trigger is a constraint trigger, which shares its namespace with
    the table's constraints, so a CHECK of the same name (the one the rule replaces) fails the deploy;
    so does a function of the inclusion's name.  Preflight names each, with the fix."""
    from mls.compile.fk import incl_fn_name
    from mls.pg.preflight import preflight

    base, full = specs.filtered_inclusion_base_spec(), specs.filtered_inclusion_spec()
    rule = next(r for r in full.rules if r.id == "I1")
    h = Harness(base, compile_spec(base), pg_dsn, "mls_filtered_incl")
    h.deploy()
    h.conn.autocommit = True
    try:
        assert preflight(h.conn, full, base).errors == []
        h.conn.execute(f'alter table projects add constraint "{rule.name}" check (lead_id is not null)')
        h.conn.execute(f'create function "{incl_fn_name(rule)}"() returns trigger language plpgsql as '
                       f'$f$ begin return null; end $f$')
        errs = preflight(h.conn, full, base).errors
        msgs = [e.message for e in errs]
        assert any(f"trigger {rule.name} on projects" in m and "constraint" in m for m in msgs), msgs
        assert any(incl_fn_name(rule) in m and "function" in m for m in msgs), msgs
        assert all(e.path.startswith("$.rules[") for e in errs) and all(e.fix for e in errs), errs
    finally:
        h.close()
