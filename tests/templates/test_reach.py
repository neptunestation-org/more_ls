"""#110 on real Postgres: a foreign trigger whose function runs as the caller needs the caller's
privileges on the tables its body touches.  tokenqube's shape: an AFTER UPDATE trigger on `docs` that
inserts (here: nothing) into `admins`, on which the spec gives `authenticated` SELECT only.  The update
P10 proves allowed fails with permission denied; drift reports it as `hardening` with the fix, and
each fix (a SECURITY DEFINER function, a policy that admits no row) makes the update pass.  Preflight
notes it, and notes a privilege the deploy revokes where no policy admits the role; import notes the
trigger."""
from __future__ import annotations

import uuid

import psycopg
import pytest

from mls.compile import compile_spec
from mls.pg.adopt import import_schema
from mls.pg.drift import drift
from mls.pg.harness import Harness
from mls.pg.preflight import preflight
from mls.pg.reach import invoker_triggers, lost_writes
from tests.templates import specs

pytestmark = pytest.mark.pg

DB = "mls_reach"
USER = str(uuid.UUID(int=7))
TRIGGER = f"""
insert into memberships values ('{USER}', 1);
insert into docs values (1, 1, null, 0, 0);
create function log_price() returns trigger language plpgsql as $$
  begin
    insert into admins (user_id, tenant_id) select m.user_id, m.tenant_id from memberships m where false;
    return new;
  end $$;
create trigger log_price after update on docs for each row execute function log_price();
"""


@pytest.fixture(scope="module")
def deployed(pg_dsn):
    spec = specs.adopted_spec([{"rls": "not_forced"}])
    h = Harness(spec, compile_spec(spec), pg_dsn, DB)
    h.deploy()
    h.conn.execute(TRIGGER)
    yield spec, h
    h.close()


def _update(h: Harness) -> str | None:
    """The member's update of their document, as `authenticated`: None, or the error."""
    with psycopg.connect(psycopg.conninfo.make_conninfo(h.dsn, dbname=DB), autocommit=True) as conn, \
            conn.cursor() as cur:
        h._begin_ctx(cur, "authenticated", {"uid": USER, "clearance": 3})
        try:
            cur.execute("update docs set level = 1 where id = 1")
            return None
        except psycopg.Error as e:
            return str(e).splitlines()[0]
        finally:
            cur.execute("rollback")


def test_the_update_fails_and_drift_reports_it_with_the_fix(deployed):
    spec, h = deployed
    assert _update(h) == "permission denied for table admins"
    hard = [i.object for i in drift(h.conn, spec, compile_spec(spec)).by_kind("hardening")]
    assert ("trigger log_price on docs runs log_price() as the caller, and it inserts into table admins: "
            "authenticated fires it (on update) but has no insert privilege on admins under the spec, so the "
            "statement fails with permission denied (fix: alter function log_price() security definer, so that "
            "it runs as its owner, or give authenticated an insert policy on admins that admits no row (check "
            "false), which keeps the privilege)") in hard, hard


def test_a_security_definer_function_fixes_it(deployed):
    spec, h = deployed
    h.conn.execute("alter function log_price() security definer")
    try:
        assert _update(h) is None
        hard = drift(h.conn, spec, compile_spec(spec)).by_kind("hardening")
        assert not any("log_price" in i.object for i in hard), [i.object for i in hard]
    finally:
        h.conn.execute("alter function log_price() security invoker")


def test_a_policy_that_admits_no_row_fixes_it(deployed):
    spec, h = deployed
    d = specs.base()
    d["tables"]["docs"]["mode"] = "adopted"
    d["rules"].append({"id": "R10", "kind": "policy", "name": "keep_insert", "table": "admins",
                       "role": "authenticated", "command": "insert", "mode": "permissive",
                       "check": {"lit": False}})
    fixed = specs.make(d)
    assert lost_writes(fixed, invoker_triggers(h.conn, "public")) == []
    h.conn.execute("grant insert on admins to authenticated; "
                   "create policy keep_insert on admins for insert to authenticated with check (false)")
    try:
        assert _update(h) is None
    finally:
        h.conn.execute("drop policy keep_insert on admins; revoke insert on admins from authenticated")


def test_preflight_notes_the_trigger_and_a_privilege_no_policy_admits(deployed):
    spec, h = deployed
    with h.conn.transaction(force_rollback=True):
        h.conn.execute("grant delete on memberships to authenticated")
        notes = preflight(h.conn, spec).notes
    assert any(n.startswith("trigger log_price on docs runs log_price() as the caller") for n in notes), notes
    assert ("table 'memberships': the deploy revokes delete from authenticated, which no policy admits today: a "
            "statement of authenticated's that matches no row there now fails with permission denied instead (an "
            "application may treat the error differently)") in notes, notes
    assert not any("revokes" in n and "'docs'" in n for n in notes), notes  # docs' privileges are the spec's


def test_import_notes_the_trigger(deployed):
    _, h = deployed
    notes = import_schema(h.conn).notes
    assert ("trigger log_price on docs runs log_price() as the caller, which needs insert on admins; select on "
            "memberships: the deploy grants a role only what its rules use, so a role that fires it without "
            "those privileges fails with permission denied (make the function SECURITY DEFINER, or give the role "
            "a policy for each command; preflight and drift name the roles)") in notes, notes
