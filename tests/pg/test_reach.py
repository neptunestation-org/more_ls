"""#110 without Postgres: what a foreign trigger's body reads and writes, and the roles that fire it
without the privilege the spec gives them.  `tests/templates/test_reach.py` ties it to Postgres."""
from __future__ import annotations

from mls.pg.reach import Trigger, body_reach, lost_writes, trigger_events
from tests.templates import specs

GOVERNED = {"docs", "memberships", "admins", "Audit"}

# tokenqube's log_price_history, on the fixture's tables
LOG = """
begin
  -- record the price
  if new.status = 'completed' and old.status <> 'completed' then
    insert into public.admins (user_id, tenant_id)
    select m.user_id, m.tenant_id from memberships m where m.tenant_id = new.tenant_id;
  end if;
  return new;
end
"""


def test_the_statements_a_body_needs_privileges_for():
    assert body_reach(LOG, GOVERNED, "public") == {"admins": {"insert"}, "memberships": {"select"}}
    assert body_reach("update docs set title = 'from admins' where id = new.id", GOVERNED, "public") == {
        "docs": {"update", "select"}}
    assert body_reach("delete from only memberships", GOVERNED, "public") == {"memberships": {"delete"}}
    assert body_reach('perform 1 from "Audit" a join admins x on true', GOVERNED, "public") == {
        "Audit": {"select"}, "admins": {"select"}}


def test_a_table_of_another_schema_a_string_or_a_comment_is_not_reached():
    body = """insert into audit.docs values (1);  -- update admins
              raise notice 'delete from memberships';
              select extract(epoch from now()) into x; /* from admins */"""
    assert body_reach(body, GOVERNED, "public") == {}


def test_comments_are_blanked_and_quoted_text_kept():
    """#170: a `--` or nested `/* */` comment is blanked; a string, a quoted identifier and
    dollar-quoted text are kept whole, a `--` inside them included (a string may be executed)."""
    from mls.pg.catalog import without_comments

    body = "select 1; -- from docs\n/* docs /* nested docs */ still docs */ select '--' || \"a--b\"; $q$ -- docs $q$"
    out = without_comments(body)
    assert "docs" not in out.replace("$q$ -- docs $q$", ""), out
    assert "'--'" in out and '"a--b"' in out and "$q$ -- docs $q$" in out
    assert without_comments("select $1 -- docs") == "select $1  "
    assert body_reach("select 1; /* insert into admins */ select ' -- '", GOVERNED, "public") == {}
    assert body_reach("select ' -- '; delete from docs", GOVERNED, "public") == {"docs": {"delete"}}


def test_the_events_that_fire_a_trigger():
    assert trigger_events("CREATE TRIGGER t AFTER INSERT OR UPDATE OF status ON docs FOR EACH ROW "
                          "EXECUTE FUNCTION f()") == {"insert", "update"}
    assert trigger_events("CREATE TRIGGER t BEFORE DELETE ON docs FOR EACH ROW EXECUTE FUNCTION f()") == {"delete"}


def _trigger(body: str, on: str = "UPDATE", function: str = "log_price") -> Trigger:
    return Trigger("docs", "log_price", f"CREATE TRIGGER log_price AFTER {on} ON docs FOR EACH ROW "
                                        f"EXECUTE FUNCTION {function}()", function, body)


def test_a_role_that_fires_the_trigger_without_the_privilege_is_found():
    """authenticated updates docs and reads memberships, but has no INSERT on admins."""
    spec = specs.adopted_spec()
    [lost] = lost_writes(spec, [_trigger(LOG)])
    assert (lost.role, lost.events, lost.target, lost.missing) == ("authenticated", ("update",), "admins", ("insert",))
    assert str(lost) == (
        "trigger log_price on docs runs log_price() as the caller, and it inserts into table admins: "
        "authenticated fires it (on update) but has no insert privilege on admins under the spec, so the "
        "statement fails with permission denied (fix: alter function log_price() security definer, so that it "
        "runs as its owner, or give authenticated an insert policy on admins that admits no row (check false), "
        "which keeps the privilege)")


def test_nothing_is_found_when_the_role_holds_what_the_body_needs_or_cannot_fire_it():
    spec = specs.adopted_spec()
    assert lost_writes(spec, [_trigger("perform 1 from memberships")]) == []
    assert lost_writes(spec, [_trigger(LOG, on="DELETE")]) == []  # authenticated may not delete docs
    assert lost_writes(spec, [_trigger(LOG, function="mls_tr_x")]) == []
    assert lost_writes(spec, [_trigger(LOG)], own=frozenset({("docs", "log_price")})) == []
