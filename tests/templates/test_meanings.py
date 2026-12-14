"""#168: a declared meaning of an opaque block.  Without Postgres: the terse form round-trips, the
checker keeps a meaning to what the block declares, the proofs use it, and the report states it.
On Postgres (`mls test --meanings`): a meaning that is what the helper computes agrees on every row
and session; one that is not fails with a counterexample, and nothing written stays."""
from __future__ import annotations

import psycopg
import pytest

from mls.cli import main
from mls.errors import SpecError
from mls.props.report import to_markdown
from mls.props.runner import run_all
from mls.spec import check_spec
from mls.spec.syntax import parse
from mls.terse import render

SPEC = """mls 0.1

identity session_setting { uid: app.uid uuid }
roles authenticated

table members adopted {
  user_id uuid not null,
  team_id int not null;
  primary_key (user_id, team_id)
}

table docs adopted {
  id int not null,
  team_id int not null;
  primary_key (id)
}

relation member_of = members(user_id, team_id)
opaque gate on docs (team_id, @uid) relations (member_of) sql $$is_member(team_id)$$ means MEANING

rules {
  R1 policy docs_read on docs: authenticated select permissive using opaque(gate)
}

properties {
  P1 tenant_isolation docs: team_id in member_of(@uid) for select
}
"""
RIGHT = "member_of(@uid, team_id)"
WRONG = "team_id = 1"

HELPER = """
create table members (user_id uuid not null, team_id int not null, primary key (user_id, team_id));
create table docs (id int primary key, team_id int not null);
create function is_member(t int) returns boolean language plpgsql stable as $f$
declare m record;
begin
  for m in select 1 from members where team_id = t
             and user_id = nullif(current_setting('app.uid', true), '')::uuid loop
    return true;
  end loop;
  return false;
end $f$;
"""


def spec(meaning: str = RIGHT):
    return parse(SPEC.replace("MEANING", meaning))


def test_the_meaning_round_trips_and_the_proofs_use_it():
    raw = spec()
    assert "sql $$ is_member(team_id) $$ means member_of(@uid, team_id)" in render(raw)
    assert parse(render(raw)) == raw
    checked = check_spec(raw)
    [r] = run_all(checked)
    assert (r.verdict, r.conditional_on) == ("PROVED", ["gate"])  # proved through the meaning, so needs it
    md = to_markdown(checked, [r])
    assert "assumed to mean: the row's team_id is among " in md
    assert "(the proofs use this meaning; mls test --meanings compares it with the SQL)" in md
    [r] = run_all(check_spec(spec(WRONG)))
    assert r.verdict == "REFUTED" and {o.level for o in r.obligations if o.verdict == "REFUTED"} == {"conditional"}


def test_a_meaning_reads_only_what_the_block_declares():
    for meaning, msg in [("id = 1", "reads column id, which the block does not declare"),
                         ("opaque(gate)", "a meaning cannot use opaque")]:
        with pytest.raises(SpecError) as e:
            check_spec(spec(meaning))
        assert [(x.path, msg in x.message) for x in e.value.errors] == [("$.opaques.gate.means", True)], e.value.errors


@pytest.fixture
def helper_db(pg_dsn):
    dbname = "mls_meanings"
    with psycopg.connect(pg_dsn, autocommit=True) as admin:
        admin.execute(f'drop database if exists "{dbname}"')
        admin.execute(f'create database "{dbname}"')
    dsn = psycopg.conninfo.make_conninfo(pg_dsn, dbname=dbname)
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(HELPER)
    yield dsn
    with psycopg.connect(pg_dsn, autocommit=True) as admin:
        admin.execute(f'drop database if exists "{dbname}"')


@pytest.mark.pg
def test_mls_test_meanings_compares_the_meaning_with_the_sql(helper_db, tmp_path, capsys):
    p = tmp_path / "s.mls"
    p.write_text(SPEC.replace("MEANING", RIGHT))
    assert main(["test", str(p), "--meanings", "--dsn", helper_db, "--rows", "20"]) == 0
    out = capsys.readouterr().out
    import re

    m = re.search(r"opaque block gate on docs: the SQL and the meaning agree on (\d+) rows in 12 sessions "
                  r"\(the SQL is true on (\d+) of the (\d+) pairs\)", out)
    assert m and 10 <= int(m[1]) <= 20 and int(m[2]) > 0, out
    p.write_text(SPEC.replace("MEANING", WRONG))
    assert main(["test", str(p), "--meanings", "--dsn", helper_db, "--rows", "20"]) == 1
    out = capsys.readouterr().out
    assert "MISMATCH opaque block gate on docs: its SQL and its meaning differ on" in out, out
    assert "the SQL is false, the meaning is true" in out or "the SQL is true, the meaning is false" in out, out
    with psycopg.connect(helper_db) as conn:  # nothing written stays
        assert conn.execute("select (select count(*) from docs) + (select count(*) from members)").fetchone()[0] == 0
    assert main(["test", str(p), "--meanings"]) == 1
    assert "--meanings needs --dsn" in capsys.readouterr().err
