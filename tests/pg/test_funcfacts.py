"""#170 without Postgres: what a function body's row filters compare, per table, with what."""
from __future__ import annotations

from mls.pg.funcfacts import fact, filters

TABLES = {"group_members": {"group_id", "user_id", "role"}, "docs": {"id", "group_id", "title"}}
SESSION = {"auth.uid": "uid"}


def facts(body: str, lang: str, params: list[str]) -> list[str]:
    return [fact("f", x) for x in filters(body, lang, params, TABLES, "public", SESSION)]


def test_a_filter_by_a_parameter_reads_no_session_value():
    assert facts("select gm.group_id from public.group_members gm where gm.user_id = p_user_id", "sql",
                 ["p_user_id"]) == ["f filters group_members by user_id = parameter p_user_id; it reads no session value"]


def test_joins_session_values_constants_positional_parameters_and_unfiltered_statements():
    body = """begin
      -- docs of my groups; group_members in a comment is no statement
      return query select d.id, d.title from docs d join group_members gm on gm.group_id = d.group_id
        where gm.user_id = auth.uid() and d.title <> 'x';
      update docs set title = 'y' where id = $1;
      delete from group_members;
    end"""
    assert facts(body, "plpgsql", ["doc_id"]) == [
        "f filters docs by title <> constant 'x', group_id = group_members.group_id, id = parameter $1; "
        "it reads no session value",
        "f filters group_members by user_id = @uid, group_id = docs.group_id; it reads @uid; "
        "a statement reaches group_members with no condition on its columns"]


def test_an_insert_states_where_each_value_comes_from():
    assert facts("insert into group_members (group_id, user_id, role) values ($1, auth.uid(), 'member')", "sql",
                 []) == ["f inserts into group_members group_id = parameter $1, user_id = @uid, role = constant "
                         "'member'; it reads @uid"]


def test_a_statement_the_parser_cannot_read_is_counted():
    assert facts("select count(*) from docs d, group_members g where d.group_id = g.group_id", "sql", []) == [
        "1 statement on docs not read", "1 statement on group_members not read"]
