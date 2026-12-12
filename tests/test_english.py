"""The English rendering is fixed and readable (D10)."""
from __future__ import annotations

from mls import english
from mls.props.runner import run_property
from tests.props.test_properties import base, make


def test_rules_and_properties(example_spec):
    text = english.spec_summary(example_spec)
    assert ("R1**: authenticated may read rows of docs where the row's tenant_id is among the current "
            "user's member_of and the row's level is at most the user's clearance." in text)
    assert "R5**: authenticated may read and change rows of docs only where not the row's archived is 1." in text
    assert "R9**: A change to a row of docs is allowed only if the new tenant_id is the previous tenant_id." in text
    assert "P3**: Removing entries from member_of never grants anyone new access." in text
    assert "member_of (table memberships)" in text


def test_scenario_english():
    d = base()
    d["rules"] = [r for r in d["rules"] if r["id"] != "R9"]
    spec = make(d)
    r = run_property(spec, next(p for p in spec.properties if p.id == "P2"))
    s = english.scenario(spec, r.obligations[0].scenario)
    assert s.startswith("the current user is uuid#") and "the existing row of docs" in s and "member_of has" in s


def test_hierarchy_and_cardinality_english():
    from tests.templates import specs

    text = english.spec_summary(specs.org_base_spec())
    assert ("R1**: authenticated may read rows of files where the row's group_id is one of the current "
            "user's org groups or lies below one." in text)
    assert ("R5**: A tenants row has at most 5 rows of files (counted by tenant_id); rows with no "
            "tenant_id are not counted." in text)
    assert "# Group hierarchies" in text
    assert ("org**: rows of groups form a tree (parent_id points to the parent id) at most 3 levels deep; "
            "a parent never changes; a user belongs to the groups listed in group_member and to everything "
            "below them." in text)


def test_role_separation_english():
    """D49: the English form of the `custom` property it already was."""
    from mls import terse

    d = base()
    d["roles"].append("auditor")
    d["properties"] = [{"id": "S1", "template": "role_separation", "table": "docs",
                        "roles": ["authenticated", "auditor"], "command": "select"},
                       {"id": "S2", "template": "role_separation", "table": "docs",
                        "roles": ["authenticated", "auditor"], "command": "insert"},
                       {"id": "S3", "template": "role_separation", "table": "docs",
                        "roles": ["authenticated", "auditor"], "command": "update"}]
    spec = make(d)
    assert [english.prop(spec, p) for p in spec.properties] == [
        "No row of docs can be read by both authenticated and auditor.",
        "No new row of docs can be inserted by both authenticated and auditor.",
        "No row of docs can be updated by both authenticated and auditor."]
    assert terse.prop(spec.properties[0]) == "S1 role_separation docs select: authenticated | auditor"


def test_no_access_english():
    from mls import terse
    from tests.props.test_properties import anon_spec

    spec = make(anon_spec({"id": "N1", "template": "no_access", "roles": ["anon"]},
                          {"id": "N2", "template": "no_access", "roles": ["anon", "authenticated"],
                           "except": {"docs": ["select", "update"],
                                      "admins": ["select", "insert", "update", "delete"]}}))
    assert [english.prop(spec, p) for p in spec.properties] == [
        "anon can reach no row of any table.",
        "anon and authenticated can reach no row of any table, except: read and update docs; anything on admins."]
    assert terse.prop(spec.properties[1]) == "N2 no_access anon, authenticated except docs[select, update], admins"


def test_composed_relations_english():
    from mls.spec import load_spec
    from tests.spec.test_composed import TEAM_TASKS

    text = english.spec_summary(load_spec(TEAM_TASKS))
    assert "# Relations read through other tables" in text
    assert ("in_task**: member_of, then projects (team_id → id), then tasks (project_id → id): a user's in_task "
            "are the id of every tasks row whose project_id is the id of a projects row whose team_id is among "
            "that user's member_of." in text)


def test_a_relation_not_looked_up_by_the_user_does_not_say_it_is():
    """#55: a relation looked up only by a constant (the storefront's done tasks) or a column reads
    by its key; one the spec looks up by the current user, directly or through a composed relation,
    still reads as the user's."""
    from tests.templates import specs

    spec = specs.storefront_spec()
    assert english.relation_line(spec, "done_task") == (
        "tasks (done → id): for each done, done_task are the id of every tasks row with that done.")
    assert english.relation_line(spec, "member_of").startswith("team_members (user_id → team_id): a user's member_of")
    assert english.relation_line(spec, "in_project").endswith("whose team_id is among that user's member_of.")


def test_a_set_relation_reads_as_the_rows_its_condition_keeps():
    """#63: a relation without a key names no user, and a membership in it names the value only."""
    from mls.english import relation_line, rule
    from tests.templates import specs

    spec = specs.set_spec()
    assert relation_line(spec, "public_projects") == (
        "projects (id): public_projects are the id of every projects row, where the projects row's public is true.")
    assert relation_line(spec, "public_tasks").endswith("whose project_id is among the public_projects.")
    r5 = next(r for r in spec.rules if r.id == "R5")
    assert "the row's project_id is among the public_projects" in rule(spec, r5)


def test_a_label_test_reads_as_the_array_including_it():
    """#65: `'lead' = any(roles)` reads "the row's roles include 'lead'", in a relation's condition,
    a policy, and on a transition's images."""
    from mls.english import relation_line, rule
    from tests.templates import specs

    spec = specs.array_spec()
    assert relation_line(spec, "lead_of").endswith("where the team_members row's roles include 'lead'.")
    r6, t1 = (next(r for r in spec.rules if r.id == i) for i in ("R6", "T1"))
    assert "not the row's roles include 'private'" in rule(spec, r6)
    assert "the previous roles include 'lead' or not the new roles include 'lead'" in rule(spec, t1)
