"""Schema, typecheck and fragment errors name the JSON path and the fix (invariant 7)."""
from __future__ import annotations

import copy
import json

import warnings

import pytest

from mls.errors import SpecError
from mls.spec import check_spec, load_spec, spec_json_schema
from mls.spec.check import Checker
from mls.spec.model import Spec
from tests.conftest import EXAMPLE


def base() -> dict:
    return json.loads(EXAMPLE.read_text())


def errors(d: dict):
    """The checker's errors on `d`, and the same fixture through the terse syntax (#15): the same
    errors, path for path and message for message, each with a source span."""
    from mls.spec.syntax import parse_source
    from mls.terse import render

    spec = Spec.model_validate(d)
    errs = Checker(spec).run()
    tspec, source = parse_source(render(spec), "fixture.mls")
    assert tspec == spec
    terrs = source.locate(Checker(tspec).run())
    key = [(e.path, e.message, e.fix, e.code) for e in errs]
    assert [(e.path, e.message, e.fix, e.code) for e in terrs] == key
    assert all(e.span is not None and e.span.file == "fixture.mls" and e.span.text for e in terrs), \
        [e.path for e in terrs if e.span is None]
    assert all(e.span is None for e in errs)
    return errs


def has(errs, path: str, text: str) -> bool:
    return any(e.path == path and text in e.message for e in errs)


def test_example_is_clean():
    check_spec(load_spec(EXAMPLE))
    assert "properties" in spec_json_schema()


def test_unknown_column_names_path_and_alternatives():
    d = base()
    d["rules"][0]["using"]["and"][1]["cmp"][0] = {"col": "lvl"}
    errs = errors(d)
    assert has(errs, "$.rules[0].using.and[1].cmp[0]", "unknown column 'lvl'")
    assert any("one of: id, tenant_id" in e.fix for e in errs)


def test_context_not_allowed_in_check():
    d = base()
    d["rules"].append({"id": "X", "kind": "check", "name": "ctx_check", "table": "docs",
                       "predicate": {"cmp": [{"col": "level"}, "<=", {"ctx": "clearance"}]}})
    errs = errors(d)
    assert has(errs, "$.rules[9].predicate.cmp[2]", "context values are not allowed in a check predicate")


def test_negated_membership_rejected_in_policy():
    d = base()
    d["rules"].append({"id": "X", "kind": "policy", "name": "outsider_public", "table": "docs",
                       "role": "authenticated", "command": "select", "mode": "permissive",
                       "using": {"and": [{"not": {"member": {"relation": "member_of", "key": {"ctx": "uid"},
                                                             "value": {"col": "tenant_id"}}}},
                                         {"cmp": [{"col": "level"}, "=", {"const": 0}]}]}})
    errs = errors(d)
    e = next(e for e in errs if e.path == "$.rules[9].using.and[0].not")
    assert "anti-join" in e.message and "opaque" in e.fix


def test_a_nullable_membership_value_is_accepted_and_hides_the_row():
    """A NULL value makes the membership UNKNOWN, which a policy denies: the row with no tenant is
    nobody's, and every property of the example still proves (tenant isolation over a nullable
    column included).  `specs.nullable_member_spec` ties it to Postgres."""
    from mls.props.runner import run_all

    d = base()
    d["tables"]["docs"]["columns"]["tenant_id"]["nullable"] = True
    assert errors(d) == []
    res = run_all(check_spec(Spec.model_validate(d)))
    assert res and all(r.verdict == "PROVED" for r in res), [(r.id, r.verdict) for r in res]


def test_type_mismatch_and_ordering_on_uuid():
    """#113: uuids are ordered (by their bytes); text keeps equality only."""
    d = base()
    d["rules"][0]["using"]["and"][1]["cmp"] = [{"col": "owner_id"}, "<", {"ctx": "uid"}]
    assert not [e for e in errors(d) if "operator" in e.message]
    d = base()
    d["tables"]["docs"]["columns"]["title"] = {"type": "text", "nullable": True}
    d["rules"][0]["using"]["and"][1]["cmp"] = [{"col": "title"}, "<", {"const": "m"}]
    assert has(errors(d), "$.rules[0].using.and[1].cmp", "operator < is not allowed on text")
    d = base()
    d["rules"][0]["using"]["and"][1]["cmp"] = [{"col": "level"}, "=", {"ctx": "uid"}]
    assert has(errors(d), "$.rules[0].using.and[1].cmp", "type mismatch: int = uuid")


def test_bigint_compares_with_int_and_bounds_constants():
    """D53: int and bigint compare (in a comparison, a membership, an inclusion and a cardinality
    group); a constant outside the type's range is an error naming the fix."""
    d = base()
    d["identity"]["context"]["clearance"]["type"] = "bigint"   # level <= @clearance: int vs bigint
    for t in ("memberships", "admins"):
        d["tables"][t]["columns"]["tenant_id"]["type"] = "bigint"  # member_of value and the inclusions
    assert errors(d) == []
    d["rules"][5]["predicate"]["and"][1]["cmp"][2] = {"const": 2**31}  # level <= 2147483648, level is int
    errs = errors(d)
    e = next(e for e in errs if e.path == "$.rules[5].predicate.and[1].cmp[2]")
    assert "out of range for int" in e.message and "bigint" in e.fix
    d["tables"]["docs"]["columns"]["level"]["type"] = "bigint"
    assert errors(d) == []
    d["rules"][5]["predicate"]["and"][1]["cmp"][2] = {"const": 2**63}
    assert has(errors(d), "$.rules[5].predicate.and[1].cmp[2]", "out of range for bigint")
    d = base()
    d["identity"]["context"]["clearance"]["type"] = "bigint"
    d["rules"][0]["using"]["and"][1]["cmp"] = [{"col": "owner_id"}, "=", {"ctx": "clearance"}]
    assert has(errors(d), "$.rules[0].using.and[1].cmp", "type mismatch: uuid = bigint")


def test_old_new_only_in_transitions():
    d = base()
    d["rules"][5]["predicate"]["and"][0]["cmp"][0] = {"new": "level"}
    assert has(errors(d), "$.rules[5].predicate.and[0].cmp[0]", "only allowed in transition")
    d = base()
    d["rules"][8]["predicate"]["cmp"][0] = {"col": "tenant_id"}
    assert has(errors(d), "$.rules[8].predicate.cmp[0]", "not allowed in a transition predicate")


def test_relation_needs_unique_pair():
    d = base()
    d["tables"]["admins"].pop("primary_key")
    errs = errors(d)
    e = next(e for e in errs if e.path == "$.relations.admin_of")
    assert "primary key or unique" in e.message and "tables.admins.unique" in e.fix


def test_policy_shape_errors():
    d = base()
    d["rules"][2].pop("check")  # insert policy without check
    assert has(errors(d), "$.rules[2]", "an insert policy needs 'check'")
    d = base()
    d["rules"][0]["check"] = d["rules"][0]["using"]
    assert has(errors(d), "$.rules[0].check", "has no 'check'")


def test_duplicate_ids_and_unknown_relation():
    d = base()
    d["rules"][1]["id"] = "R1"
    assert has(errors(d), "$.rules[1].id", "duplicate rule id")
    d = base()
    d["rules"][6]["relation"] = "nope"
    errs = errors(d)
    assert has(errs, "$.rules[6].relation", "unknown relation 'nope'")


def test_a_second_least_privilege_property_is_refused():
    """D63: a role the allowance does not list is allowed nothing, so a second property, one per
    role, could only be refuted by the first one's roles."""
    d = base()
    lp = next(p for p in d["properties"] if p["template"] == "least_privilege")
    d["properties"].append({**copy.deepcopy(lp), "id": "P99"})
    errs = errors(d)
    i = len(d["properties"]) - 1
    assert has(errs, f"$.properties[{i}]", "a second least_privilege property")
    assert any(f"into '{lp['id']}' and remove 'P99'" in e.fix for e in errs)
    assert [e.path for e in errs] == [f"$.properties[{i}]"]


def test_timestamp_constant_rejected_and_now_between_typed():
    d = base()
    d["tables"]["docs"]["columns"]["valid_until"] = {"type": "timestamp", "nullable": True}
    d["rules"][0]["using"]["and"].append({"now_between": {"from": None, "until": {"col": "level"}}})
    errs = errors(d)
    assert has(errs, "$.rules[0].using.and[2].now_between.until", "must be a timestamp")
    d = base()
    d["tables"]["docs"]["columns"]["valid_until"] = {"type": "timestamp", "nullable": True}
    d["rules"][0]["using"]["and"].append({"cmp": [{"col": "valid_until"}, "<", {"const": "2026-01-01"}]})
    errs = errors(d)
    assert any("timestamp constants are not supported" in e.message for e in errs)


def test_schema_level_errors_are_reported_with_paths(tmp_path):
    bad = base()
    bad["rules"][0]["using"] = {"xor": []}
    p = tmp_path / "bad.json"
    p.write_text(json.dumps(bad))
    with pytest.raises(SpecError) as ei:
        load_spec(p)
    assert any(e.path.startswith("$.rules[0].using") for e in ei.value.errors)


def test_opaque_scope_rules():
    d = base()
    d["opaques"] = {"blk": {"table": "docs", "columns": ["level"], "context": ["clearance"],
                            "sql": "level < 1 or {ctx:clearance} >= 3"}}
    d["rules"].append({"id": "X", "kind": "check", "name": "c", "table": "docs", "predicate": {"opaque": "blk"}})
    errs = errors(d)
    assert has(errs, "$.rules[9].predicate.opaque", "reads context values")
    d["rules"][-1] = {"id": "X", "kind": "policy", "name": "p", "table": "admins", "role": "authenticated",
                      "command": "select", "mode": "restrictive", "using": {"opaque": "blk"}}
    errs = errors(d)
    assert has(errs, "$.rules[9].using.opaque", "declared for table 'docs'")


def test_column_rule_validation():
    d = base()
    d["rules"].append({"id": "C1", "kind": "column_rule", "role": "authenticated", "table": "docs",
                       "columns": ["id", "nope"], "access": "read"})
    assert has(errors(d), "$.rules[9].columns[1]", "unknown column 'nope'")


# ---------------------------------------------------------------- Milestone 3: hierarchies, cardinality

def org() -> dict:
    from tests.templates.specs import org_base
    return org_base()


def test_org_example_is_clean():
    assert errors(org()) == []


def test_hierarchy_shape_errors():
    d = org()
    d["tables"]["groups"]["primary_key"] = ["id", "tenant_id"]
    d["tables"]["groups"]["columns"]["parent_id"]["nullable"] = False
    d["tables"]["groups"]["columns"]["depth"] = {"type": "text", "nullable": False}
    errs = errors(d)
    assert has(errs, "$.hierarchies.org.id", "single-column primary key")
    assert has(errs, "$.hierarchies.org.parent", "must be nullable")
    assert has(errs, "$.hierarchies.org.depth", "int NOT NULL")
    assert all(e.fix for e in errs if e.path.startswith("$.hierarchies"))


def test_hierarchy_member_type_and_depth_bound():
    d = org()
    d["tables"]["group_members"]["columns"]["group_id"]["type"] = "uuid"
    assert has(errors(d), "$.hierarchies.org.members", "must have the type of 'id'")
    d = org()
    d["hierarchies"]["org"]["max_depth"] = 17
    with pytest.raises(Exception):  # the declared bound (invariant 6) is capped by the schema
        Spec.model_validate(d)


def test_in_group_fragment_rules():
    d = org()
    d["rules"][0]["using"] = {"not": d["rules"][0]["using"]}
    errs = errors(d)
    assert has(errs, "$.rules[0].using.not", "negated in_group")
    d = org()
    d["rules"][0]["using"]["in_group"]["hierarchy"] = "nope"
    assert has(errors(d), "$.rules[0].using.in_group.hierarchy", "unknown hierarchy 'nope'")
    d = org()
    d["rules"].append({"id": "X", "kind": "check", "name": "x", "table": "files",
                       "predicate": {"in_group": {"hierarchy": "org", "key": {"col": "id"}, "value": {"col": "group_id"}}}})
    assert has(errors(d), "$.rules[6].predicate", "in_group is not allowed in a check predicate")
    d = org()
    d["tables"]["files"]["columns"]["group_id"]["type"] = "text"
    assert has(errors(d), "$.rules[0].using.in_group.value", "does not match the hierarchy id")


def test_cardinality_shape_errors():
    d = org()
    r = next(x for x in d["rules"] if x["kind"] == "cardinality")
    r["parent"] = "files"
    assert has(errors(d), "$.rules[4].parent", "different table")
    r["parent"] = "group_members"
    assert has(errors(d), "$.rules[4].parent", "single-column primary key")
    r["parent"] = "tenants"
    r["group"] = "nope"
    assert has(errors(d), "$.rules[4].group", "unknown column 'nope'")
    d = org()
    d["properties"][2]["invariants"] = [{"rule": "R1"}]
    assert any("invariants" in e.message or "cardinality" in e.message for e in errors(d))


def test_in_errors_name_the_in_paths():
    def pol(pred):
        d = base()
        d["rules"].append({"id": "X", "kind": "policy", "name": "x", "table": "docs", "role": "authenticated",
                           "command": "select", "mode": "permissive", "using": pred})
        return errors(d)

    errs = pol({"in": [{"col": "level"}, []]})
    e = next(e for e in errs if e.path == "$.rules[9].using.in[1]")
    assert "at least one constant" in e.message and "lit" in e.fix
    errs = pol({"in": [{"col": "level"}, [{"const": 1}, {"const": "two"}]]})
    assert has(errs, "$.rules[9].using.in", "type mismatch: int = text")
    errs = pol({"in": [{"col": "owner_id"}, [{"const": "00000000-0000-0000-0000-000000000001"}, {"const": "nope"}]]})
    assert has(errs, "$.rules[9].using.in[1][1]", "not a UUID literal")
    errs = pol({"in": [{"col": "lvl"}, [{"const": 1}]]})
    assert has(errs, "$.rules[9].using.in[0]", "unknown column 'lvl'")
    errs = pol({"in": [{"const": 1}, [{"const": 1}]]})
    assert has(errs, "$.rules[9].using.in[0]", "not a constant")
    assert not pol({"in": [{"col": "level"}, [{"const": 1}, {"const": 2}]]})


def test_in_is_in_the_schema_and_shape_errors_name_the_path():
    assert "In" in spec_json_schema()["$defs"]
    from pydantic import ValidationError
    from mls.spec.check import pydantic_errors_to_mls

    with pytest.raises(ValidationError) as ei:
        Spec.model_validate({**base(), "rules": [{"id": "X", "kind": "check", "name": "x", "table": "docs",
                                                   "predicate": {"in": [{"col": "level"}, {"const": 1}]}}]})
    errs = pydantic_errors_to_mls(ei.value)
    assert any(e.path.startswith("$.rules[0].predicate.in") for e in errs), [e.path for e in errs]


# ----------------------------------------------------------------------------- M5: table modes (D45)
def test_observed_table_cannot_be_named():
    d = base()
    d["tables"]["docs"]["mode"] = "observed"
    errs = errors(d)
    assert has(errs, "$.rules[0].table", "table 'docs' is observed; a rule cannot name it")
    assert any(e.path == "$.rules[0].table" and 'set tables.docs.mode to "adopted"' in e.fix for e in errs)
    assert has(errs, "$.properties[0].table", "a property cannot name it")
    d = base()
    d["tables"]["memberships"]["mode"] = "observed"
    errs = errors(d)
    assert has(errs, "$.relations.member_of.table", "a relation cannot name it")


def test_assume_is_refused_where_the_proofs_cannot_state_it():
    d = base()
    d["tables"]["docs"]["assume"] = [{"owner": "authenticated"}]
    errs = errors(d)  # owned: the hardening is emitted, not assumed
    assert has(errs, "$.tables.docs.assume", "table 'docs' is owned")
    assert any('set mode to "adopted"' in e.fix for e in errs)
    d["tables"]["docs"]["mode"] = "adopted"
    assert errors(d) == []
    d["tables"]["docs"]["assume"] = [{"owner": "nobody"}, {"rls": "disabled"}, {"bypassrls": "authenticated"},
                                     {"bypassrls": "authenticated"}]
    errs = errors(d)
    assert has(errs, "$.tables.docs.assume[0].owner", "'nobody' is not an app role")
    assert has(errs, "$.tables.docs.assume[1].rls", "not an assumption the proofs can state")
    assert any(e.path == "$.tables.docs.assume[1].rls" and 'mode to "observed"' in e.fix for e in errs)
    assert has(errs, "$.tables.docs.assume[3]", "duplicate assumption")
    # D54: a bypass path is spelled as drift reports it; spacing does not make two of them
    d["tables"]["docs"]["assume"] = [{"bypass": "view doc_index"}, {"bypass": "function can_read(integer, text)"},
                                     {"bypass": "function  can_read(integer, text)"}, {"bypass": "trigger t"},
                                     {"bypass": "function f"}]
    errs = errors(d)
    assert has(errs, "$.tables.docs.assume[2]", "duplicate assumption")
    assert has(errs, "$.tables.docs.assume[3].bypass", "'trigger t' is not a bypass path")
    assert has(errs, "$.tables.docs.assume[4].bypass", "'function f' is not a bypass path")
    assert not any(e.path in ("$.tables.docs.assume[0].bypass", "$.tables.docs.assume[1].bypass") for e in errs)
    # #52: an inlined helper names the function and the md5 of its body
    d["tables"]["docs"]["assume"] = [{"inlined": "function can_read(integer, text) md5 0cc175b9c0f1b6a831c399e269772661"},
                                     {"inlined": "function can_read(integer, text)"}]
    errs = errors(d)
    assert has(errs, "$.tables.docs.assume[1].inlined", "is not an inlined helper")
    assert not any(e.path == "$.tables.docs.assume[0].inlined" for e in errs)
    # #92: a delegation names the view, its owner (an app role) and its users
    d["tables"]["docs"]["assume"] = [{"delegate": "view api.docs as authenticated to anonymous, webuser"},
                                     {"delegate": "view api.notes as nobody to public"},
                                     {"delegate": "view api.docs"}]
    errs = errors(d)
    assert has(errs, "$.tables.docs.assume[1].delegate", "'nobody' is not an app role")
    assert has(errs, "$.tables.docs.assume[2].delegate", "is not a delegation")
    assert not any(e.path == "$.tables.docs.assume[0].delegate" for e in errs)
    d["tables"]["docs"]["assume"] = [{"delegate": "view api.docs as authenticated to anonymous, webuser"}]
    with warnings.catch_warnings():  # a delegation serializes by its tag, like every assumption
        warnings.simplefilter("error")
        assert Spec.model_validate(d).model_dump(mode="json", exclude_none=True)["tables"]["docs"]["assume"] == \
            d["tables"]["docs"]["assume"]
    d["tables"]["docs"]["mode"] = "observed"
    d["tables"]["docs"]["assume"] = [{"rls": "not_forced"}]
    d["rules"] = [r for r in d["rules"] if r["table"] != "docs"]
    d["properties"] = []
    assert has(errors(d), "$.tables.docs.assume", "observed and not governed")


def test_mode_shape_errors_name_the_path():
    from mls.spec.check import pydantic_errors_to_mls
    from pydantic import ValidationError

    d = base()
    d["tables"]["docs"]["mode"] = "leased"
    with pytest.raises(ValidationError) as ei:
        Spec.model_validate(d)
    assert pydantic_errors_to_mls(ei.value)[0].path == "$.tables.docs.mode"
    d["tables"]["docs"]["mode"] = "adopted"
    d["tables"]["docs"]["assume"] = [{"trusted": "x"}]
    with pytest.raises(ValidationError) as ei:
        Spec.model_validate(d)
    e = pydantic_errors_to_mls(ei.value)[0]
    assert e.path == "$.tables.docs.assume[0]" and "{owner}, {bypassrls}, {rls}, {bypass}" in e.message
    schema = spec_json_schema()
    assert "mode" in schema["$defs"]["Table"]["properties"]


def test_catalog_names_are_case_sensitive():
    """Tables, columns and roles are named as the catalog names them (D58): mixed case is kept and
    quoted wherever MLS emits it, so `userId` and `userid` are two columns."""
    d = base()
    d["roles"] = ["DocReader"]
    for r in d["rules"]:
        if r.get("role") == "authenticated":
            r["role"] = "DocReader"
    d["properties"] = []
    d["tables"]["docs"]["columns"]["ownerId"] = d["tables"]["docs"]["columns"]["owner_id"]
    d["tables"]["docs"]["columns"]["ownerid"] = {"type": "int", "nullable": True}
    d["tables"]["Audit_Log2"] = {"columns": {"eventAt": {"type": "timestamp", "nullable": False}}}
    assert errors(d) == []


@pytest.mark.parametrize("name", ["owner.id", "owner id", "owner$id", "naïve", "1st", "x" * 64, 'say"hi'])
def test_a_catalog_name_outside_the_rule_is_refused_with_the_rule(name):
    d = base()
    d["tables"]["docs"]["columns"][name] = {"type": "int", "nullable": True}
    d["tables"][name] = {"columns": {"id": {"type": "int", "nullable": False}}}
    errs = errors(d)
    assert has(errs, f"$.tables.docs.columns.{name}", "is not a valid column identifier")
    assert has(errs, f"$.tables.{name}", "is not a valid table identifier")
    assert all("letters of either case, digits and underscores" in e.fix for e in errs
               if "valid" in e.message)



@pytest.mark.parametrize("role", ["my-api-a", "Doc-Reader", "a-" + "x" * 61])
def test_a_role_name_may_have_hyphens(role):
    """#148: a role, never read back by pattern, may have hyphens; a table or column may not."""
    d = base()
    d["roles"] = [role]
    for r in d["rules"]:
        if r.get("role") == "authenticated":
            r["role"] = role
    d["properties"] = []
    assert errors(d) == []
    d["tables"]["audit-log"] = {"columns": {"id": {"type": "int", "nullable": False}}}
    [e] = errors(d)
    assert e.path == "$.tables.audit-log" and "rename the table, or leave it out of the spec" in e.fix, e


@pytest.mark.parametrize("role", ["-api", "api reader", "api.reader", "a-" + "x" * 62])
def test_a_role_name_outside_the_rule_is_refused_with_the_roles_rule(role):
    d = base()
    d["roles"] = [*d["roles"], role]
    errs = [e for e in errors(d) if e.path == "$.roles[1]"]
    assert errs and errs[0].message == f"'{role}' is not a valid role identifier", errors(d)
    assert "digits, hyphens and underscores" in errs[0].fix and "rename the role" in errs[0].fix, errs[0].fix


def test_mls_names_stay_lower_case():
    """A relation is MLS's own name (it becomes part of generated object names), not the catalog's."""
    d = base()
    d["relations"]["MemberOf"] = d["relations"].pop("member_of")
    assert has(errors(d), "$.relations.MemberOf", "is not a valid relation identifier")


def test_enum_columns_compare_with_their_labels():
    """D59: an enum column (an adopted table's, of a declared type) compares by =, <> and `in`
    with labels of its type; anything else is an error listing the labels."""
    from tests.templates.specs import enum_dict

    assert errors(enum_dict()) == []
    st = {"col": "status"}
    for cmp, path, text in [
        ([st, "=", {"const": "Archived"}], "cmp[2]", "'Archived' is not a label of the column's enum type"),
        ([st, "<", {"const": "Draft"}], "cmp", "operator < is not allowed on enum values"),
        ([st, "=", {"col": "level"}], "cmp", "type mismatch: enum = int"),
        ([st, "=", {"ctx": "uid"}], "cmp", "type mismatch: enum = uuid"),
        ([st, "=", {"const": 1}], "cmp", "type mismatch: enum = int"),
    ]:
        d = enum_dict()
        i = next(i for i, r in enumerate(d["rules"]) if r["id"] == "R11")  # a policy (context values allowed)
        d["rules"][i]["using"] = {"cmp": cmp}
        errs = errors(d)
        assert has(errs, f"$.rules[{i}].using.{path}", text), [e.message for e in errs]
    d = enum_dict()
    i = next(i for i, r in enumerate(d["rules"]) if r["id"] == "R10")
    d["rules"][i]["using"]["and"][1]["in"][1][0] = {"const": "draft"}  # labels are case-sensitive
    errs = errors(d)
    assert has(errs, f"$.rules[{i}].using.and[1].in[1][0]", "'draft' is not a label")
    assert any("'Draft', 'In review'" in e.fix for e in errs)


def test_two_references_of_one_enum_type_compare():
    """#39: old and new of an enum column, or two columns of one enum type, compare by = and <>
    (the fixture's T1); another enum type or an ordering operator is an error."""
    from tests.templates.specs import enum_dict

    def t1(d):
        return next(i for i, r in enumerate(d["rules"]) if r["id"] == "T1")

    d = enum_dict()
    i = t1(d)
    d["rules"][i]["predicate"]["or"][0]["cmp"][1] = "<"
    assert has(errors(d), f"$.rules[{i}].predicate.or[0].cmp", "operator < is not allowed on enum values")
    d = enum_dict()
    d["enums"]["Phase"] = ["Draft", "Done"]
    d["tables"]["docs"]["columns"]["phase"] = {"type": "enum", "enum": "Phase", "nullable": True}
    i = t1(d)
    d["rules"][i]["predicate"]["or"][0]["cmp"][2] = {"old": "phase"}
    errs = errors(d)
    assert has(errs, f"$.rules[{i}].predicate.or[0].cmp",
               "type mismatch: enum DocStatus = enum Phase: values of different enum types do not compare")
    assert any("'Draft', 'In review'" in e.fix for e in errs)


def test_enum_declarations_and_columns_are_checked():
    from tests.templates.specs import enum_dict

    d = enum_dict()
    d["enums"]["DocStatus"] = ["Draft", "Draft"]
    d["enums"]["Bad Name"] = []
    errs = errors(d)
    assert has(errs, "$.enums.DocStatus[1]", "duplicate label 'Draft'")
    assert has(errs, "$.enums.Bad Name", "is not a valid enum type identifier")
    assert has(errs, "$.enums.Bad Name", "an enum needs at least one label")
    d = enum_dict()
    d["tables"]["docs"]["columns"]["status"]["enum"] = "Status"
    assert has(errors(d), "$.tables.docs.columns.status.enum", "('Status' is not declared)")
    d = enum_dict()
    d["tables"]["docs"]["mode"] = "owned"
    errs = errors(d)
    assert has(errs, "$.tables.docs.columns.status.type", "table 'docs' is owned")
    assert any("status in ('A', 'B', ...)" in e.fix for e in errs)
    d = enum_dict()
    d["tables"]["docs"]["columns"]["level"]["enum"] = "DocStatus"
    assert has(errors(d), "$.tables.docs.columns.level.enum", "column 'level' is int, not enum")
    d = enum_dict()
    d["identity"]["context"]["clearance"]["type"] = "enum"
    assert has(errors(d), "$.identity.context.clearance.enum", "an enum context value needs a declared enum type")


def test_a_relation_is_unique_through_a_key_column():
    """D60: `docs(tenant_id, id)` holds each pair once because `id` is the primary key, so it is a
    relation (the owner-of-parent shape).  A foreign key needs a key on exactly the pair; #59: the
    compiler adds it (`mls_key_docs_tenant_id_id`), except on an observed table, which MLS never
    touches, so there an inclusion into it is refused with the fix."""
    from mls.compile.table import implied_keys
    from mls.spec.check import check_spec
    from mls.spec.model import Spec

    d = base()
    d["relations"]["doc_tenant"] = {"table": "docs", "key": "tenant_id", "value": "id"}
    assert errors(d) == []
    d["tables"]["admins"]["columns"]["doc_id"] = {"type": "int", "nullable": False}
    d["rules"].append({"id": "R10", "kind": "inclusion", "name": "admin_doc", "table": "admins",
                       "columns": ["tenant_id", "doc_id"], "relation": "doc_tenant", "on_delete": "restrict"})
    assert errors(d) == []
    assert implied_keys(check_spec(Spec.model_validate(d))) == {"docs": {"mls_key_docs_tenant_id_id": ("tenant_id", "id")}}
    d["tables"]["docs"]["unique"] = [["tenant_id", "id"]]
    assert errors(d) == []
    assert implied_keys(check_spec(Spec.model_validate(d))) == {}
    d["tables"]["docs"]["unique"] = []
    d["tables"]["docs"]["mode"] = "observed"
    e = next(e for e in errors(d) if e.path == "$.rules[9].relation")
    assert "no primary key or unique constraint of 'docs' lies within (tenant_id, id)" in e.message
    assert "MLS adds no key to an observed table" in e.message
    assert e.fix.startswith('add ["tenant_id", "id"] to tables.docs.unique')
    d = base()
    d["relations"]["doc_owner"] = {"table": "docs", "key": "level", "value": "tenant_id"}
    assert has(errors(d), "$.relations.doc_owner", "(level, tenant_id) is not unique in 'docs'")


def test_an_enum_relation_key_is_one_of_its_labels():
    """D60: `docs(status, id)` with an enum key column is read with a label as its key (the
    documents in a state)."""
    from tests.templates.specs import enum_dict

    def with_key(key: dict) -> dict:
        d = enum_dict()
        d["tables"]["docs"]["columns"]["status"]["nullable"] = False
        d["relations"]["doc_state"] = {"table": "docs", "key": "status", "value": "id"}
        d["rules"].append({"id": "R12", "kind": "policy", "name": "drafts", "table": "admins",
                           "role": "authenticated", "command": "select", "mode": "permissive",
                           "using": {"member": {"relation": "doc_state", "key": key, "value": {"col": "tenant_id"}}}})
        return d

    assert errors(with_key({"const": "In review"})) == []
    path = f"$.rules[{len(with_key({'const': 'x'})['rules']) - 1}].using.member.key"
    assert has(errors(with_key({"const": "Archived"})), path, "'Archived' is not a label of docs.status's enum type")
    assert has(errors(with_key({"ctx": "uid"})), path, "relation key docs.status is an enum column")


def test_a_relation_condition_is_checked_and_its_in_expanded():
    """D61: a relation's condition reads its own table's columns and constants; an `in` in it is
    expanded like any other (nothing downstream of the checker sees one)."""
    from mls.spec.model import Or
    from tests.templates.specs import condition_spec

    d = json.loads(condition_spec().model_dump_json(by_alias=True, exclude_none=True))
    d["relations"]["lead_of"]["where"] = {"in": [{"col": "role"}, [{"const": "a"}, {"const": "b"}]]}
    assert errors(d) == []
    assert isinstance(check_spec(Spec.model_validate(d)).relations["lead_of"].where, Or)
    for where, text in [({"cmp": [{"col": "role"}, "=", {"ctx": "uid"}]}, "context values are not allowed"),
                        ({"member": {"relation": "member_of", "key": {"ctx": "uid"}, "value": {"col": "team_id"}}},
                         "membership is not allowed in a relation condition"),
                        ({"cmp": [{"col": "title"}, "=", {"const": "x"}]}, "unknown column 'title'")]:
        d["relations"]["lead_of"]["where"] = where
        assert any(e.path.startswith("$.relations.lead_of.where") and text in e.message for e in errors(d)), where
    d["relations"]["lead_of"]["where"] = {"cmp": [{"col": "role"}, "=", {"const": "a"}]}
    d["rules"].append({"id": "R9", "kind": "inclusion", "name": "lead_task", "table": "tasks",
                       "columns": ["title", "project_id"], "relation": "lead_of", "on_delete": "cascade"})
    # #54: an inclusion into it is checked at commit by triggers, so deferred and restrict only
    i = len(d["rules"]) - 1
    assert has(errors(d), f"$.rules[{i}].deferred", "'lead_of' has a condition")
    assert has(errors(d), f"$.rules[{i}].on_delete", "can only be refused")
    d["rules"][i] |= {"on_delete": "restrict", "deferred": True}
    assert [e.path for e in errors(d)] == [f"$.rules[{i}].columns[0]"]  # title is no uuid; nothing else


def test_a_relation_over_a_nullable_column_is_accepted_and_its_null_rows_are_no_pairs():
    """#49: `assigned_to = tasks(assignee_id, id)` with `assignee_id` nullable checks, and the
    proofs read a task with no assignee as no pair (the isolation property needs exactly that)."""
    from mls.props.runner import run_all
    from tests.templates import specs

    assert {r.id: r.verdict for r in run_all(specs.nullable_relation_spec())}["P6"] == "PROVED"


def test_hops_over_nullable_columns_are_accepted_and_their_null_rows_are_no_steps():
    """#101: with `projects.team_id` and `tasks.project_id` nullable the chains check, and the
    proofs read a row with NULL in a hop column as no step (isolation needs exactly that)."""
    from mls.props.runner import run_all
    from tests.templates import specs

    verdicts = {r.id: r.verdict for r in run_all(specs.nullable_hop_spec())}
    assert verdicts and all(v == "PROVED" for v in verdicts.values()), verdicts


def test_an_up_hop_over_nullable_columns_proves():
    """#101: an upward hop (its key unique, its value not) over nullable columns."""
    from mls.props.runner import run_all
    from mls.spec.chain import is_up, levels
    from tests.templates import specs

    spec = specs.up_spec()
    d = spec.model_dump(mode="json", by_alias=True, exclude_none=True)
    ups = [lv for r in spec.relations for lv in levels(spec, r)[1:] if is_up(spec, lv)]
    assert ups
    for lv in ups:
        t = d["tables"][lv.table]
        for c in (lv.key, lv.value):
            if c not in t.get("primary_key", []):
                t["columns"][c]["nullable"] = True
    verdicts = {r.id: r.verdict for r in run_all(specs.make(d))}
    assert verdicts and all(v == "PROVED" for v in verdicts.values()), verdicts


def test_an_always_on_update_predicate_names_the_old_and_new_rows_only():
    """#40: the predicate is in transition scope: no bare column, context value or membership."""
    d = base()
    d["properties"].append({"id": "P20", "template": "always_on_update", "table": "docs",
                            "predicate": {"cmp": [{"col": "tenant_id"}, "=", {"old": "tenant_id"}]}})
    d["properties"].append({"id": "P21", "template": "always_on_update", "table": "nope",
                            "predicate": {"cmp": [{"new": "level"}, "=", {"old": "level"}]}})
    errs = errors(d)
    n = len(d["properties"])
    assert has(errs, f"$.properties[{n - 2}].predicate.cmp[0]",
               "a column reference is not allowed in an always_on_update property predicate")
    assert has(errs, f"$.properties[{n - 1}].table", "unknown table 'nope'")


def test_a_column_rule_condition_needs_a_write_rule_with_a_name():
    """#50: a condition only on a write column rule, which needs a name (it names the trigger); the
    condition speaks of the row being edited and who edits it, so no old/new image."""
    d = base()
    cond = {"cmp": [{"col": "owner_id"}, "=", {"ctx": "uid"}]}
    d["rules"] += [
        {"id": "G1", "kind": "column_rule", "table": "docs", "role": "authenticated", "access": "read",
         "columns": ["id"], "when": cond},
        {"id": "G2", "kind": "column_rule", "table": "docs", "role": "authenticated", "access": "write",
         "columns": ["level"], "when": cond},
        {"id": "G3", "kind": "column_rule", "name": "g3", "table": "docs", "role": "authenticated", "access": "write",
         "columns": ["level"], "when": {"cmp": [{"old": "owner_id"}, "=", {"ctx": "uid"}]}},
    ]
    errs = errors(d)
    n = len(d["rules"])
    assert has(errs, f"$.rules[{n - 3}].when", "only a write column rule takes a condition")
    assert has(errs, f"$.rules[{n - 2}]", "a column rule with a condition needs a name")
    assert has(errs, f"$.rules[{n - 1}].when.cmp[0]", "old/new references are only allowed")


def test_a_cascade_inclusion_is_refused_on_a_table_something_else_reads():
    """#60 (D79): the proofs see a cascade only as referencing rows that are gone, so the table
    it deletes from may back no relation, hierarchy or cardinality limit."""
    d = base()
    d["tables"]["docs"]["unique"] = [["id", "tenant_id"]]
    d["relations"]["doc_tenant"] = {"table": "docs", "key": "id", "value": "tenant_id"}
    d["rules"].append({"id": "C1", "kind": "inclusion", "name": "admin_doc", "table": "admins",
                       "columns": ["tenant_id", "tenant_id"], "relation": "doc_tenant", "on_delete": "cascade"})
    d["rules"].append({"id": "C2", "kind": "inclusion", "name": "member_cascade", "table": "memberships",
                       "columns": ["user_id", "tenant_id"], "relation": "admin_of", "on_delete": "cascade"})
    errs = errors(d)
    n = len(d["rules"])
    assert has(errs, f"$.rules[{n - 1}].on_delete", "relation 'member_of' reads it")
    assert has(errs, f"$.rules[{n - 2}].on_delete", "relation 'admin_of' reads it")


def test_a_set_null_inclusion_needs_a_nullable_first_column():
    """#62: the key sets the first column NULL, so it must be nullable."""
    d = base()
    d["tables"]["docs"]["unique"] = [["id", "tenant_id"]]
    d["relations"]["doc_tenant"] = {"table": "docs", "key": "id", "value": "tenant_id"}
    d["tables"]["doc_notes"] = {"mode": "owned", "primary_key": ["id"], "columns": {
        "id": {"type": "int", "nullable": False}, "doc_id": {"type": "int", "nullable": False},
        "tenant_id": {"type": "int", "nullable": False}}}
    d["rules"].append({"id": "C1", "kind": "inclusion", "name": "note_in_doc", "table": "doc_notes",
                       "columns": ["doc_id", "tenant_id"], "relation": "doc_tenant", "on_delete": "set_null"})
    assert has(errors(d), f"$.rules[{len(d['rules']) - 1}].on_delete", "sets doc_notes.doc_id NULL, and it is NOT NULL")


def test_a_cardinality_rule_needs_a_bound_and_a_minimum_is_no_invariant():
    """#61: max or min (or both, min at most max); `where` reads the row alone; a min-only rule is
    refused as an invariant (a new parent may start below it)."""
    from tests.templates import specs

    d = json.loads(specs.min_count_spec().model_dump_json(by_alias=True, exclude_none=True))
    i = next(i for i, r in enumerate(d["rules"]) if r["id"] == "M1")
    bad = copy.deepcopy(d)
    del bad["rules"][i]["min"]  # JSON only: the terse grammar has no form without a bound
    assert has(Checker(Spec.model_validate(bad)).run(), f"$.rules[{i}]", "a cardinality rule needs a max, a min or both")
    bad = copy.deepcopy(d)
    bad["rules"][i]["max"] = 1
    assert has(errors(bad), f"$.rules[{i}].min", "min 2 is above max 1")
    bad = copy.deepcopy(d)
    bad["rules"][i]["where"] = {"cmp": [{"col": "size"}, ">=", {"ctx": "uid"}]}
    assert any(e.path.startswith(f"$.rules[{i}].where") for e in errors(bad))
    bad = copy.deepcopy(d)
    p = next(p for p in bad["properties"] if p["template"] == "invariant_preserved")
    p["invariants"].append({"rule": "M1"})
    j = bad["properties"].index(p)
    assert has(errors(bad), f"$.properties[{j}].invariants[{len(p['invariants']) - 1}].rule",
               "sets only a minimum, which is no invariant")


def test_a_set_relation_names_a_key_of_its_table_and_its_memberships_no_key():
    """#63: a relation without a key is a set of one table's key values; a membership in it names
    the value only, and a keyed relation's membership still needs its key.  A set is no inclusion
    target, no hierarchy's members and no tenant isolation's relation, and an invariant cannot
    read one."""
    from tests.templates import specs

    def fresh():
        return json.loads(specs.set_spec().model_dump_json(by_alias=True, exclude_none=True))

    assert errors(fresh()) == []
    d = fresh()
    d["relations"]["public_projects"]["value"] = "team_id"
    assert has(errors(d), "$.relations.public_projects.value", "is not a key of 'projects' on its own")
    d = fresh()
    i = next(i for i, r in enumerate(d["rules"]) if r["id"] == "R5")
    d["rules"][i]["using"]["member"]["key"] = {"ctx": "uid"}
    assert has(errors(d), f"$.rules[{i}].using.member.key", "has no key")
    d = fresh()
    del d["rules"][0]["using"]["member"]["key"]
    assert has(errors(d), "$.rules[0].using.member.key", "has a key: a membership in it names a key")
    d = fresh()
    d["rules"].append({"id": "X", "kind": "inclusion", "name": "x", "table": "tasks",
                       "columns": ["project_id", "id"], "relation": "public_projects", "on_delete": "restrict"})
    assert has(errors(d), f"$.rules[{len(d['rules']) - 1}].relation", "has no key; an inclusion rule")
    d = fresh()
    d["properties"].append({"id": "PX", "template": "tenant_isolation", "table": "tasks", "column": "project_id",
                            "relation": "public_projects", "key": {"ctx": "uid"}, "commands": ["select"]})
    assert has(errors(d), f"$.properties[{len(d['properties']) - 1}].relation", "has no key; tenant isolation")



def test_a_set_membership_may_name_the_users_own_value():
    """#124: `staff(@uid)`, the user's id among a set (a role table of one column), in a policy; a
    constant is still refused."""
    from tests.templates import specs

    d = json.loads(specs.staff_set_spec().model_dump_json(by_alias=True, exclude_none=True))
    assert errors(d) == []
    bad = copy.deepcopy(d)
    bad["rules"][0]["using"] = {"member": {"relation": "staff", "value": {"const": "00000000-0000-0000-0000-000000000001"}}}
    assert has(errors(bad), "$.rules[0].using.member.value", "a column or a context value")


def test_a_cardinality_condition_reads_its_group_among_a_set():
    """#127: a limit may exempt the groups a set names (`not pro_tenants(tenant_id)`); any other
    membership is refused, and such a limit is no invariant."""
    from tests.templates import specs

    d = json.loads(specs.exempt_count_spec().model_dump_json(by_alias=True, exclude_none=True))
    assert errors(d) == []
    i = next(i for i, r in enumerate(d["rules"]) if r["id"] == "R5")
    bad = copy.deepcopy(d)
    bad["rules"][i]["where"] = {"member": {"relation": "pro_tenants", "value": {"col": "group_id"}}}
    assert has(errors(bad), f"$.rules[{i}].where", "only as its group 'tenant_id' among a set")
    bad = copy.deepcopy(d)
    bad["rules"][i]["where"] = {"member": {"relation": "group_member", "key": {"const": "00000000-0000-0000-0000-000000000001"},
                                           "value": {"col": "group_id"}}}
    assert has(errors(bad), f"$.rules[{i}].where", "'group_member' is not read so")
    bad = copy.deepcopy(d)
    p = next(p for p in bad["properties"] if p["id"] == "P3")
    p["invariants"].append({"rule": "R5"})
    assert has(errors(bad), "$.properties[2].invariants[1].rule", "is no invariant")



def test_a_policy_check_may_negate_a_column_membership():
    """#133: a policy's check tests the one row written, so it may negate a membership of a column
    (`not authored(@uid, post_id)`); its using may not (an anti-join), and the relation's value
    column must be NOT NULL (a NULL among the values makes the test UNKNOWN, not FALSE)."""
    from tests.templates import specs

    d = json.loads(specs.not_own_spec().model_dump_json(by_alias=True, exclude_none=True))
    assert errors(d) == []
    i = next(i for i, r in enumerate(d["rules"]) if r["id"] == "R4")
    bad = copy.deepcopy(d)
    bad["rules"][i]["using"] = {"and": [bad["rules"][i]["using"],
                                        {"not": {"member": {"relation": "authored", "key": {"ctx": "uid"},
                                                            "value": {"col": "post_id"}}}}]}
    assert has(errors(bad), f"$.rules[{i}].using.and[1].not", "anti-join")
    bad = copy.deepcopy(d)
    bad["relations"]["authored"] = {"table": "posts", "key": "author_id", "value": "body"}
    bad["tables"]["posts"]["columns"]["body"]["nullable"] = True
    bad["tables"]["posts"]["unique"] = [["body"]]
    bad["tables"]["post_reports"]["columns"]["post_id"]["type"] = "text"
    j = next(i for i, r in enumerate(d["rules"]) if r["id"] == "R2")
    assert has(errors(bad), f"$.rules[{j}].check.and[1].not", "NOT NULL")

def test_a_relation_condition_may_say_when():
    """#132: a base relation's condition may read the current time (`now_between(-, expires_at)`, a
    grant that lapses); a hop's may not, and such a relation is no inclusion target and no set a
    count reads, which time alone would change."""
    from tests.templates import specs

    d = json.loads(specs.timed_grant_spec().model_dump_json(by_alias=True, exclude_none=True))
    assert errors(d) == []
    bad = copy.deepcopy(d)
    bad["tables"]["admin_sessions"]["columns"]["building_id"] = {"type": "bigint", "nullable": False}
    bad["tables"]["admin_sessions"]["unique"] = [["user_id", "building_id"]]
    bad["relations"]["session_building"] = {"table": "admin_sessions", "key": "user_id", "value": "building_id",
                                            "where": d["relations"]["admin_unlocked"]["where"]}
    bad["tables"]["buildings"]["columns"]["editor"] = {"type": "uuid", "nullable": False}
    bad["rules"].append({"id": "I1", "kind": "inclusion", "name": "editor_has_session", "table": "buildings",
                         "columns": ["editor", "id"], "relation": "session_building",
                         "on_delete": "restrict", "deferred": True})
    assert has(errors(bad), f"$.rules[{len(bad['rules']) - 1}].relation", "reads the current time")
    bad = copy.deepcopy(d)
    bad["rules"].append({"id": "C1", "kind": "cardinality", "name": "few", "table": "buildings", "group": "id",
                         "parent": "buildings", "max": 1,
                         "where": {"member": {"relation": "admin_unlocked", "value": {"col": "id"}}}})
    assert has(errors(bad), f"$.rules[{len(bad['rules']) - 1}].where", "reads the current time")

def test_array_columns_are_tested_by_a_constant_label():
    """#65: `has` takes an array column (text[], or enum[] of a declared type) and a text label, one
    of the enum's for an enum array; an array column compares with nothing, and needs an adopted
    table."""
    from tests.templates.specs import array_dict

    assert errors(array_dict()) == []

    def rule(d, rid):
        return next(i for i, r in enumerate(d["rules"]) if r["id"] == rid)

    for pred, sub, text in [
        ({"has": [{"col": "team_id"}, {"const": "lead"}]}, ".has[0]", "has tests an array column"),
        ({"has": [{"ctx": "uid"}, {"const": "lead"}]}, ".has[0]", "has tests an array column"),
        ({"has": [{"col": "roles"}, {"const": 1}]}, ".has[1]", "the label is a text constant"),
        ({"has": [{"col": "perms"}, {"const": "own"}]}, ".has[1]", "'own' is not a label of the column's enum type"),
        ({"cmp": [{"col": "roles"}, "=", {"const": "lead"}]}, ".cmp", "an array column is tested only by"),
    ]:
        d = array_dict()
        i = rule(d, "R6")
        d["rules"][i]["using"] = pred
        assert has(errors(d), f"$.rules[{i}].using{sub}", text), (pred, [str(e) for e in errors(d)])

    d = array_dict()
    d["tables"]["team_members"]["mode"] = "owned"
    d["rules"] = [r for r in d["rules"] if r["kind"] != "check" or r["table"] != "team_members"]
    assert has(errors(d), "$.tables.team_members.columns.roles.type", "MLS creates its tables without array")
    d = array_dict()
    del d["tables"]["team_members"]["columns"]["perms"]["enum"]
    assert has(errors(d), "$.tables.team_members.columns.perms.enum", "needs a declared enum type")


def test_an_unknown_array_column_is_one_error_and_an_owned_enum_array_says_adopt():
    """#65: `has` on a column the table lacks reports that alone; an `enum[]` column on an owned
    table is told to adopt the table, not to become a scalar column."""
    from tests.templates.specs import array_dict

    d = array_dict()
    i = next(i for i, r in enumerate(d["rules"]) if r["id"] == "R6")
    d["rules"][i]["using"] = {"has": [{"col": "rolez"}, {"const": "x"}]}
    errs = [e for e in errors(d) if e.path.startswith(f"$.rules[{i}].using")]
    assert len(errs) == 1 and "rolez" in errs[0].message, [str(e) for e in errs]

    d = array_dict()
    d["tables"]["team_members"]["mode"] = "owned"
    d["tables"]["team_members"]["columns"]["roles"]["type"] = "text"
    d["rules"] = [r for r in d["rules"] if r["table"] != "team_members"]
    d["relations"].pop("lead_of")
    d["rules"] = [r for r in d["rules"] if r["id"] != "R5"]
    e = next(e for e in errors(d) if e.path == "$.tables.team_members.columns.perms.type")
    assert "without array columns" in e.message and "adopt" in e.fix and " in (" not in e.fix, str(e)


def test_citext_compares_with_ascii_constants_only():
    """#73: a citext column (adopted tables) compares by = and <> with a constant; ordering, other
    columns, context values and non-ASCII constants (Postgres folds those under the database's
    collation) are refused, each with its path."""
    from mls.spec.syntax import parse

    base = """mls 0.1
identity supabase { uid: auth.uid uuid }
roles authenticated
table orgs %s {
  id uuid not null,
  slug citext not null,
  name text;
  primary_key (id)
}
rules {
  R1 policy p on orgs: authenticated select permissive using %s
}
"""

    def errors(pred: str, mode: str = "adopted") -> list[str]:
        try:
            check_spec(parse(base % (mode, pred)))
        except SpecError as e:
            return [f"{x.path}: {x.message}" for x in e.errors]
        return []

    assert errors("slug = 'Acme'") == []
    assert errors("slug in ('acme', 'Beta')") == []
    assert errors("slug is null") == []
    assert any("ordering" in e or "operator <" in e for e in errors("slug < 'm'"))
    assert any("constant" in e for e in errors("slug = @uid"))
    assert any("ASCII" in e for e in errors("slug = 'Café'"))
    assert any("is owned" in e and "citext" in e for e in errors("slug = 'acme'", mode="owned"))


def test_a_default_is_declared_on_an_adopted_table_with_a_value_of_the_columns_type():
    """#76: a column default is a constant of its type, a context value of its type (`@now` for a
    timestamp), or `fresh` (a value the database generates); only on adopted tables."""
    from mls.spec.syntax import parse
    from mls.terse import render

    base = """mls 0.1
identity supabase { uid: auth.uid uuid }
roles authenticated
table t %s {
  id uuid not null default %s,
  n int;
  primary_key (id)
}
"""

    def errors(default: str, mode: str = "adopted") -> list[str]:
        try:
            check_spec(parse(base % (mode, default)))
        except SpecError as e:
            return [f"{x.path}: {x.message}" for x in e.errors]
        return []

    for ok in ("fresh", "@uid"):
        assert errors(ok) == [], ok
        spec = check_spec(parse(base % ("adopted", ok)))
        assert check_spec(parse(render(spec))) == spec
    assert any("$.tables.t.columns.id.default" in e for e in errors("1"))
    assert any("$.tables.t.columns.id.default" in e for e in errors("@now"))
    assert any("owned" in e for e in errors("fresh", mode="owned"))


def test_an_optional_context_value_round_trips_and_is_refused_where_it_is_always_set():
    """#75: `optional` marks a context value a caller may lack (no current user).  pg_roles' value is
    `current_user`, always set, so it cannot be optional."""
    from mls.spec.syntax import parse
    from mls.terse import render

    text = """mls 0.1
identity %s
roles visitor
table t adopted {
  id uuid not null;
  primary_key (id)
}
"""
    spec = check_spec(parse(text % "session_setting { uid: app.user_id uuid optional }"))
    assert spec.identity.context["uid"].optional
    assert check_spec(parse(render(spec))) == spec
    with pytest.raises(SpecError) as e:
        check_spec(parse(text % "pg_roles { me: current_user text optional }"))
    assert any(x.path == "$.identity.context.me.optional" for x in e.value.errors), e.value.errors


ENUM_CTX = """mls 0.1
identity supabase { uid: auth.uid uuid; user_role: %s }
roles authenticated
enum app_role ('admin', 'moderator')

table channels adopted {
  id bigint not null,
  created_by uuid not null,
  min_role enum app_role;
  primary_key (id)
}

rules {
  R1 policy remove on channels: authenticated delete permissive using created_by = @uid or @user_role = %s
}
"""


def test_an_enum_context_value_names_its_enum_type():
    """#89 (Slack clone): `(auth.jwt() ->> 'user_role')::app_role` is a context value of an enum type;
    it compares with that enum's labels and columns, and round-trips through both syntaxes."""
    from mls.spec.syntax import parse
    from mls.terse import render

    spec = check_spec(parse(ENUM_CTX % ("jwt.claims.user_role enum app_role optional", "'admin'")))
    cv = spec.identity.context["user_role"]
    assert (cv.type, cv.enum, cv.optional) == ("enum", "app_role", True)
    assert check_spec(parse(render(spec))) == spec
    check_spec(parse((ENUM_CTX % ("jwt.claims.user_role enum app_role", "'admin'")).replace(
        "@user_role = 'admin'", "min_role = @user_role")))
    for decl, label, where in (("jwt.claims.user_role enum app_role", "'owner'", "rules[0].using.or[1].cmp[2]"),
                               ("jwt.claims.user_role enum", "'admin'", "identity.context.user_role.enum"),
                               ("jwt.claims.user_role enum nope", "'admin'", "identity.context.user_role.enum"),
                               ("jwt.claims.user_role text app_role", "'admin'", "identity.context.user_role.enum")):
        with pytest.raises(SpecError) as e:
            check_spec(parse(ENUM_CTX % (decl, label)))
        assert any(x.path == f"$.{where}" for x in e.value.errors), (decl, e.value.errors)


def test_a_composite_field_is_read_by_predicates_and_refused_where_postgres_needs_a_column():
    """#94: a field `c.f` of an adopted table's composite column, nullable, without a default, of one
    type per composite type's field; keys, foreign keys, relations, cardinality groups and column
    privileges refuse it (Postgres has them per column)."""
    from tests.templates.specs import composite_spec

    def comp() -> dict:
        return composite_spec().model_dump(mode="json", by_alias=True, exclude_none=True)

    assert errors(comp()) == []
    cols = "$.tables.endpoints.columns"
    d = comp()
    d["tables"]["endpoints"]["mode"] = "owned"
    d["tables"]["endpoints"].pop("assume")
    assert has(errors(d), f"{cols}.metadata.owner", "table 'endpoints' is owned")
    d = comp()
    d["tables"]["endpoints"]["columns"]["metadata.owner"]["nullable"] = False
    assert has(errors(d), f"{cols}.metadata.owner.nullable", "NULL whenever its composite column is")
    d = comp()
    d["tables"]["endpoints"]["columns"]["metadata.editor"]["composite"] = "other_meta"
    assert has(errors(d), f"{cols}.metadata.editor.composite", "name two composite types")
    d = comp()
    d["tables"]["endpoints"]["columns"]["metadata"] = {"type": "text", "nullable": True}
    assert has(errors(d), f"{cols}.metadata.editor", "'metadata' is both a column and the composite column")
    d = comp()
    d["tables"]["endpoints"]["columns"]["id2"] = {"type": "int", "nullable": True, "composite": "x"}
    assert has(errors(d), f"{cols}.id2.composite", "names a composite type but is not a field")
    d = comp()
    d["tables"]["endpoints"]["primary_key"] = ["metadata.workspace"]
    assert has(errors(d), "$.tables.endpoints.primary_key[0]", "a primary key needs a column")
    d = comp()  # #97: a unique key (an expression index) and a relation may read fields
    d["tables"]["endpoints"]["unique"] = [["metadata.workspace"]]
    d["relations"] = {"owns": {"table": "endpoints", "key": "metadata.owner", "value": "id"}}
    assert errors(d) == []
    d["rules"].append({"id": "R7", "kind": "inclusion", "name": "owned_fk", "table": "endpoints",
                       "columns": ["metadata.editor", "id"], "relation": "owns", "on_delete": "restrict"})
    assert has(errors(d), "$.rules[6].relation", "reads a field of a composite column, and a foreign key")
    d = comp()
    d["rules"].append({"id": "R7", "kind": "column_rule", "table": "endpoints", "role": "authenticated",
                       "columns": ["id", "metadata.workspace"], "access": "read"})
    e = next(e for e in errors(d) if e.path == "$.rules[6].columns[1]")
    assert "privileges are granted per column, never per field" in e.message


def test_which_roles_sessions_lack_a_context_value_is_checked():
    """#98: `unset_for` and `optional_for` name the spec's roles, each once and in one of the two
    lists; `optional` already covers every role; a pg_roles value (current_user) is always set."""
    d = base()
    uid = d["identity"]["context"]["uid"]
    uid["unset_for"] = ["visitor", "authenticated", "authenticated"]
    errs = errors(d)
    assert has(errs, "$.identity.context.uid.unset_for[0]", "unknown role 'visitor'")
    assert has(errs, "$.identity.context.uid.unset_for[2]", "listed twice")
    uid["unset_for"], uid["optional_for"] = ["authenticated"], ["authenticated"]
    assert has(errors(d), "$.identity.context.uid.unset_for[0]", "both never set and optional")
    del uid["unset_for"]
    uid["optional"] = True
    assert has(errors(d), "$.identity.context.uid.optional_for", "optional for every role already")
    del uid["optional"]
    assert not errors(d)
    d = base()
    d["identity"] = {"adapter": "pg_roles", "context": {"me": {"source": "current_user", "type": "text",
                                                               "unset_for": ["authenticated"]}}}
    assert has(errors(d), "$.identity.context.me.unset_for", "always set")


def test_a_supabase_spec_says_whether_anons_sessions_have_each_value():
    """#98: Supabase starts anon's sessions with the anon key, which has no user and carries only its
    own claims; a spec naming anon says what that means for every other value (no default is taken
    from the role's name)."""
    d = base()
    d["roles"] = ["anon", *d["roles"]]
    errs = errors(d)
    assert has(errs, "$.identity.context.uid", "auth.uid() is NULL there")
    assert has(errs, "$.identity.context.clearance", "carries no 'clearance' claim")
    assert any('"unset_for": ["anon"]' in e.fix for e in errs)
    d["identity"]["context"]["uid"]["unset_for"] = ["anon"]
    d["identity"]["context"]["clearance"]["optional_for"] = ["anon"]
    d["identity"]["context"]["role"] = {"source": "jwt.claims.role", "type": "text"}  # the anon key's own claim
    assert not errors(d)


def test_a_hop_row_with_a_null_key_is_no_step_in_the_proofs():
    """#101: a project read through the chain on its own row (`in_project(@uid, id)`) belongs to a
    team of the reader; one with no team (`team_id` NULL) is read by nobody, so isolation by
    `member_of` holds.  Were the row a step, its NULL key would join any team."""
    from mls.props.runner import run_all
    from tests.templates import specs

    d = specs.nullable_hop_spec().model_dump(mode="json", by_alias=True, exclude_none=True)
    d["rules"].append({"id": "R6", "kind": "policy", "name": "member_reads_projects", "table": "projects",
                       "role": "authenticated", "command": "select", "mode": "permissive",
                       "using": {"member": {"relation": "in_project", "key": {"ctx": "uid"}, "value": {"col": "id"}}}})
    d["properties"] = [{"id": "P9", "template": "tenant_isolation", "table": "projects", "column": "team_id",
                        "relation": "member_of", "key": {"ctx": "uid"}, "commands": ["select"],
                        "description": "a user only reads the projects of their own teams"}]
    assert {r.id: r.verdict for r in run_all(specs.make(d))} == {"P9": "PROVED"}


def test_a_hop_condition_keeps_only_its_rows_in_the_proofs():
    """#101: `in_project = member_of . projects(team_id, id) where archived = false`; a project read
    through the chain on its own row is never archived.  Were the condition left out of the row
    axiom, an archived project's row would be a step."""
    from mls.props.runner import run_all
    from tests.templates import specs

    d = specs.hop_condition_spec().model_dump(mode="json", by_alias=True, exclude_none=True)
    assert {r.id: r.verdict for r in run_all(specs.make(d))} == {f"P{i}": "PROVED" for i in range(1, 6)}
    d["rules"].append({"id": "R6", "kind": "policy", "name": "member_reads_projects", "table": "projects",
                       "role": "authenticated", "command": "select", "mode": "permissive",
                       "using": {"member": {"relation": "in_project", "key": {"ctx": "uid"}, "value": {"col": "id"}}}})
    d["properties"] = [{"id": "P9", "template": "custom", "table": "projects", "role": "authenticated",
                        "command": "select", "goal": {"cmp": [{"col": "archived"}, "=", {"const": False}]},
                        "description": "a member reads only live projects"}]
    assert {r.id: r.verdict for r in run_all(specs.make(d))} == {"P9": "PROVED"}


def test_a_hop_condition_round_trips_through_the_terse_syntax():
    from mls.spec.syntax import parse
    from mls.terse import render
    from tests.templates import specs

    spec = specs.hop_condition_spec()
    text = render(spec)
    assert "projects(team_id, id) where archived = false" in text
    assert parse(text) == spec


def test_a_membership_with_some_value_proves_and_refutes():
    """#101: `member_of(@uid, _)` holds when the user has some team.  The fixture's properties prove,
    and the example's comment isolation, which a user in any team now crosses, is refuted."""
    from mls.props.runner import run_all
    from tests.templates import specs

    spec = specs.some_spec()
    assert {r.id: r.verdict for r in run_all(spec)} == {p: "PROVED" for p in ("P1", "P2", "P4", "P5", "P6", "P7")}
    d = spec.model_dump(mode="json", by_alias=True, exclude_none=True)
    d["properties"] = [{"id": "P3", "template": "tenant_isolation", "table": "comments", "column": "task_id",
                        "relation": "in_task", "key": {"ctx": "uid"}, "commands": ["select"],
                        "description": "a user only reads the comments on tasks of their own teams"}]
    assert {r.id: r.verdict for r in run_all(specs.make(d))} == {"P3": "REFUTED"}


def test_a_membership_with_some_value_is_checked():
    from tests.templates import specs

    d = specs.some_spec().model_dump(mode="json", by_alias=True, exclude_none=True)
    d["rules"][-1]["using"]["member"]["key"] = {"col": "team_id"}
    assert has(errors(d), f"$.rules[{len(d['rules']) - 1}].using.member.key", "must be a context value or a constant")
    d = specs.some_spec().model_dump(mode="json", by_alias=True, exclude_none=True)
    d["tables"]["team_leads"]["columns"]["team_id"]["nullable"] = True
    d["tables"]["team_leads"]["primary_key"] = ["user_id"]  # lead_of's value column may be NULL
    assert has(errors(d), f"$.rules[{len(d['rules']) - 2}].using.member", "NOT NULL")


def test_a_membership_with_some_value_round_trips_through_the_terse_syntax():
    from mls.spec.syntax import parse
    from mls.terse import render
    from tests.templates import specs

    spec = specs.some_spec()
    text = render(spec)
    assert "using lead_of(@uid, _)" in text and "using in_project(@uid, _)" in text
    assert parse(text) == spec


def test_the_witness_of_some_value_is_tied_to_the_pairs_an_obligation_reads():
    """#101: a member of team 5 has some team (a fact the obligation encodes), and the owner of a
    stored membership row has some team (a row of the relation's table).  Each needs its instance
    of `obligations.some_axioms`: the free witness alone may miss the pair."""
    from mls.props.runner import run_all
    from tests.templates import specs

    d = specs.some_spec().model_dump(mode="json", by_alias=True, exclude_none=True)
    some_team = {"member": {"relation": "member_of", "key": {"ctx": "uid"}}}
    d["rules"] = [r for r in d["rules"] if r["id"] == "R2"] + [
        {"id": "R6", "kind": "policy", "name": "any_team_reads_comments", "table": "comments",
         "role": "authenticated", "command": "select", "mode": "permissive", "using": some_team},
        {"id": "R8", "kind": "policy", "name": "any_team_reads_memberships", "table": "team_members",
         "role": "authenticated", "command": "select", "mode": "permissive", "using": some_team}]
    d["properties"] = [
        {"id": "P8", "template": "must_allow", "table": "comments", "role": "authenticated", "command": "select",
         "when": {"member": {"relation": "member_of", "key": {"ctx": "uid"}, "value": {"const": 5}}},
         "description": "a member of team 5 reads every comment"},
        ]
    assert {r.id: r.verdict for r in run_all(specs.make(d))} == {"P8": "PROVED"}
    # the stored row: R8 alone, read through a helper, so no visibility policy shows the row
    d["rules"] = [r for r in d["rules"] if r["id"] == "R8"]
    d["properties"] = [
        {"id": "P9", "template": "must_allow", "table": "team_members", "role": "authenticated", "command": "select",
         "when": {"cmp": [{"col": "user_id"}, "=", {"ctx": "uid"}]},
         "description": "a user reads their own memberships"}]
    assert {r.id: r.verdict for r in run_all(specs.make(d))} == {"P9": "PROVED"}


def _up_props(*props, rules=None):
    from tests.templates import specs

    d = specs.up_hierarchy_spec().model_dump(mode="json", by_alias=True, exclude_none=True)
    d["properties"] = list(props)
    d["rules"] += rules or []
    from mls.props.runner import run_all

    return {r.id: r.verdict for r in run_all(specs.make(d))}


def test_a_way_up_a_hierarchy_bounds_what_it_grants():
    """#101: a user reads the notices of their groups and of the groups above them, so the notices
    of their own groups only is refuted, and a user in no group reads none (the way up needs some
    group of the user's below the notice's)."""
    own = {"id": "Q1", "template": "tenant_isolation", "table": "notices", "column": "group_id",
           "relation": "group_member", "key": {"ctx": "uid"}, "commands": ["select"],
           "description": "a user reads only the notices of their own groups"}
    none = {"id": "Q2", "template": "custom", "table": "notices", "role": "authenticated", "command": "select",
            "goal": {"member": {"relation": "group_member", "key": {"ctx": "uid"}}},
            "description": "a user in no group reads no notice"}
    assert _up_props(own, none) == {"Q1": "REFUTED", "Q2": "PROVED"}


def test_a_way_up_a_hierarchy_reaches_a_stored_group_s_parent():
    """#101: a user reads the groups whose parent is at or above one of their groups; one at or
    above theirs with a parent is such a group (its parent lies above it)."""
    above = {"member": {"relation": "in_or_below", "key": {"ctx": "uid"}, "value": {"col": "parent_id"}}}
    rule = {"id": "R9", "kind": "policy", "name": "child_read", "table": "groups", "role": "authenticated",
            "command": "select", "mode": "permissive", "using": above}
    prop = {"id": "Q3", "template": "must_allow", "table": "groups", "role": "authenticated", "command": "select",
            "when": {"and": [{"member": {"relation": "in_or_below", "key": {"ctx": "uid"}, "value": {"col": "id"}}},
                             {"not": {"is_null": {"col": "parent_id"}}}]},
            "description": "a user reads a group at or above one of theirs that has a parent"}
    assert _up_props(prop, rules=[rule]) == {"Q3": "PROVED"}


def test_the_hierarchy_fixture_proves():
    """#101: `specs.up_hierarchy_spec` proves whole.  Its monotonicity (P2: leaving a group never
    grants) needs the way up to grow with the base relation in both state copies, and the report
    read (`reads_reports(@uid, _)`) each copy's witness as a candidate in the other's; P8 needs the
    base relation's own groups on the way up."""
    from mls.props.runner import run_all
    from tests.templates import specs

    assert {r.verdict for r in run_all(specs.up_hierarchy_spec())} == {"PROVED"}


def test_a_negated_membership_that_reads_no_column_proves():
    """#101: `not suspended(@uid, _)` and `not restricted(@uid, 'comments')` read no column of the row,
    so a policy may negate them; the fixture's lower and upper bounds prove."""
    from mls.props.runner import run_all
    from tests.templates import specs

    assert {r.id: r.verdict for r in run_all(specs.negated_member_spec())} == {
        p: "PROVED" for p in ("P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8")}


def test_a_negated_membership_is_checked():
    """#101: negating a membership whose value is a column stays refused (an anti-join), and a
    negated constant needs the value column NOT NULL (a NULL makes the test UNKNOWN, not FALSE)."""
    from tests.templates import specs

    d = specs.negated_member_spec().model_dump(mode="json", by_alias=True, exclude_none=True)
    i = next(i for i, r in enumerate(d["rules"]) if r["id"] == "R4")
    d["rules"][i]["using"]["and"][2]["not"]["member"]["value"] = {"col": "body"}
    assert has(errors(d), f"$.rules[{i}].using.and[2].not", "anti-join")
    d = specs.negated_member_spec().model_dump(mode="json", by_alias=True, exclude_none=True)
    d["tables"]["restrictions"]["columns"]["area"]["nullable"] = True
    d["tables"]["restrictions"]["primary_key"] = ["user_id"]
    assert has(errors(d), f"$.rules[{i}].using.and[2].not", "NOT NULL")


def test_a_negated_membership_round_trips_through_the_terse_syntax():
    from mls.spec.syntax import parse
    from mls.terse import render
    from tests.templates import specs

    spec = specs.negated_member_spec()
    text = render(spec)
    assert "not suspended(@uid, _)" in text and "not restricted(@uid, 'comments')" in text
    assert parse(text) == spec


def test_a_hop_to_an_arrays_elements_is_checked():
    """#101: the elements hop reads a text[] column; `_` and a negated constant cannot end at one (a
    NULL element would count, or make the test UNKNOWN)."""
    from tests.templates import specs

    d = specs.element_hop_spec().model_dump(mode="json", by_alias=True, exclude_none=True)
    d["relations"]["team_role"]["through"][1]["elements"] = True
    assert has(errors(d), "$.relations.team_role.through[1].value", "needs a text[] column")
    d = specs.element_hop_spec().model_dump(mode="json", by_alias=True, exclude_none=True)
    d["relations"]["team_role_name"] = {"of": "member_of", "through": [d["relations"]["team_role"]["through"][0]]}
    d["rules"].append({"id": "R7", "kind": "policy", "name": "named", "table": "reports", "role": "authenticated",
                       "command": "select", "mode": "permissive",
                       "using": {"not": {"member": {"relation": "team_role_name", "key": {"ctx": "uid"},
                                                    "value": {"const": "admin"}}}}})
    assert has(errors(d), f"$.rules[{len(d['rules']) - 1}].using.not", "array's elements")
    d["rules"][-1]["using"] = {"member": {"relation": "team_role_name", "key": {"ctx": "uid"}}}
    assert has(errors(d), f"$.rules[{len(d['rules']) - 1}].using.member", "array's elements")


def test_a_hop_to_an_arrays_elements_round_trips_through_the_terse_syntax():
    from mls.spec.syntax import parse
    from mls.terse import render
    from tests.templates import specs

    spec = specs.element_hop_spec()
    text = render(spec)
    assert 'team_grants(team_id, "roles"[]) where active = true' in text
    assert parse(text) == spec


def test_the_length_of_a_text_column():
    """#112: `char_length(c)` is an int term over a text column, in policies (on the left) and checks."""
    d = base()
    d["tables"]["docs"]["columns"]["title"] = {"type": "text", "nullable": True}
    d["rules"][0]["using"]["and"][1]["cmp"] = [{"char_length": {"col": "title"}}, "<=", {"const": 80}]
    d["rules"].append({"id": "C9", "kind": "check", "name": "short_title", "table": "docs",
                       "predicate": {"cmp": [{"char_length": {"col": "title"}}, "<", {"const": 200}]}})
    assert errors(d) == []
    d["rules"][-1]["predicate"]["cmp"][0] = {"char_length": {"col": "level"}}
    assert has(errors(d), "$.rules[-1].predicate.cmp[0]".replace("[-1]", f"[{len(d['rules']) - 1}]"),
               "char_length applies to a text column")
    d = base()
    d["tables"]["docs"]["columns"]["title"] = {"type": "text", "nullable": True}
    d["rules"][0]["using"]["and"][1]["cmp"] = [{"col": "level"}, "<=", {"char_length": {"col": "title"}}]
    assert has(errors(d), "$.rules[0].using.and[1].cmp", "comparisons in policies must be")
    d = base()
    d["rules"][0]["using"]["and"][1]["cmp"] = [{"char_length": {"col": "nope"}}, "=", {"const": 1}]
    assert has(errors(d), "$.rules[0].using.and[1].cmp[0].char_length", "unknown column 'nope'")


def test_the_length_of_the_old_and_new_images():
    """#112: a transition compares the lengths of the two images; the argument is a column term."""
    d = base()
    d["tables"]["docs"]["columns"]["title"] = {"type": "text", "nullable": True}
    d["rules"].append({"id": "T9", "kind": "transition", "name": "title_grows", "table": "docs",
                       "predicate": {"cmp": [{"char_length": {"new": "title"}}, ">=",
                                             {"char_length": {"old": "title"}}]}})
    assert errors(d) == []
    d["rules"][0]["using"]["and"][1]["cmp"] = [{"char_length": {"ctx": "uid"}}, "=", {"const": 1}]
    assert has(errors(d), "$.rules[0].using.and[1].cmp[0].char_length", "char_length applies to a text column")


def test_date_and_time_are_ordered_with_their_own_type_only():
    """#116: a date compares with a date and a time with a time; neither has constants."""
    d = base()
    cols = d["tables"]["docs"]["columns"]
    cols.update({"opens": {"type": "time", "nullable": False}, "closes": {"type": "time", "nullable": False},
                 "due": {"type": "date", "nullable": True}})
    d["rules"].append({"id": "C9", "kind": "check", "name": "hours", "table": "docs",
                       "predicate": {"cmp": [{"col": "closes"}, ">", {"col": "opens"}]}})
    assert errors(d) == []
    d["rules"][-1]["predicate"]["cmp"] = [{"col": "closes"}, ">", {"col": "due"}]
    assert any("type mismatch: time > date" in e.message for e in errors(d))
    d["rules"][-1]["predicate"]["cmp"] = [{"col": "due"}, ">", {"const": "2026-01-01"}]
    assert any("date constants are not supported" in e.message for e in errors(d))


def test_a_condition_that_admits_two_roles_does_not_make_the_pair_unique():
    """#115: `where role = 'a'` fixes the key's third column, so the pair is unique among the rows it
    admits; `where role in ('a', 'b')` admits two rows with one pair (a user with both roles)."""
    from mls.errors import SpecError
    from mls.spec.syntax import parse
    from tests.templates.specs import ROLE_KEYED

    parse(ROLE_KEYED)
    bad = ROLE_KEYED.replace("where role = 'b'", "where role in ('a', 'b')")
    with pytest.raises(SpecError, match=r"\(user_id, salon_id\) is not unique in 'user_roles'"):
        check_spec(parse(bad))


def test_numeric_columns_compare_with_their_own_scale_and_decimal_constants():
    """#117: a numeric(p, s) column compares with a numeric column of the same scale and with an
    integer or decimal constant of at most s places."""
    d = base()
    cols = d["tables"]["docs"]["columns"]
    cols.update({"price": {"type": "numeric", "precision": 10, "scale": 2, "nullable": True},
                 "cost": {"type": "numeric", "precision": 12, "scale": 2, "nullable": False},
                 "rate": {"type": "numeric", "precision": 6, "scale": 4, "nullable": False}})
    d["rules"].append({"id": "C9", "kind": "check", "name": "margin", "table": "docs",
                       "predicate": {"and": [{"cmp": [{"col": "price"}, ">", {"const": 0}]},
                                             {"cmp": [{"col": "price"}, ">=", {"col": "cost"}]},
                                             {"cmp": [{"col": "rate"}, "<", {"const": "0.25"}]}]}})
    assert errors(d) == []
    d["rules"][-1]["predicate"] = {"cmp": [{"col": "price"}, ">", {"const": "0.001"}]}
    assert any("more decimal places than" in e.message for e in errors(d))
    d["rules"][-1]["predicate"] = {"cmp": [{"col": "price"}, ">", {"col": "rate"}]}
    assert any("scale" in e.message for e in errors(d))
    from pydantic import ValidationError

    d["tables"]["docs"]["columns"]["bad"] = {"type": "numeric", "nullable": True}
    with pytest.raises(ValidationError, match="needs its precision and scale"):
        Spec.model_validate(d)


def test_a_claim_source_is_a_path_of_names():
    """#120: `jwt.claims.app_metadata.role` reads a nested claim; every step of the path is a name."""
    d = base()
    d["identity"] = {"adapter": "supabase", "context": {
        "uid": {"source": "auth.uid", "type": "uuid"},
        "clearance": {"source": "jwt.claims.app_metadata.clearance", "type": "int"}}}
    assert [e for e in errors(d) if "claim" in e.message] == []
    for bad in ("jwt.claims.app_metadata..x", "jwt.claims.it's"):  # no terse spelling: the JSON checker's
        d["identity"]["context"]["clearance"]["source"] = bad
        assert any("claim" in e.message for e in Checker(Spec.model_validate(d)).run()), bad


def test_a_list_context_value_is_tested_only_for_an_element_among_its_elements():
    """#121: `program_id = any(@program_ids)` with `program_ids: app.program_ids uuid[]`; #123: or a
    constant, `'..' = any(@program_ids)`.  A list is refused anywhere else, on an adapter without
    lists, or against a column or constant of another type."""
    from tests.templates.specs import ctx_array_spec

    d = ctx_array_spec().model_dump(mode="json", by_alias=True, exclude_none=True)
    assert errors(d) == []
    bad = copy.deepcopy(d)  # a list compared as one value
    bad["rules"][0]["using"] = {"cmp": [{"col": "program_id"}, "=", {"ctx": "program_ids"}]}
    assert [(e.path, "an array context value" in e.message, "any(@program_ids)" in e.fix)
            for e in errors(bad)] == [("$.rules[0].using.cmp[2]", True, True)]
    bad = copy.deepcopy(d)  # a single value read as a list
    bad["rules"][0]["using"] = {"has": [{"ctx": "program_id"}, {"col": "program_id"}]}
    assert [(e.path, "not an array" in e.message) for e in errors(bad)] == [("$.rules[0].using.has[0]", True)]
    bad = copy.deepcopy(d)  # a column of another type
    bad["tables"]["batch"]["columns"]["label"] = {"type": "text", "nullable": True}
    bad["rules"][0]["using"] = {"has": [{"ctx": "program_ids"}, {"col": "label"}]}
    assert [(e.path, "array of uuid" in e.message) for e in errors(bad)] == [("$.rules[0].using.has[1]", True)]
    ok = copy.deepcopy(d)  # #123: a constant of the element type, `'..' = any(@program_ids)`
    ok["rules"][0]["using"] = {"has": [{"ctx": "program_ids"}, {"const": "00000000-0000-0000-0000-000000000001"}]}
    assert errors(ok) == []
    for const, says in (("p1", "not a UUID literal"), (1, "not a uuid constant")):
        bad = copy.deepcopy(d)  # a constant of another type
        bad["rules"][0]["using"] = {"has": [{"ctx": "program_ids"}, {"const": const}]}
        assert [(e.path, says in e.message) for e in errors(bad)] == [("$.rules[0].using.has[1]", True)], const
    bad = copy.deepcopy(d)  # another context value as the element
    bad["rules"][0]["using"] = {"has": [{"ctx": "program_ids"}, {"ctx": "program_id"}]}
    assert [e.path for e in errors(bad)] == ["$.rules[0].using.has[1]"]
    bad = copy.deepcopy(d)  # a bool list
    bad["identity"]["context"]["flags"] = {"source": "app.flags", "type": "bool", "array": True}
    assert [e.path for e in errors(bad)] == ["$.identity.context.flags.type"]
    sb = base()  # a token claim is JSON, not a Postgres array
    sb["identity"]["context"]["teams"] = {"source": "jwt.claims.teams", "type": "uuid", "array": True}
    assert [e.path for e in errors(sb) if "teams" in e.path] == ["$.identity.context.teams.array"]


def test_a_policy_check_may_key_a_membership_by_a_column():
    """#134: a policy's check tests the one row written, so a membership may be keyed by one of its
    columns (`collab_assignment(collab_id, assignment_id)`); its using may not (a correlated
    subquery driving the scan)."""
    from tests.templates import specs

    d = json.loads(specs.col_key_spec().model_dump_json(by_alias=True, exclude_none=True))
    assert errors(d) == []
    i = next(i for i, r in enumerate(d["rules"]) if r["id"] == "R3")
    bad = copy.deepcopy(d)
    bad["rules"][i]["using"] = {"member": {"relation": "collab_assignment", "key": {"col": "collab_id"},
                                           "value": {"col": "assignment_id"}}}
    assert has(errors(bad), f"$.rules[{i}].using.member.key", "in a policy's using is a per-row")


def test_a_text_column_in_lower_case():
    """#135: `lower(c)` is a text term over a text column, compared by = <> or in with lower-case ASCII
    constants only, in policies (on the left), checks and relation conditions."""
    from tests.templates import specs

    d = json.loads(specs.lower_spec().model_dump_json(by_alias=True, exclude_none=True))
    assert errors(d) == []
    i = next(i for i, r in enumerate(d["rules"]) if r["id"] == "C1")
    for const, text in (("Unknown", "has capital letters"), ("ünknown", "is not ASCII")):
        bad = copy.deepcopy(d)
        bad["rules"][i]["predicate"]["or"][1]["cmp"][2] = {"const": const}
        assert has(errors(bad), f"$.rules[{i}].predicate.or[1].cmp[2]", text)
    bad = copy.deepcopy(d)
    bad["rules"][i]["predicate"]["or"][1]["cmp"][1] = "<"
    assert has(errors(bad), f"$.rules[{i}].predicate.or[1].cmp", "not allowed on lower(c)")
    bad = copy.deepcopy(d)
    bad["rules"][i]["predicate"]["or"][1]["cmp"][2] = {"col": "title"}
    assert has(errors(bad), f"$.rules[{i}].predicate.or[1].cmp", "a text constant only")
    bad = copy.deepcopy(d)
    bad["tables"]["formations"]["columns"]["status"]["type"] = "citext"
    bad["tables"]["formations"]["mode"] = "adopted"  # citext columns are adopted only
    assert has(errors(bad), f"$.rules[{i}].predicate.or[1].cmp[0]", "'status' is citext")

