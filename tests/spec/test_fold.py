"""`mls import --fold` (#156): rules the same on several tables become one selector rule whose
expansion is the input's rules; opaque-reading rules and rules a property names stay."""
from __future__ import annotations

import json

from mls.cli import main
from mls.spec import check_spec
from mls.spec.fold import fold
from mls.spec.model import Spec
from tests.spec.test_selectors import LOW, base


def rule(id: str, table: str, using: dict = LOW) -> dict:
    return {"id": id, "kind": "policy", "name": "low_tenants", "table": table, "role": "authenticated",
            "command": "select", "mode": "permissive", "using": using}


def rules(d: dict) -> list[tuple]:
    spec = check_spec(Spec.model_validate(d))
    return sorted(json.dumps({k: v for k, v in r.model_dump(mode="json", by_alias=True, exclude_none=True).items()
                              if k not in ("id", "from", "applies_to")}, sort_keys=True) for r in spec.rules)


def test_one_rule_per_table_folds_into_a_column_selector():
    d = base()
    d["rules"] += [rule(f"T{i}", t) for i, t in enumerate(["memberships", "admins", "docs", "files"])]
    out, notes = fold(d)
    folded = [r for r in out["rules"] if "applies_to" in r]
    assert [(r["id"], r["applies_to"]) for r in folded] == [("T0", {"has_column": ["tenant_id", "int"]})]
    assert "table" not in folded[0]
    assert len(out["rules"]) == len(d["rules"]) - 3
    assert rules(out) == rules(d)  # the expansion is the input
    assert notes == ["rule T0 (policy low_tenants) is the same on 4 tables and is written once, applying to every "
                     "governed table with column tenant_id of type int; it stands for T0, T1, T2, T3"]
    assert fold(out) == (out, [])  # folding again changes nothing


def test_a_group_that_is_not_a_columns_tables_is_named():
    d = base()
    d["rules"] += [rule("T1", "docs"), rule("T2", "files")]
    out, _ = fold(d)
    assert [r["applies_to"] for r in out["rules"] if "applies_to" in r] == [{"named": ["docs", "files"]}]
    assert rules(out) == rules(d)
    # a rule reading no column of the group is named too, never matched by a column it does not read
    d = base()
    d["rules"] += [rule("T1", "docs", {"lit": True}), rule("T2", "files", {"lit": True})]
    assert [r["applies_to"] for r in fold(d)[0]["rules"] if "applies_to" in r] == [{"named": ["docs", "files"]}]


def test_what_is_not_folded():
    d = base()
    d["rules"] += [rule("T1", "docs"), rule("T2", "files")]
    d["properties"].append({"id": "PI", "template": "invariant_preserved", "invariants": [{"rule": "T1"}]})
    assert fold(d)[0]["rules"] == d["rules"]
    # a block read by a rule on another table stays the table's own, and the rules reading it stay
    d = base()
    d["opaques"] = {f"g_{t}": {"table": t, "columns": ["tenant_id"], "sql": "tenant_id < 9"} for t in ("docs", "files")}
    d["rules"] += [rule("T1", "docs", {"opaque": "g_docs"}), rule("T2", "files", {"opaque": "g_files"}),
                   {**rule("T3", "admins", {"and": [{"opaque": "g_docs"}, {"opaque": "g_files"}]}), "name": "x"}]
    out, _ = fold(d)
    assert out == d


def test_a_block_several_rules_read_folds():
    """#162: import splits one policy into a rule per role and per command, all reading the table's
    block, and names each table's block apart (`<table>_<policy>`, cut to 63 bytes at a different
    point per table).  The blocks are the same by content, so they become one for each table, and
    each (role, command) folds into one rule."""
    d = base()
    d["opaques"] = {}
    long = "team_access_for_members_or_staff__fixed__using"
    tables = ["memberships", "admins", "docs", "files"]
    for i, t in enumerate(tables):
        name = long if i == 0 else f"{t}_{long}"[:51]
        d["opaques"][name] = {"table": t, "columns": ["tenant_id"], "sql": "is_member(tenant_id)"}
        for role in ("authenticated", "anon"):
            for cmd in ("select", "delete"):
                d["rules"].append({**rule(f"T{i}{role[:2]}{cmd[:2]}", t, {"opaque": name}),
                                   "name": f"team_access_{cmd}_{role}", "role": role, "command": cmd})
    d["roles"].append("anon")
    for cv in d["identity"]["context"].values():
        cv["unset_for"] = ["anon"]
    out, notes = fold(d)
    from mls.spec.fold import _expanded
    # the same rules, blocks compared by content
    assert _expanded(check_spec(Spec.model_validate(out))) == _expanded(check_spec(Spec.model_validate(d)))
    folded = [r for r in out["rules"] if "applies_to" in r]
    assert len(folded) == 4 and all(r["applies_to"] == {"has_column": ["tenant_id", "int"]} for r in folded)
    assert out["opaques"] == {"team_access_for_members_or_staff_fixed_using": {
        "columns": ["tenant_id"], "sql": "is_member(tenant_id)"}}
    assert notes[0].startswith("rule T0ause (policy team_access_select_authenticated) is the same on 4 tables")
    assert fold(out) == (out, [])


def tenant_tables(d: dict, n: int, deviant: int = 0) -> dict:
    """`n` tables with a `team_id` gated by the same opaque helper call under a per-table policy
    name and block name (as import writes them), and `deviant` more with the column and another rule."""
    d["opaques"] = d.get("opaques", {})
    for i in range(n + deviant):
        t = f"t{i:03}"
        d["tables"][t] = {"columns": {"id": {"type": "int", "nullable": False},
                                      "team_id": {"type": "uuid", "nullable": i % 2 == 0}}, "primary_key": ["id"]}
        if i < n:
            d["opaques"][f"{t}_team_read"] = {"table": t, "columns": ["team_id"],
                                              "sql": "allow_if_team_member(team_id)"}
            d["rules"].append({**rule(f"X{i}", t, {"opaque": f"{t}_team_read"}), "name": f"{t}_team_read"})
        else:
            d["rules"].append({**rule(f"X{i}", t, {"lit": True}), "name": f"{t}_open"})
    return d


def test_three_hundred_tables_with_the_same_opaque_policy_are_one_rule():
    d = tenant_tables(base(), 300)
    out, notes = fold(d)
    folded = [r for r in out["rules"] if "applies_to" in r]
    assert [(r["id"], r["name"], r["applies_to"], r["using"]) for r in folded] == [
        ("X0", "{table}_team_read", {"has_column": ["team_id", "uuid"]}, {"opaque": "team_read"})]
    assert out["opaques"] == {"team_read": {"columns": ["team_id"], "sql": "allow_if_team_member(team_id)"}}
    assert notes == ["rule X0 (policy {table}_team_read) is the same on 300 tables and is written once, applying to "
                     "every governed table with column team_id of type uuid, with opaque block team_read for each "
                     "table; it stands for " + ", ".join(f"X{i}" for i in range(300))]
    spec = check_spec(Spec.model_validate(out))
    exp = spec.expansions("X0")
    assert len(exp) == 300 and (exp[7].table, exp[7].name) == ("t007", "t007_team_read")
    assert rules(out) != [] and len(spec.rules) == len(check_spec(Spec.model_validate(d)).rules)


def test_tables_with_the_column_and_another_rule_are_named():
    d = tenant_tables(base(), 4, deviant=2)
    out, notes = fold(d)
    # the two deviant tables share a rule of their own, which folds too
    assert [r["applies_to"] for r in out["rules"] if "applies_to" in r] == [
        {"named": ["t000", "t001", "t002", "t003"]}, {"named": ["t004", "t005"]}]
    assert notes[1] == "rule X0: tables t004, t005 have the column it reads but not this rule; look at them"


def test_a_block_for_each_table_proves_and_renders():
    from mls import terse
    from mls.props.runner import run_all
    from mls.spec.syntax import parse

    out, _ = fold(tenant_tables(base(), 3))
    spec = Spec.model_validate(out)
    text = terse.render(spec)
    assert "opaque team_read on each (team_id) relations () sql $$ allow_if_team_member(team_id) $$" in text
    assert parse(text) == spec
    checked = check_spec(spec)
    assert checked.opaque_tables("team_read") == ["t000", "t001", "t002"]
    assert {r.id: r.verdict for r in run_all(checked)}  # nullable and not-null team_id: one predicate per table
    # a rule on a table without the block's column is refused where it reads it
    out["rules"].append(rule("Y", "docs", {"opaque": "team_read"}))
    try:
        check_spec(Spec.model_validate(out))
        raise AssertionError("refused")
    except Exception as e:
        assert "opaque block 'team_read' reads column 'team_id', which table 'docs' does not have" in str(e)


def test_explain_grouped(tmp_path, capsys):
    d = base()
    d["rules"] += [rule("T1", "docs"), rule("T2", "files")]
    p = tmp_path / "s.json"
    p.write_text(json.dumps(fold(d)[0]))
    assert main(["explain", str(p), "--grouped"]) == 0
    out = capsys.readouterr().out
    assert "- **T1**: applies to every governed table that is docs or files: docs, files\n" \
           "  - on each, as on docs: authenticated may read rows of docs where" in out
    assert "**T1.files**" not in out
    assert main(["explain", str(p)]) == 0
    assert "  - **T1.files**: " in capsys.readouterr().out


def test_explain_grouped_folds_an_unfolded_spec(tmp_path, capsys):
    p = tmp_path / "s.json"
    p.write_text(json.dumps(tenant_tables(base(), 30)))
    assert main(["explain", str(p), "--grouped"]) == 0
    out = capsys.readouterr().out
    assert "- **X0**: applies to every governed table that has column team_id of type uuid: 30 tables, t000, t001, " \
           "t002, t003, t004 and 25 more\n  - on each, as on t000:" in out
    assert "- **team_read** on each of 30 tables, t000, t001, t002, t003, t004 and 25 more: " in out
    assert "t007" not in out
