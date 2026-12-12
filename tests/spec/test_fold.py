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
    d["opaques"] = {f"g_{t}": {"table": t, "columns": ["tenant_id"], "sql": "tenant_id < 9"} for t in ("docs", "files")}
    d["rules"] += [rule("T1", "docs", {"opaque": "g_docs"}), rule("T2", "files", {"opaque": "g_files"})]
    out, notes = fold(d)
    assert out == d
    assert notes == ["2 rules are the same on several tables but read opaque blocks, each declared for one "
                     "table, so they are not folded; once import reads the helper they call inline, they fold"]
    d = base()
    d["rules"] += [rule("T1", "docs"), rule("T2", "files")]
    d["properties"].append({"id": "PI", "template": "invariant_preserved", "invariants": [{"rule": "T1"}]})
    assert fold(d)[0]["rules"] == d["rules"]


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
