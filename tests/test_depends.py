"""#169: `mls depends --column C`: per governed table with C, role and command, whether two rows that
differ only in C can be one admitted and the other not (no access / independent / dependent /
opaque, naming the blocks)."""
from __future__ import annotations

import json

from mls.cli import main
from mls.depends import depends, lines
from mls.spec import check_spec
from mls.spec.model import Spec
from tests.conftest import EXAMPLE

INT = {"type": "int", "nullable": False}


def spec_dict() -> dict:
    """tenant_docs plus: `open_docs`, read by every authenticated user (`using true`, what import
    makes of `auth.role() = 'authenticated'`); `gated` and `plain`, read through opaque blocks, the
    one reading tenant_id, the other not."""
    d = json.loads(EXAMPLE.read_text())
    d["properties"] = []
    for t in ("open_docs", "gated", "plain"):
        d["tables"][t] = {"columns": {"id": INT, "tenant_id": INT}, "primary_key": ["id"]}
    d["opaques"] = {"by_tenant": {"table": "gated", "columns": ["tenant_id"], "sql": "is_member(tenant_id)"},
                    "by_id": {"table": "plain", "columns": ["id"], "sql": "is_listed(id)"}}
    for i, (t, using) in enumerate([("open_docs", {"lit": True}), ("gated", {"opaque": "by_tenant"}),
                                    ("plain", {"opaque": "by_id"})]):
        d["rules"].append({"id": f"D{i}", "kind": "policy", "name": f"{t}_read", "table": t, "role": "authenticated",
                           "command": "select", "mode": "permissive", "using": using})
    return d


def test_the_answers():
    spec = check_spec(Spec.model_validate(spec_dict()))
    got = {(a.table, a.command): (a.label, a.blocks) for a in depends(spec, "tenant_id", ["authenticated"])}
    assert got[("open_docs", "select")] == ("independent", [])
    assert got[("docs", "select")] == ("dependent", [])           # member_of(@uid, tenant_id)
    assert got[("memberships", "select")] == ("independent", [])  # its visibility policy keys on the user
    assert got[("gated", "select")] == ("opaque", ["by_tenant"])
    assert got[("plain", "select")] == ("independent", [])        # the block does not read tenant_id
    assert got[("open_docs", "delete")] == ("no access", [])


def test_the_lines_group_tables_and_name_the_blocks(tmp_path, capsys):
    spec = check_spec(Spec.model_validate(spec_dict()))
    out = lines(spec, "tenant_id", depends(spec, "tenant_id", ["authenticated"], ["select"]))
    assert out == [
        "Whether access depends on column tenant_id: 6 tables, memberships, admins, docs, open_docs, gated and 1 more",
        "- memberships, admins, open_docs, plain:", "  - authenticated: independent for select",
        "- docs:", "  - authenticated: dependent for select",
        "- gated:", "  - authenticated: opaque for select (opaque block by_tenant)",
        "opaque blocks these answers rest on: by_tenant"], out
    p = tmp_path / "s.json"
    p.write_text(json.dumps(spec_dict()))
    assert main(["depends", str(p), "--column", "tenant_id", "--command", "select", "--json"]) == 0
    answers = json.loads(capsys.readouterr().out)["answers"]
    assert {"table": "gated", "role": "authenticated", "command": "select", "answer": "opaque",
            "opaque_blocks": ["by_tenant"]} in answers
    assert main(["depends", str(p), "--column", "nowhere"]) == 1
    assert "no governed table has column 'nowhere'" in capsys.readouterr().err
