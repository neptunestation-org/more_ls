"""`mls roles` (#151): what each role reaches, read off the rules; the output pinned."""
from __future__ import annotations

import json

from mls.cli import main
from mls.roles import role_reach, table_lines
from mls.spec import check_spec
from mls.spec.model import Spec
from tests.conftest import EXAMPLE

OWNER = {"cmp": [{"col": "owner_id"}, "=", {"ctx": "uid"}]}


def policy(id, table, role, command, using, mode="permissive", check=None):
    r = {"id": id, "kind": "policy", "name": f"p_{id.lower()}", "table": table, "role": role, "command": command,
         "mode": mode, "using": using}
    if check is not None:
        r["check"] = check
    return r


def fixture() -> dict:
    """The example plus a visitor role: it reads every row of `docs` (but the example's
    restrictive policies apply to authenticated only), inserts `docs` by an opaque gate and reads
    nothing else; `docs` is adopted and assumes the role `worker` has BYPASSRLS."""
    d = json.loads(EXAMPLE.read_text())
    d["roles"] += ["anon", "worker"]
    for cv in d["identity"]["context"].values():
        cv["unset_for"] = ["anon"]
    d["opaques"] = {"gate": {"table": "docs", "columns": ["level"], "sql": "level < 1"}}
    d["rules"] += [policy("V1", "docs", "anon", "select", {"lit": True}),
                   policy("V2", "docs", "anon", "insert", None, check={"opaque": "gate"}),
                   policy("V3", "docs", "anon", "delete", {"lit": False})]
    d["rules"][-2].pop("using")
    d["tables"]["docs"].update(mode="adopted", assume=[{"bypassrls": "worker"}])
    return d


def spec() -> Spec:
    return check_spec(Spec.model_validate(fixture()))


def test_one_line_per_role():
    s = spec()
    assert [r.line(s) for r in role_reach(s)] == [
        "authenticated: reads 3 tables, writes 1 table",
        "anon: reads 1 table, writes 1 table; every row of 1 table; its sessions never have any of @uid, @clearance",
        "worker: bypasses row level security on 1 table (assumed, trusted)",
    ]


def test_a_role_table_by_table():
    anon = next(r for r in role_reach(spec()) if r.role == "anon")
    # the `false` delete policy admits nothing; the insert is only through the opaque block
    assert table_lines(anon) == ["docs: select every row, insert through opaque block gate"]
    assert anon.opaque_only() == [] and anon.every_row() == ["docs"]
    d = fixture()
    d["rules"] = [r for r in d["rules"] if r["id"] != "V1"]
    anon = next(r for r in role_reach(check_spec(Spec.model_validate(d))) if r.role == "anon")
    assert anon.opaque_only() == ["docs"]
    auth = next(r for r in role_reach(spec()) if r.role == "authenticated")
    assert all(a.how == "some rows" for cmds in auth.tables.values() for a in cmds.values())


def test_cli(tmp_path, capsys):
    p = tmp_path / "s.json"
    p.write_text(json.dumps(fixture()))
    assert main(["roles", str(p)]) == 0
    assert capsys.readouterr().out.splitlines()[2] == "worker: bypasses row level security on 1 table (assumed, trusted)"
    assert main(["roles", str(p), "--role", "anon"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "docs: select every row, insert through opaque block gate",
        "anon: reads 1 table, writes 1 table; every row of 1 table; its sessions never have any of @uid, @clearance"]
    assert main(["roles", str(p), "--role", "anon", "--json"]) == 0
    j = json.loads(capsys.readouterr().out)["roles"][0]
    assert j["tables"]["docs"]["insert"] == {"how": "opaque", "policies": ["V2"], "opaques": ["gate"]}
    assert j["contextless"] is True and j["reads"] == ["docs"]
    assert main(["roles", str(p), "--role", "nobody"]) == 1
    assert "fix: name one of authenticated, anon, worker" in capsys.readouterr().err
