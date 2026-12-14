"""#165: on a spec of many tables, `explain` (grouped or not) and the default proof report keep their
lines short and the properties near the top; `--all` lists everything; a missing spec is one line."""
from __future__ import annotations

import json

from mls.cli import main
from tests.test_suggest import fixture

N = 120


def spec_dict() -> dict:
    d = fixture()
    d["roles"].append("service_role")
    d["opaques"] = {"gate": {"columns": ["team_id"], "sql": "is_member(team_id)"}}
    tables = [f"some_long_table_name_{i:03}" for i in range(N)]
    for i, t in enumerate(tables):
        d["tables"][t] = {"columns": {"id": {"type": "int", "nullable": False},
                                      "team_id": {"type": "int", "nullable": False}},
                          "primary_key": ["id"], "mode": "adopted",
                          "assume": [{"rls": "not_forced"}, {"bypassrls": "service_role"},
                                     {"inlined": f"function public.helper_{i:03}(int) md5 {i:032x}"}]}
    d["rules"].append({"id": "G", "kind": "policy", "name": "{table}_team_read", "applies_to": {"named": tables},
                       "role": "anon", "command": "select", "mode": "permissive", "using": {"opaque": "gate"}})
    d["properties"] = [{"id": "S1", "template": "no_access", "roles": ["anon"]}]
    return d


def run(capsys, *argv) -> tuple[int, list[str]]:
    code = main(list(argv))
    return code, capsys.readouterr().out.splitlines()


def test_lines_stay_short(tmp_path, capsys):
    p = tmp_path / "s.json"
    p.write_text(json.dumps(spec_dict()))
    for argv in (["explain", str(p)], ["explain", str(p), "--grouped"]):
        _, out = run(capsys, *argv)
        assert max(map(len, out)) < 600, max(out, key=len)[:300]
        assert any("applies to the tables it names: 120 tables, some_long_table_name_000," in ln for ln in out)
        assert any("assumed: 115 more functions read as the bodies they had when imported (on 120 tables in "
                   "all; --all lists them)" in ln for ln in out)
    _, out = run(capsys, "explain", str(p), "--grouped", "--all")
    assert sum(ln.count("some_long_table_name_119") for ln in out) >= 3  # selector, adopted, assumptions
    code, out = run(capsys, "prove", str(p))
    assert code == 2
    assert max(map(len, out)) < 600, max(out, key=len)[:300]
    first = next(i for i, ln in enumerate(out) if ln.startswith("### "))
    assert first < 50, out[:first]
    assert "## Opaque blocks relied on" in out and out.index("## Opaque blocks relied on") > first
    assert "- opaque blocks relied on: gate (their SQL follows the properties)" in out
    _, full = run(capsys, "prove", str(p), "--all")
    assert sum("helper_119" in ln for ln in full) == 1


def test_a_missing_spec_is_one_line(tmp_path, capsys):
    for cmd in ("lint", "explain", "prove", "check"):
        assert main([cmd, str(tmp_path / "nonexistent.mls")]) == 1
        err = capsys.readouterr().err
        assert err == f"mls: {tmp_path / 'nonexistent.mls'}: no such file\n", err


def test_baseline_lists_are_grouped_and_capped(tmp_path, capsys):
    """#166: the baselines `--suggest-properties` writes list tables per command set, capped."""
    tables = [f"some_long_table_name_{i:03}" for i in range(N)]
    d = spec_dict()
    d["properties"] = [
        {"id": "S1", "template": "no_access", "roles": ["anon"], "baseline": True,
         "except": {**{t: ["select"] for t in tables}, "docs": ["select", "insert", "update", "delete"]}},
        {"id": "S2", "template": "least_privilege", "baseline": True, "allowed": {
            "anon": {**{t: ["select"] for t in tables}, "docs": []},
            "authenticated": {t: ["select", "insert", "update", "delete"] for t in [*tables, "docs"]}}}]
    p = tmp_path / "s.json"
    p.write_text(json.dumps(d))
    _, out = run(capsys, "explain", str(p), "--grouped")
    assert max(map(len, out)) < 600, max(out, key=len)[:300]
    first = ", ".join(tables[:5])
    assert ("- **S1**: (Baseline, recorded from today's rules.) anon can reach no row of any table, except: read "
            f"120 tables, {first} and 115 more; anything on docs.") in out
    i = out.index("- **S2**: (Baseline, recorded from today's rules.) No role gets more than declared:")
    assert out[i + 1:i + 3] == [
        f"  - anon: read on 120 tables ({first} and 115 more); no access to docs",
        f"  - authenticated: read, insert, update, delete on 121 tables ({first} and 116 more)"]
    _, full = run(capsys, "explain", str(p), "--all")
    i = next(j for j, ln in enumerate(full) if ln.startswith("- **S2**"))
    assert [ln.count("some_long_table_name_119") for ln in full[i + 1:i + 3]] == [1, 1]  # one line per role
