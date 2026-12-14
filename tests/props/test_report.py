"""#163: the proof report labels each refutation by level (unconditional, conditional, opaque), lists
the unconditional ones first, counts what it leaves out, and groups table assumptions by kind."""
from __future__ import annotations

import json

from mls.cli import main
from mls.props.report import to_json, to_markdown
from mls.props.runner import run_all
from mls.spec import check_spec
from mls.spec.model import Spec
from tests.test_suggest import fixture

N = 8  # tables only an opaque block lets anon into


def spec_dict() -> dict:
    """anon reads every row of docs (`using true`), level-0 rows of files by their data, and the
    rows of N tables through an opaque helper; a strict `no_access anon` is refuted on all of them."""
    d = fixture()
    d["rules"] = [r for r in d["rules"] if r["id"] != "X1"]
    d["rules"].append({"id": "X1", "kind": "policy", "name": "anon_all", "table": "docs", "role": "anon",
                       "command": "select", "mode": "permissive", "using": {"lit": True}})
    d["opaques"] = {"gate": {"columns": ["id"], "sql": "is_member(id)"}}
    d["tables"]["files"] = {"columns": {"id": {"type": "int", "nullable": False},
                                        "level": {"type": "int", "nullable": False}}, "primary_key": ["id"]}
    d["rules"].append({"id": "X2", "kind": "policy", "name": "anon_low", "table": "files", "role": "anon",
                       "command": "select", "mode": "permissive",
                       "using": {"cmp": [{"col": "level"}, "<=", {"const": 0}]}})
    for i in range(N):
        t = f"t{i}"
        d["tables"][t] = {"columns": {"id": {"type": "int", "nullable": False}}, "primary_key": ["id"],
                          "mode": "adopted", "assume": [{"rls": "not_forced"}]}
        d["rules"].append({"id": f"G{i}", "kind": "policy", "name": "gate", "table": t, "role": "anon",
                           "command": "select", "mode": "permissive", "using": {"opaque": "gate"}})
    d["properties"] = [{"id": "S1", "template": "no_access", "roles": ["anon"]}]
    return d


def test_levels_order_and_counts():
    spec = check_spec(Spec.model_validate(spec_dict()))
    [r] = run_all(spec)
    levels = {o.name: o.level for o in r.obligations if o.verdict == "REFUTED"}
    assert sorted(levels.values()).count("opaque") == N
    assert [v for k, v in levels.items() if "docs" in k] == ["unconditional"]
    assert [v for k, v in levels.items() if "files" in k] == ["conditional"]
    md = to_markdown(spec, [r])
    props = md[md.index("## Properties"):]
    assert f"refuted: 1 unconditional, 1 conditional, {N} opaque (opaque: the counterexample needs an opaque " \
           "block to return true, which its SQL may never do)" in props
    refuted = [ln for ln in props.splitlines() if ln.startswith("- REFUTED")]
    assert refuted[0].startswith("- REFUTED (unconditional): select on docs as anon")
    assert refuted[1].startswith("- REFUTED (conditional): select on files as anon")
    assert len(refuted) == 5 and all("(opaque)" in ln for ln in refuted[2:])
    assert f"- and {N - 3} more refuted ({N - 3} opaque; mls prove --all lists them)" in props
    full = to_markdown(spec, [r], every=True)
    assert sum(1 for ln in full.splitlines() if ln.startswith("- REFUTED")) == N + 2
    # the table assumptions are one line, a count and the first five tables; every one with --all
    assert ("- assumed: row level security is not forced on adopted tables `t0`, `t1`, `t2`, `t3`, `t4` and 3 "
            f"more ({N} tables); their owners bypass every policy and are trusted") in md
    assert "`t7`" in full[:full.index("## Properties")]


def test_what_depends_on_each_opaque_helper():
    """#168: before the assumptions, one line per helper the opaque blocks call (the adapter's own
    `auth.uid()` is no helper): its tables, the refutations that need its blocks to return true, and
    the proved properties conditional on them; most refutations first; also in the JSON."""
    d = spec_dict()
    d["tables"]["u"] = {"columns": {"id": {"type": "int", "nullable": False}}, "primary_key": ["id"]}
    d["opaques"]["own"] = {"table": "u", "columns": ["id"], "context": ["uid"], "sql": "owns(id, auth.uid())"}
    d["rules"].append({"id": "O1", "kind": "policy", "name": "own", "table": "u", "role": "anon",
                       "command": "select", "mode": "permissive", "using": {"opaque": "own"}})
    spec = check_spec(Spec.model_validate(d))
    results = run_all(spec)
    md = to_markdown(spec, results)
    head = md[:md.index("## Assumptions")]
    assert "## What depends on opaque blocks" in head
    lines = [ln for ln in head.splitlines() if ln.startswith("- ")]
    assert lines == [f"- helper is_member(), called by opaque blocks on {N} tables, t0, t1, t2, t3, t4 and "
                     f"{N - 5} more: {N} refutations need it to return true",
                     "- helper owns(), called by opaque blocks on u: 1 refutation needs it to return true"], lines
    out = to_json(spec, results)["opaque_costs"]
    assert out[0] == {"helpers": ["is_member"], "blocks": ["gate"], "tables": [f"t{i}" for i in range(N)],
                      "refuted": N, "properties": []}, out


def test_fail_on(tmp_path, capsys):
    p = tmp_path / "s.json"
    p.write_text(json.dumps(spec_dict()))
    assert main(["prove", str(p), "--fail-on", "refuted:unconditional"]) == 2
    assert capsys.readouterr().err.strip() == "1 refutation match --fail-on"
    d = spec_dict()
    d["rules"] = [r for r in d["rules"] if r["id"] not in ("X1", "X2")]  # only the opaque ones are left
    p.write_text(json.dumps(d))
    assert main(["prove", str(p), "--fail-on", "refuted:conditional"]) == 0
    assert main(["prove", str(p), "--fail-on", "refuted"]) == 2
    assert main(["prove", str(p)]) == 2
    out = json.loads((capsys.readouterr(), main(["prove", str(p), "--format", "json"]), capsys.readouterr())[2].out)
    assert {o["level"] for o in out["properties"][0]["obligations"] if o["verdict"] == "REFUTED"} == {"opaque"}


def test_a_block_for_each_table_is_named_where_it_occurs():
    """A block `on each` table is a predicate per table (`opaque.<name>%<table>`); the blocks an
    obligation depends on name it, as they name a block of one table (the report's "conditional on"
    and the opaque level both read them)."""
    d = spec_dict()
    d["rules"] = [r for r in d["rules"] if r["id"] not in ("X1", "X2")]
    [r] = run_all(check_spec(Spec.model_validate(d)))
    refuted = [o for o in r.obligations if o.verdict == "REFUTED"]
    assert len(refuted) == N and all(o.opaque_deps == ["gate"] and o.level == "opaque" for o in refuted)
