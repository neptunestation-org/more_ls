"""`mls suggest` (#157): starter properties for a spec, each checked with it; the visitor's
`no_access` and `least_privilege` hold today, and a suggested `tenant_isolation` the spec breaks is
refuted with a counterexample."""
from __future__ import annotations

import json

from mls.cli import main
from mls.props.runner import run_all
from mls.spec import check_spec, load_spec
from mls.spec.model import Spec
from mls.suggest import suggest
from tests.conftest import EXAMPLE


def fixture() -> dict:
    """The example without properties, plus a visitor role that reads level-0 docs."""
    d = json.loads(EXAMPLE.read_text())
    d["roles"].append("anon")
    for cv in d["identity"]["context"].values():
        cv["unset_for"] = ["anon"]
    d["rules"].append({"id": "X1", "kind": "policy", "name": "anon_read", "table": "docs", "role": "anon",
                       "command": "select", "mode": "permissive",
                       "using": {"cmp": [{"col": "level"}, "<=", {"const": 0}]}})
    d["properties"] = []
    return d


def run(d: dict) -> tuple[Spec, list[dict], list[str]]:
    spec = check_spec(Spec.model_validate(d))
    props, notes = suggest(spec, d)
    return check_spec(Spec.model_validate({**d, "properties": props})), props, notes


def test_the_suggestions_and_their_verdicts():
    spec, props, notes = run(fixture())
    assert notes == []
    assert [(p["id"], p["template"]) for p in props] == [
        ("S1", "no_access"), ("S2", "least_privilege"), ("S3", "tenant_isolation")]
    assert props[0]["roles"] == ["anon"] and props[0]["except"] == {"docs": ["select"]}
    assert props[1]["allowed"]["anon"] == {"docs": ["select"]}
    assert props[2] | {"description": None} == {
        "id": "S3", "template": "tenant_isolation", "table": "docs", "column": "tenant_id", "relation": "member_of",
        "key": {"ctx": "uid"}, "commands": ["select"], "description": None}
    v = {r.id: r.verdict for r in run_all(spec)}
    # today's reach holds; the visitor reads level-0 docs of every tenant, so isolation is refuted
    assert v == {"S1": "PROVED", "S2": "PROVED", "S3": "REFUTED"}, v


def test_a_widened_access_refutes_the_baseline():
    d = fixture()
    _, props, _ = run(d)
    d["properties"] = props
    d["rules"].append({"id": "X2", "kind": "policy", "name": "anon_members", "table": "memberships",
                       "role": "anon", "command": "select", "mode": "permissive", "using": {"lit": True}})
    v = {r.id: r.verdict for r in run_all(check_spec(Spec.model_validate(d)))}
    assert v["S1"] == "REFUTED" and v["S2"] == "REFUTED"


def test_nothing_is_suggested_twice():
    d = fixture()
    _, props, _ = run(d)
    d["properties"] = props
    _, again, _ = run(d)
    assert again == []
    # a spec that has a least_privilege and no role without a context value gets only the rest
    d = fixture()
    d["properties"] = [{"id": "L", "template": "least_privilege", "allowed": {}}]
    d["identity"]["context"]["uid"].update(unset_for=[], optional_for=["anon"])  # anon may have @uid: no visitor role
    _, props, notes = run(d)
    assert [p["template"] for p in props] == ["tenant_isolation"] and notes == []


def test_cli(tmp_path, capsys):
    p = tmp_path / "s.json"
    p.write_text(json.dumps(fixture()))
    assert main(["suggest", str(p)]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0] == "S1 no_access anon except docs[select] description 'anon reaches no table beyond what it " \
                     "reaches today'"
    assert out[2].startswith("S3 tenant_isolation docs: tenant_id in member_of(@uid) for select")
    q = tmp_path / "s.mls"
    assert main(["suggest", str(p), "--out", str(q)]) == 0
    assert [x.id for x in load_spec(q).properties] == ["S1", "S2", "S3"]
    assert main(["prove", str(q)]) == 2
    report = capsys.readouterr().out
    assert "### S3 (tenant_isolation): REFUTED" in report and "counterexample:" in report
