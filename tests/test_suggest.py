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
    # each exception the baseline makes is a to-do line
    assert notes == ["S1 excepts anon on docs (select): it reaches rows by their own data through X1; tighten the "
                     "rules, or keep the exception if it is meant"]
    assert [(p["id"], p["template"]) for p in props] == [
        ("S1", "no_access"), ("S2", "least_privilege"), ("S3", "tenant_isolation")]
    assert props[0]["roles"] == ["anon"] and props[0]["except"] == {"docs": ["select"]}
    assert props[0]["baseline"] and props[1]["baseline"] and "baseline" not in props[2]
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
    _, again, notes = run(d)
    assert again == []
    # each suggestion the spec already makes says so (#164)
    assert notes == ["no no_access suggested for anon: S1 already states it (a baseline with exceptions; --strict "
                     "writes the strict form in its place)",
                     "no least_privilege suggested: S2 already states it",
                     "no tenant_isolation suggested for docs: the spec has one for it"]
    # a spec that has a least_privilege and no role without a context value gets only the rest
    d = fixture()
    d["properties"] = [{"id": "L", "template": "least_privilege", "allowed": {}}]
    d["identity"]["context"]["uid"].update(unset_for=[], optional_for=["anon"])  # anon may have @uid: no visitor role
    _, props, notes = run(d)
    assert [p["template"] for p in props] == ["tenant_isolation"]
    assert notes == ["no least_privilege suggested: L already states it"]


def test_cli(tmp_path, capsys):
    p = tmp_path / "s.json"
    p.write_text(json.dumps(fixture()))
    assert main(["suggest", str(p)]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0] == "S1 no_access anon except docs[select] baseline description 'anon reaches no table beyond " \
                     "what it reaches today'"
    assert out[2].startswith("S3 tenant_isolation docs: tenant_id in member_of(@uid) for select")
    q = tmp_path / "s.mls"
    assert main(["suggest", str(p), "--out", str(q)]) == 0
    assert [x.id for x in load_spec(q).properties] == ["S1", "S2", "S3"]
    assert main(["prove", str(q)]) == 2
    report = capsys.readouterr().out
    assert "### S3 (tenant_isolation): REFUTED" in report and "counterexample:" in report
    assert "### S1 (no_access, baseline): PROVED" in report
    assert "**2 proved (2 of them baselines, true of the rules they were recorded from), 1 refuted" in report


def test_status_does_not_count_a_baseline_as_proved():
    from mls.status import table_statuses

    spec, props, _ = run(fixture())
    spec = check_spec(Spec.model_validate({**fixture(), "properties": props[:2]}))
    st = {s.table: s for s in table_statuses(spec, run_all(spec))}
    assert st["docs"].status == "baseline"
    assert st["docs"].detail == "only baseline properties: S1, S2; anon excepted: it reaches this table today"
    assert st["memberships"].status == "baseline" and "excepted" not in st["memberships"].detail
    # a property the user wrote proves the table
    d = fixture()
    d["properties"] = props[:2] + [{"id": "P", "template": "tenant_isolation", "table": "memberships",
                                    "column": "tenant_id", "relation": "member_of", "key": {"ctx": "uid"},
                                    "commands": ["select"]}]
    spec = check_spec(Spec.model_validate(d))
    st = {s.table: s for s in table_statuses(spec, run_all(spec))}
    assert st["memberships"].status in ("proved", "refuted")


def test_strict_no_access_is_refuted_where_the_role_reaches():
    d = fixture()
    spec = check_spec(Spec.model_validate(d))
    props, notes = suggest(spec, d, strict=True)
    assert props[0] == {"id": "S1", "template": "no_access", "roles": ["anon"],
                        "description": "anon reaches no row of any table"} and notes == []
    spec = check_spec(Spec.model_validate({**d, "properties": props}))
    assert {r.id: r.verdict for r in run_all(spec)}["S1"] == "REFUTED"


def test_strict_replaces_a_baseline(tmp_path, capsys):
    """#164: on a spec that has the baselines, --strict writes the strict no_access under the baseline's id."""
    d = fixture()
    _, props, _ = run(d)
    d["properties"] = props
    spec = check_spec(Spec.model_validate(d))
    strict, notes = suggest(spec, d, strict=True)
    assert strict == [{"id": "S1", "template": "no_access", "roles": ["anon"],
                       "description": "anon reaches no row of any table"}]
    assert notes[0] == "S1 (baseline no_access anon, with exceptions) replaced by the strict form"
    p, q = tmp_path / "s.json", tmp_path / "s.mls"
    p.write_text(json.dumps(d))
    assert main(["suggest", "--strict", str(p), "--out", str(q)]) == 0
    assert capsys.readouterr().err.splitlines()[-1] == f"{q}: 0 suggested properties appended, 1 replaced (S1)"
    out = load_spec(q).properties
    assert [x.id for x in out] == ["S1", "S2", "S3"] and not out[0].except_ and not out[0].baseline
    # once strict, nothing more
    d["properties"] = json.loads(json.dumps([x.model_dump(mode="json", by_alias=True, exclude_none=True)
                                             for x in out]))
    assert suggest(check_spec(Spec.model_validate(d)), d, strict=True)[0] == []


# ----------------------------------------------------------------------------- content packs (#171)
PACK = """
name = "tenancy"
goals = "A user reaches only rows of the tenants a membership gives them."
extends = "default"

[params]
tenant_column = "the column that partitions rows among tenants"
membership = "the relation from a user to the tenants they belong to"

[[properties]]
text = "TI tenant_isolation applies_to has_column({tenant_column}): {tenant_column} in {membership}(@uid) for select"

[ranking]
properties = ["tenant_isolation"]
"""


def test_a_pack_adds_a_property_template_to_prove_and_ranks_it(tmp_path, capsys):
    """A user's pack, no code change: its template, filled by --param, is proved with the spec's own
    properties, and its refuted expansion is listed first; the JSON names what the pack added."""
    from tests.conftest import ROOT

    pack = tmp_path / "tenancy.toml"
    pack.write_text(PACK)
    spec = str(ROOT / "examples" / "team_notes.mls")
    args = ["prove", spec, "--pack", str(pack), "--param", "tenant_column=team_id", "--param", "membership=admin_of"]
    assert main(args) == 2
    out = capsys.readouterr().out
    assert "Properties TI.members, TI.notes, TI.admins come from content pack default+tenancy, not from the spec." in out
    heads = [ln.split(" —")[0] for ln in out.splitlines() if ln.startswith("### ")]
    assert heads == ["### TI.members (tenant_isolation): REFUTED", "### TI.notes (tenant_isolation): REFUTED",
                     "### P1 (tenant_isolation): PROVED", "### P2 (must_allow): PROVED",
                     "### TI.admins (tenant_isolation): PROVED"], heads
    assert main([*args, "--format", "json"]) == 2
    j = json.loads(capsys.readouterr().out)
    assert j["pack_properties"] == ["TI.members", "TI.notes", "TI.admins"] and j["properties"][0]["id"] == "TI.members"
    assert main(["prove", spec]) == 0  # without the pack: the spec's own properties, all proved
    capsys.readouterr()
    assert main(["prove", spec, "--pack", str(pack)]) == 1
    err = capsys.readouterr().err
    assert "needs --param tenant_column=<the column that partitions rows among tenants>" in err, err
    assert main([*args[:-2], "--param", "membership=admin_of; drop"]) == 1
    assert "a value is a name" in capsys.readouterr().err


def test_suggest_proposes_what_the_pack_chooses(tmp_path, capsys):
    """`--pack none` proposes nothing; a pack's template is proposed after the default's choices."""
    spec = check_spec(Spec.model_validate(fixture()))
    raw = fixture()
    from mls.packs import NONE, load
    from mls.props.lint import KINDS

    props, notes = suggest(spec, raw, pack=NONE)
    assert props == [] and notes == ["pack none proposes no properties"]
    pack = tmp_path / "tenancy.toml"
    pack.write_text(PACK)
    props, _ = suggest(spec, raw, pack=load([str(pack)], KINDS),
                       params={"tenant_column": "tenant_id", "membership": "member_of"})
    assert [p["template"] for p in props][-1] == "tenant_isolation" and props[-1]["id"] == "TI"
    assert props[-1]["applies_to"] == {"has_column": ["tenant_id"]}
    default, _ = suggest(spec, raw)
    assert [p["template"] for p in props[:-1]] == [p["template"] for p in default]
