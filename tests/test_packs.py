"""The built-in content packs (#171): what each adds to the engine's neutral output."""
from __future__ import annotations

import json
import re

from mls.cli import main
from tests.conftest import ROOT

NOTES = (ROOT / "examples" / "team_notes.mls").read_text()


def tenant_spec(tmp_path, open_signup: bool = True):
    """team_notes with a select policy that admits every row to authenticated (what Supabase's
    `auth.role() = 'authenticated'` amounts to), its own tenant property left out."""
    text = NOTES.replace("rules {\n", "rules {\n  R9 policy everyone_reads on notes: authenticated select permissive "
                                      "using true\n", 1)
    text = re.sub(r"\n  P1 tenant_isolation[^\n]*", "", text)
    if open_signup:
        text = re.sub(r"(identity [^\n]*\})", r"\1 open authenticated", text, count=1)
    p = tmp_path / "notes.mls"
    p.write_text(text)
    return str(p)


TENANT = ["--pack", "tenant_isolation", "--param", "tenant_column=team_id", "--param", "membership=member_of"]


def test_the_tenant_pack_refutes_a_table_open_to_every_user_and_ranks_it_first(tmp_path, capsys):
    spec = tenant_spec(tmp_path)
    assert main(["prove", spec, *TENANT]) == 2
    out = capsys.readouterr().out
    heads = [ln.split(" —")[0] for ln in out.splitlines() if ln.startswith("### ")]
    assert heads[0] == "### TENANT.notes (tenant_isolation): REFUTED", heads
    block = out.split("### TENANT.notes")[1].split("\n### ")[0]
    assert "> default+tenant_isolation: how to read it: the counterexample is a user, a row of a tenant" in block
    assert "scope the admitting policy by the membership (team_id in member_of(@uid))" in block
    assert ("> default+tenant_isolation: anyone can obtain a session as authenticated (the spec states an open "
            "sign-up), so any visitor can do this") in block
    assert "REFUTED (unconditional): select as authenticated" in block or "REFUTED: select as authenticated" in block
    assert "member_of" in block.split("counterexample:")[1]  # the user's memberships, none for the row's team
    assert main(["prove", spec, *TENANT, "--format", "json"]) == 2
    j = json.loads(capsys.readouterr().out)
    first = j["properties"][0]
    assert first["id"] == "TENANT.notes" and len(first["annotations"]) == 2
    assert any(o.get("role") == "authenticated" for o in first["obligations"] if o["verdict"] == "REFUTED")


def test_without_an_open_signup_the_pack_does_not_say_so(tmp_path, capsys):
    assert main(["prove", tenant_spec(tmp_path, open_signup=False), *TENANT]) == 2
    out = capsys.readouterr().out
    assert "how to read it" in out and "open sign-up" not in out


def test_without_the_pack_only_the_neutral_facts(tmp_path, capsys):
    spec = tenant_spec(tmp_path)
    assert main(["prove", spec, "--pack", "none"]) == 0  # the spec's own property only
    out = capsys.readouterr().out
    assert "TENANT" not in out and "> " not in out
    assert main(["depends", spec, "--column", "team_id", "--role", "authenticated", "--command", "select"]) == 0
    out = capsys.readouterr().out
    assert "- members, notes, admins:\n  - authenticated: independent for select" in out, out


# ----------------------------------------------------------------------------- functions through an API (#173)
def api_paths():
    """What `catalog.bypass_paths` gives for two definer functions anon and authenticated can call:
    one that picks docs by a parameter, one that picks them by the session's user."""
    common = {"kind": "function", "roles": ["authenticated", "anon"], "outside": [], "grantees": ["public"],
              "public": True, "writes": False, "language": "sql"}
    return {"docs": [
        {**common, "path": "function docs_of(uuid)", "params": ["p_user_id"],
         "body": "select d.* from docs d where d.owner_id = p_user_id"},
        {**common, "path": "function my_docs()", "params": [],
         "body": "select d.* from docs d where d.owner_id = auth.uid()"}]}


def api_spec():
    from mls.spec import check_spec
    from mls.spec.model import Spec
    from tests.conftest import EXAMPLE

    d = json.loads(EXAMPLE.read_text())
    d["identity"] = {"adapter": "supabase", "context": {
        n: {**cv, "source": "auth.uid", "unset_for": ["anon"]} if n == "uid" else {**cv, "unset_for": ["anon"]}
        for n, cv in d["identity"]["context"].items()}}
    d["roles"].append("anon")
    return check_spec(Spec.model_validate(d))


def test_the_api_pack_names_a_caller_supplied_identity():
    from mls.packs import NONE, load
    from mls.props.lint import KINDS, annotate, bypass_findings, derive, ranked

    spec = api_spec()
    engine = bypass_findings(spec, api_paths())
    pack = load(["api_functions"], KINDS)
    out = ranked(annotate(engine + derive(engine, pack), pack), pack)
    first = out[0]
    assert (first.kind, first.level, first.source) == ("caller-supplied identity", "unconditional", "api_functions")
    assert str(first) == (
        "caller-supplied identity: docs_of(uuid) picks the rows of docs by what its caller passes (owner_id = "
        "parameter p_user_id) and reads no session value, and anon, whose sessions have no user, can call it: "
        "anyone can pass any user's or tenant's id and get their rows; a suggestion: compare the parameter with "
        "the session's user (in Supabase, auth.uid()) instead of trusting it, or revoke execute on function "
        "docs_of(uuid) from the roles that should not call it")
    assert [f.kind for f in out].count("caller-supplied identity") == 1  # my_docs() reads @uid
    assert first.to_dict()["source"] == "pack api_functions"
    # without the pack: the engine's fact that the filter reads the parameter, nothing more
    bare = ranked(annotate(engine + derive(engine, NONE), NONE), NONE)
    assert {f.kind for f in bare} == {"bypass"}
    fact = next(str(f) for f in bare if "docs_of" in str(f))
    assert "docs_of(uuid) filters docs by owner_id = parameter p_user_id; it reads no session value" in fact
    assert "suggestion" not in fact and "anyone can" not in fact


def test_the_api_pack_names_a_writer_callers_without_a_user_can_run():
    from mls.packs import load
    from mls.props.lint import KINDS, annotate, bypass_findings, derive

    paths = api_paths()
    paths["docs"][1] = {**paths["docs"][1], "path": "function purge()", "writes": True,
                        "body": "delete from docs where archived"}
    engine = bypass_findings(api_spec(), paths)
    pack = load(["api_functions"], KINDS)
    writers = [f for f in annotate(derive(engine, pack), pack) if f.kind == "callable writer"]
    assert [f.message.split(" as its owner")[0] for f in writers] == ["purge() inserts into, updates or deletes from docs"]
    assert writers[0].notes[0][1].startswith("a suggestion: revoke execute on function purge() from anon")
