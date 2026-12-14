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
