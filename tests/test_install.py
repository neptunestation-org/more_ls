"""The install instructions name one release tag, the package's own version, and the CLI tells a
user which extra a command is missing."""
from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

from mls import __version__
from mls.cli import main

ROOT = Path(__file__).resolve().parent.parent
DOCS = [ROOT / "README.md", ROOT / "docs" / "GUIDE.md", ROOT / "index.html"]
TAG = re.compile(r"more_ls(?:@|/)(v[0-9][^/'\s]*)")


def test_every_install_line_names_the_current_release():
    tags = {(p.name, t) for p in DOCS for t in TAG.findall(p.read_text())}
    assert {p for p, _ in tags} == {p.name for p in DOCS}, "each document shows an install line"
    assert {t for _, t in tags} == {f"v{__version__}-alpha"}, (
        f"install lines name {sorted(tags)}; the package is {__version__}: "
        "update the tag in README, GUIDE §2 and §14, and index.html with the release")


def test_version(capsys):
    with pytest.raises(SystemExit) as e:
        main(["--version"])
    assert e.value.code == 0
    assert capsys.readouterr().out.strip() == f"mls {__version__}"


@pytest.mark.parametrize("module,argv,extra", [
    ("testcontainers", ["test", "examples/team_notes.mls", "--versions", "17"], "docker"),
    ("anthropic", ["generate", "-", "--skeleton", "examples/team_notes.mls"], "llm"),
])
def test_a_missing_extra_is_named(monkeypatch, capsys, module, argv, extra):
    monkeypatch.chdir(ROOT)
    for name in [m for m in sys.modules if m == module or m.startswith(module + ".")]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setitem(sys.modules, module, None)  # import raises ModuleNotFoundError
    monkeypatch.delenv("MLS_LLM_SCRIPT", raising=False)
    monkeypatch.setattr("sys.stdin", __import__("io").StringIO("members read their notes\n"))
    assert main(argv) == 1
    err = capsys.readouterr().err
    assert f"'{module}', which is not installed" in err
    assert f"'mls[{extra}] @ git+" in err and f"uv sync --extra {extra}" in err
