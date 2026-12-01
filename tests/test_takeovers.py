"""A cheap regression over the drawn takeovers (TAKEOVERS, "Language closure"): each spec in
`tests/takeovers/` is the hand-written spec a takeover arrived at, one per project, its source in
`draws.json`.  Every one must still check, compile and round-trip through the terse syntax, so a
change to the language or the compiler that breaks a real schema fails here, without Docker.

These draws shaped the language, so they are no evidence that it is closed; the closure is measured
only on new draws."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from mls import terse
from mls.compile.plan import compile_spec
from mls.spec import load_checked
from mls.spec.syntax import parse

CORPUS = Path(__file__).parent / "takeovers"
INDEX = json.loads((CORPUS / "draws.json").read_text())


def test_every_spec_is_indexed():
    assert sorted(INDEX) == sorted(p.name for p in CORPUS.glob("*.mls"))


@pytest.mark.parametrize("name", sorted(INDEX))
def test_a_takeover_still_checks_compiles_and_round_trips(name):
    spec = load_checked(CORPUS / name)
    assert compile_spec(spec).sql()
    assert parse(terse.render(spec)) == spec
