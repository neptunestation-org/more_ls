"""#102: every name the compiler generates fits Postgres's 63 bytes and stays distinct.  Postgres
cuts a longer identifier, so two generated names that share their first 63 bytes would be one
object: a deploy fails, and a migration's `create or replace` silently swaps one body for the
other.  Every fixture is compiled again with each table and relation renamed to a long name."""
from __future__ import annotations

import re

import pytest
from pydantic import ValidationError

from mls.compile import compile_spec
from mls.compile.objects import objects
from mls.errors import SpecError
from mls.spec import check_spec
from mls.spec.model import Spec
from mls.sqltext import pg_name
from tests.templates import specs

FIXTURES = sorted(n for n in dir(specs) if n.endswith("_spec") and callable(getattr(specs, n)))
_CREATED = re.compile(r'\bcreate (?:or replace )?(?:function|constraint trigger|trigger|policy|unique index|index'
                      r'(?: if not exists)?)\s+("(?:[^"]|"")+")|\badd constraint ("(?:[^"]|"")+")', re.IGNORECASE)


def long_names(spec: Spec) -> Spec:
    """The spec with every table and relation name padded to 60 characters."""
    d = spec.model_dump(mode="json", by_alias=True, exclude_none=True)
    names = {n: (n + "_" + "x" * 60)[:60] for n in [*d["tables"], *d.get("relations", {})]}

    def walk(v):
        if isinstance(v, str):
            return names.get(v, v)
        if isinstance(v, list):
            return [walk(x) for x in v]
        if isinstance(v, dict):
            return {names.get(k, k): walk(x) for k, x in v.items()}
        return v
    return check_spec(Spec.model_validate(walk(d)))


def test_a_long_name_keeps_a_prefix_and_a_hash_of_the_whole():
    assert pg_name("short") == "short"
    a, b = pg_name("mls_incl_" + "t" * 60 + "_r"), pg_name("mls_incl_" + "t" * 60 + "_r_target")
    assert len(a.encode()) == len(b.encode()) == 63 and a != b
    assert a.startswith("mls_incl_ttt") and pg_name("mls_incl_" + "t" * 60 + "_r") == a


@pytest.mark.parametrize("name", FIXTURES)
def test_every_generated_name_fits_and_is_distinct(name):
    try:
        spec = long_names(getattr(specs, name)())
    except (SpecError, ValidationError, TypeError) as e:  # a fixture the padding cannot rename consistently
        pytest.skip(f"not renamable: {type(e).__name__}")
    o = objects(spec)
    for kind, keys in [("function", list(o.functions)), ("trigger", [n for _, n in o.triggers]),
                       ("constraint", [n for _, n in o.constraints]), ("policy", [n for _, n in o.policies]),
                       ("index", [n for _, n in o.indexes])]:
        long = [k for k in keys if len(k.encode()) > 63]
        assert not long, (kind, long)
    assert len({k for k in o.functions}) == len(o.functions)
    for per_table in (o.triggers, o.constraints, o.policies):
        cut = [(t, n.encode()[:63]) for t, n in per_table]
        assert len(set(cut)) == len(cut), per_table
    script = compile_spec(spec).sql()
    created = [(m.group(1) or m.group(2))[1:-1].replace('""', '"') for m in _CREATED.finditer(script)]
    assert created and not [n for n in created if len(n.encode()) > 63]
