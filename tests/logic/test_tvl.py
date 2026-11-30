"""The SMT encoding and the concrete evaluator agree on three-valued semantics."""
from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from mls.logic.term import (
    FALSE, Add, And, App, BoolVal, Eq, Forall, Iff, Implies, IntVal, Le, Lt, Not, Or, Sort, Term, Var,
)
from mls.logic.tvl import Encoder
from mls.pg.model import Database, eval_pred
from mls.spec.model import Spec

SPEC = Spec.model_validate({
    "mls_version": "0.1",
    "identity": {"adapter": "supabase", "context": {"uid": {"source": "auth.uid", "type": "uuid"},
                                                    "clr": {"source": "jwt.claims.clr", "type": "int"}}},
    "roles": ["app"],
    "tables": {"t": {"columns": {"a": {"type": "int", "nullable": True}, "b": {"type": "int", "nullable": True},
                                 "g": {"type": "int", "nullable": False}, "u": {"type": "uuid", "nullable": True},
                                 "ts": {"type": "timestamp", "nullable": True}}},
               "m": {"columns": {"k": {"type": "uuid", "nullable": False}, "v": {"type": "int", "nullable": False}},
                     "primary_key": ["k", "v"]}},
    "relations": {"rel": {"table": "m", "key": "k", "value": "v"}},
})


# SPEC with a text column, for the length terms (#112); SPEC itself is the Lean vectors' schema
TSPEC = SPEC.model_copy(deep=True)
TSPEC.tables["t"].columns["s"] = TSPEC.tables["t"].columns["a"].model_copy(update={"type": "text"})


def evaluate(t: Term, env: dict, rels: dict):
    ev = lambda x: evaluate(x, env, rels)  # noqa: E731
    if isinstance(t, Var):
        return env[t.name]
    if isinstance(t, (IntVal, BoolVal)):
        return t.value
    if isinstance(t, App):
        return rels[t.fn.name](*[ev(a) for a in t.args])
    if isinstance(t, Not):
        return not ev(t.arg)
    if isinstance(t, And):
        return all(ev(a) for a in t.args)
    if isinstance(t, Or):
        return any(ev(a) for a in t.args)
    if isinstance(t, Implies):
        return (not ev(t.a)) or ev(t.b)
    if isinstance(t, (Iff, Eq)):
        return ev(t.a) == ev(t.b)
    if isinstance(t, Lt):
        return ev(t.a) < ev(t.b)
    if isinstance(t, Le):
        return ev(t.a) <= ev(t.b)
    if isinstance(t, Add):
        return ev(t.a) + ev(t.b)
    raise TypeError(t)


int_term = st.one_of(st.just({"col": "a"}), st.just({"col": "b"}), st.just({"col": "g"}),
                     st.just({"ctx": "clr"}), st.integers(-2, 2).map(lambda v: {"const": v}))
atoms = st.one_of(
    st.tuples(int_term, st.sampled_from(["=", "<>", "<", "<=", ">", ">="]), int_term).map(lambda x: {"cmp": list(x)}),
    st.just({"member": {"relation": "rel", "key": {"ctx": "uid"}, "value": {"col": "g"}}}),
    st.just({"member": {"relation": "rel", "key": {"col": "u"}, "value": {"col": "g"}}}),
    st.just({"is_null": {"col": "a"}}),
    st.tuples(st.sampled_from(["=", "<>", "<", "<=", ">", ">="]), st.integers(0, 3))
      .map(lambda x: {"cmp": [{"char_length": {"col": "s"}}, x[0], {"const": x[1]}]}),
    st.just({"cmp": [{"col": "s"}, "=", {"const": "ab"}]}),
    st.just({"now_between": {"from": {"col": "ts"}, "until": None}}),
    st.booleans().map(lambda b: {"lit": b}),
)
preds = st.recursive(atoms, lambda s: st.one_of(
    st.lists(s, min_size=1, max_size=3).map(lambda l: {"and": l}),
    st.lists(s, min_size=1, max_size=3).map(lambda l: {"or": l}),
    s.map(lambda p: {"not": p})), max_leaves=6)

UUIDS = ["00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002"]


@settings(max_examples=300, deadline=None)
@given(p=preds, a=st.one_of(st.none(), st.integers(-2, 2)), b=st.one_of(st.none(), st.integers(-2, 2)),
       g=st.integers(0, 2), u=st.one_of(st.none(), st.sampled_from(UUIDS)), clr=st.integers(-1, 2),
       uid=st.sampled_from(UUIDS), ts=st.one_of(st.none(), st.integers(-1, 1)),
       s=st.sampled_from([None, "", "a", "ab", "abc"]),
       facts=st.frozensets(st.tuples(st.sampled_from(UUIDS), st.integers(0, 2)), max_size=4))
def test_encoding_matches_evaluator(p, a, b, g, u, clr, uid, ts, s, facts):
    from mls.spec.model import And as SAnd, Pred
    from pydantic import TypeAdapter

    pred = TypeAdapter(Pred).validate_python(p)
    enc = Encoder(TSPEC)
    T, F = enc.tf(pred, "r", "t")
    uuid_id = {s: i + 1 for i, s in enumerate(UUIDS)}
    env = {"r.a": a if a is not None else 0, "r.a.null": a is None,
           "r.b": b if b is not None else 0, "r.b.null": b is None,
           "r.g": g, "r.u": uuid_id[u] if u else 0, "r.u.null": u is None,
           "r.ts": ts if ts is not None else 0, "r.ts.null": ts is None,
           "ctx.clr": clr, "ctx.uid": uuid_id[uid], "ctx.now": 0,
           "r.s": enc.const_id(s) if s is not None else 0, "r.s.null": s is None}
    texts = {enc.const_id(x): x for x in ("", "a", "ab", "abc")}
    rels = {"rel.rel": lambda k, v: any(uuid_id[fk] == k and fv == v for fk, fv in facts),
            "text.length": lambda i: len(texts.get(i, ""))}
    t, f = evaluate(T, env, rels), evaluate(F, env, rels)
    assert not (t and f)
    row = {"a": a, "b": b, "g": g, "u": u, "ts": ts, "s": s}
    ctx = {"clr": clr, "uid": uid, "now": 0}
    concrete = eval_pred(pred, row, ctx, Database({"rel": set(facts)}))
    expected = True if t else (False if f else None)
    assert concrete == expected, (p, row, ctx, facts, t, f, concrete)


def test_subsumption_needs_the_three_valued_negation():
    """D49: `p2 ∧ ¬p1 UNSAT` with a two-valued `¬p1` (p1 FALSE) says `a < 1 or a >= 1` subsumes
    `b = 0`; on the (T, F) encoding it does not, because p1 is UNKNOWN on a row with a NULL `a`
    that p2 admits."""
    from pydantic import TypeAdapter

    from mls.logic.solve import solve
    from mls.logic.term import FALSE
    from mls.spec.model import Pred

    p1 = TypeAdapter(Pred).validate_python(
        {"or": [{"cmp": [{"col": "a"}, "<", {"const": 1}]}, {"cmp": [{"col": "a"}, ">=", {"const": 1}]}]})
    p2 = TypeAdapter(Pred).validate_python({"cmp": [{"col": "b"}, "=", {"const": 0}]})
    enc = Encoder(SPEC)
    t1, f1, t2 = enc.T(p1, "r", "t"), enc.F(p1, "r", "t"), enc.T(p2, "r", "t")
    assert solve([t2, f1, *enc.side_conditions], FALSE).proved          # two-valued: "subsumed"
    res = solve([t2, *enc.side_conditions], t1)                           # three-valued: a counterexample
    assert res.status == "refuted"
    assert res.model.var("r.a.null", Sort.BOOL) is True if hasattr(res.model, "var") else True


def test_uuids_are_ordered_as_postgres_orders_them():
    """#113: Postgres orders uuids by their bytes, the order of their 128-bit values.  A uuid
    constant encodes as that value (offset past the interned text ids), so `u < c` is exact
    whatever order the constants are interned in, and a stored row equal to the larger constant
    cannot be below the smaller one."""
    from pydantic import TypeAdapter

    from mls.logic.solve import solve
    from mls.logic.term import FALSE
    from mls.spec.model import Pred

    hi, lo = "f0000000-0000-0000-0000-000000000000", "0f000000-0000-0000-0000-000000000000"
    enc = Encoder(SPEC)
    eq_hi = enc.T(TypeAdapter(Pred).validate_python({"cmp": [{"col": "u"}, "=", {"const": hi}]}), "r", "t")
    below_lo = enc.T(TypeAdapter(Pred).validate_python({"cmp": [{"col": "u"}, "<", {"const": lo}]}), "r", "t")
    assert solve([eq_hi, *enc.side_conditions], Not(below_lo)).proved
    assert enc.const_id(lo) < enc.const_id(hi) and enc.const_id("x") < enc.const_id(lo)
    # a text constant that only looks like a uuid in another case is another text value
    assert enc.const_id(hi.upper()) != enc.const_id(hi)


def test_a_length_is_never_negative_and_a_constant_has_its_length():
    """#112: `char_length(s)` is an uninterpreted function of the text's value, at least 0, and
    exact on every text constant the encoding has met."""
    from pydantic import TypeAdapter

    from mls.logic.solve import solve
    from mls.spec.model import Pred

    v = lambda p: TypeAdapter(Pred).validate_python(p)  # noqa: E731
    enc = Encoder(TSPEC)
    neg = enc.T(v({"cmp": [{"char_length": {"col": "s"}}, "<", {"const": 0}]}), "r", "t")
    assert solve([neg, *enc.side_conditions], FALSE).proved
    enc = Encoder(TSPEC)
    is_ab = enc.T(v({"cmp": [{"col": "s"}, "=", {"const": "ab"}]}), "r", "t")
    two = enc.T(v({"cmp": [{"char_length": {"col": "s"}}, "=", {"const": 2}]}), "r", "t")
    assert solve([is_ab, *enc.side_conditions], two).proved


def test_numeric_values_compare_exactly_at_their_scale():
    """#117: a numeric(10, 2) column holds hundredths, a constant is scaled to the column's scale:
    whatever order the constants are met in, 2.00 > 1.00, 1 = 1.00, and nothing lies strictly
    between 1.49 and 1.50."""
    from pydantic import TypeAdapter

    from mls.logic.solve import solve
    from mls.spec.model import Column, Pred

    spec = TSPEC.model_copy(deep=True)
    spec.tables["t"].columns["m"] = Column.model_validate(
        {"type": "numeric", "precision": 10, "scale": 2, "nullable": True})
    v = lambda p: TypeAdapter(Pred).validate_python(p)  # noqa: E731
    cmp = lambda op, c: enc.T(v({"cmp": [{"col": "m"}, op, {"const": c}]}), "r", "t")  # noqa: E731
    enc = Encoder(spec)
    assert solve([cmp("=", "2.00")], cmp(">", "1.00")).proved
    assert solve([cmp("=", 1)], cmp("=", "1.00")).proved and solve([cmp("=", "1.00")], cmp("=", 1)).proved
    assert solve([cmp(">", "1.49"), cmp("<", "1.50")], FALSE).proved
    assert solve([cmp(">", "1.49")], cmp(">=", "1.5")).proved
