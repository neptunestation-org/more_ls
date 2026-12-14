"""The lint pack (D49): a positive and a negative fixture per lint; findings never touch the
proof verdicts; a finding over an opaque block is conditional."""
from __future__ import annotations

import json

from mls.cli import main
from mls.pg.lint import LintWarning
from mls.packs import load
from mls.props.lint import KINDS, Finding, annotate, bypass_findings, coverage, exposure, lint_spec, ranked, summary
from mls.props.report import to_markdown
from mls.props.runner import run_all
from mls.spec import check_spec
from mls.spec.model import Spec
from tests.conftest import EXAMPLE

OWNER = {"cmp": [{"col": "owner_id"}, "=", {"ctx": "uid"}]}
LEVEL0 = {"cmp": [{"col": "level"}, "<=", {"const": 0}]}


def base() -> dict:
    return json.loads(EXAMPLE.read_text())


def make(d: dict) -> Spec:
    return check_spec(Spec.model_validate(d))


DEFAULT = load(None, KINDS)  # #171: the default pack, which keeps the hints and order lint had before packs


def dp(fs: list[Finding]) -> list[Finding]:
    """The findings as the default pack orders and annotates them."""
    return ranked(annotate(fs, DEFAULT), DEFAULT)


def text(f: Finding) -> str:
    """The engine's message with the pack's annotations."""
    return f.message + "".join(s + t for s, t in f.notes)


def kinds(findings: list[Finding]) -> list[str]:
    return [f.kind for f in findings]


def policy(id, name, command, using, mode="permissive", table="docs", role="authenticated", check=None):
    r = {"id": id, "kind": "policy", "name": name, "table": table, "role": role, "command": command, "mode": mode}
    if using is not None:
        r["using"] = using
    if check is not None:
        r["check"] = check
    return r


def test_the_example_is_clean():
    assert lint_spec(make(base())) == []


# ----------------------------------------------------------------------------- exposure
def with_anon(*rules: dict, optional: bool = False, opaques: dict | None = None) -> Spec:
    """The example with a role whose sessions have none of the context values (or, `optional`,
    may lack them)."""
    d = base()
    d["roles"].append("anon")
    for cv in d["identity"]["context"].values():
        cv["optional_for" if optional else "unset_for"] = ["anon"]
    d["rules"] += list(rules)
    if opaques:
        d["opaques"] = opaques
    return make(d)


def test_exposure_a_contextless_role_admitted_every_row():
    fs = dp(exposure(with_anon(policy("X1", "read_by_all_authenticated_users", "select", {"lit": True}, role="anon"))))
    assert [(f.kind, f.table, f.rules) for f in fs] == [("exposure", "docs", ["X1"])]
    assert text(fs[0]) == (
        "anon, whose sessions never have any of @uid, @clearance, can select every row of docs: policy X1 "
        "(read_by_all_authenticated_users); the name of policy X1 says authenticated, but the policy applies "
        "to anon")
    # it comes first, before the hygiene findings
    assert kinds(lint_spec(with_anon(policy("X1", "anon_read", "all", {"lit": True}, role="anon")))) == ["exposure"]
    f = exposure(with_anon(policy("X1", "anon_read", "all", {"lit": True}, role="anon")))[0]
    assert "can select, insert, update and delete every row of docs: policy X1 (anon_read)" in f.message
    assert "says" not in f.message


def test_exposure_rows_by_their_data_and_through_an_opaque_block():
    fs = exposure(with_anon(policy("X1", "anon_level0", "update", LEVEL0, role="anon")))
    assert [f.message.split(": ", 1)[0] for f in fs] == [
        "anon, whose sessions never have any of @uid, @clearance, can update rows of docs by their own data alone"]
    # an opaque block: unchecked, not clean
    spec = with_anon(policy("X1", "anon_gate", "delete", {"opaque": "gate"}, role="anon"),
                     opaques={"gate": {"table": "docs", "columns": ["level"], "sql": "level < 1"}})
    fs = exposure(spec)
    assert fs[0].message == ("anon, whose sessions never have any of @uid, @clearance, may be able to delete rows "
                             "of docs through policy X1 (anon_gate): that depends on opaque block gate, which MLS "
                             "cannot read, so it is not checked")


def test_exposure_negative():
    # the policy is for the signed-in role, or reads a context value the role never has
    assert exposure(with_anon(policy("X1", "authenticated_read_all", "select", {"lit": True}))) == []
    assert exposure(with_anon(policy("X1", "anon_own", "select", OWNER, role="anon"))) == []
    # a restrictive policy that no contextless session passes closes it
    assert exposure(with_anon(policy("X1", "anon_read", "select", {"lit": True}, role="anon"),
                              policy("X2", "signed_in", "select", OWNER, mode="restrictive", role="anon"))) == []
    # a role whose sessions always have the values, or only may lack them, is not asked
    assert exposure(make(base())) == []
    assert exposure(with_anon(policy("X1", "anon_read", "select", {"lit": True}, role="anon"), optional=True)) == []


# ----------------------------------------------------------------------------- coverage
def test_coverage_dead_column_rule_and_locked_table():
    d = base()
    d["rules"].append({"id": "CR", "kind": "column_rule", "name": "no_user_writes", "table": "admins",
                       "role": "authenticated", "columns": ["user_id"], "access": "write"})
    d["tables"]["locked"] = {"columns": {"id": {"type": "int", "nullable": False}}, "primary_key": ["id"]}
    fs = coverage(make(d))
    assert [(f.kind, f.table, f.rules) for f in fs] == [("coverage", "admins", ["CR"]), ("coverage", "locked", [])]
    assert "no permissive policy lets authenticated insert or update there: the grant is dead" in fs[0].message
    assert "nobody can select, insert, update or delete" in fs[1].message
    # negative: an insert policy makes the write rule live; a policy on the table unlocks it
    d["rules"].append(policy("A2", "admin_insert", "insert", None, table="admins",
                             check={"cmp": [{"col": "user_id"}, "=", {"ctx": "uid"}]}))
    d["rules"].append(policy("L1", "lock_read", "select", {"lit": True}, table="locked"))
    assert coverage(make(d)) == []


def test_coverage_observed_table_a_selector_or_an_isolation_column_would_cover():
    d = base()
    d["tables"]["audit"] = {"columns": {"id": {"type": "int", "nullable": False},
                                        "tenant_id": {"type": "int", "nullable": False}}, "mode": "observed"}
    r2 = next(r for r in d["rules"] if r["id"] == "R2")
    del r2["table"]
    r2["applies_to"] = {"has_column": ["tenant_id", "int"]}
    r2["using"] = {"cmp": [{"col": "tenant_id"}, "<=", {"const": 9}]}  # admin_of on admins would recurse
    fs = dp(coverage(make(d)))
    assert [(f.kind, f.table) for f in fs] == [("coverage", "audit"), ("coverage", "audit")]
    assert "matches the selector of rule R2 (has column tenant_id of type int)" in fs[0].message
    assert fs[0].rules == ["R2"] and '"adopted"' in text(fs[0]) and '"adopted"' not in fs[0].message
    assert "has column tenant_id, which property P1 names as the tenant column of docs" in fs[1].message
    # negative: a different column, and the table adopted
    d["tables"]["audit"]["columns"] = {"id": {"type": "int", "nullable": False}}
    assert coverage(make(d)) == []
    d["tables"]["audit"] = {"columns": {"id": {"type": "int", "nullable": False},
                                        "tenant_id": {"type": "int", "nullable": False}},
                            "primary_key": ["id"], "mode": "adopted"}
    assert coverage(make(d)) == []  # governed: R2 expands to it, nothing to flag


# ----------------------------------------------------------------------------- contradiction
def test_contradiction():
    d = base()
    never = {"and": [{"cmp": [{"col": "level"}, "<", {"const": 0}]}, {"cmp": [{"col": "level"}, ">", {"const": 0}]}]}
    d["rules"].append(policy("C0", "never", "delete", never))
    fs = [f for f in lint_spec(make(d)) if f.kind == "contradiction"]
    assert len(fs) == 1 and fs[0].rules == ["C0"]
    assert fs[0].message == ("policy C0 (never) never admits a row: its using cannot be TRUE on any row that "
                             "satisfies the constraints of docs")
    # the stored-row constraints count: the example's CHECK (R6) rejects negative levels
    d["rules"][-1]["using"] = {"cmp": [{"col": "level"}, "<", {"const": 0}]}
    fs = lint_spec(make(d))
    assert kinds(fs) == ["contradiction"] and fs[0].rules == ["C0"]
    # negative: a satisfiable using
    d["rules"][-1]["using"] = LEVEL0
    assert kinds(lint_spec(make(d))) == []
    # an insert policy's check that cannot hold
    d["rules"][-1] = policy("C1", "never_insert", "insert", None, check=never)
    fs = lint_spec(make(d))
    assert kinds(fs) == ["contradiction"] and "its check cannot be TRUE" in fs[0].message


# ----------------------------------------------------------------------------- subsumption
def test_subsumption_and_equivalence():
    d = base()
    r1 = next(r for r in d["rules"] if r["id"] == "R1")
    d["rules"].append(policy("S1", "member_read_level0", "select", {"and": [r1["using"], LEVEL0]}))
    fs = lint_spec(make(d))
    assert kinds(fs) == ["subsumption"] and fs[0].rules == ["S1", "R1"]
    assert fs[0].message == ("policy S1 (member_read_level0) is subsumed by policy R1 (member_read) on docs: every "
                             "row it admits to authenticated, the other admits too")
    # equivalent policies: reported once, as a pair, and neither is also reported redundant
    d["rules"][-1] = {**r1, "id": "S2", "name": "member_read_again"}
    fs = lint_spec(make(d))
    assert kinds(fs) == ["subsumption"] and sorted(fs[0].rules) == ["R1", "S2"]
    assert "admit the same rows for authenticated: one of them is enough" in fs[0].message
    # negative: a policy neither within nor containing the other (R1 vs R2 in the example)
    assert lint_spec(make(base())) == []
    # an insert policy is compared on its check: within the example's member_insert (R3)
    d["rules"][-1] = policy("S3", "insert_level0", "insert", None, check={"and": [r1["using"], LEVEL0]})
    fs = lint_spec(make(d))
    assert kinds(fs) == ["subsumption"] and fs[0].rules == ["S3", "R3"]


def test_subsumption_is_three_valued():
    """`level < 1 or level >= 1` is a tautology in two-valued logic and UNKNOWN on a NULL level:
    an owner policy is not subsumed by it, because a row with a NULL level that the owner policy
    admits is not admitted by the tautology."""
    d = base()
    d["tables"]["docs"]["columns"]["level"]["nullable"] = True
    d["rules"] = [r for r in d["rules"] if r["id"] not in ("R1", "R6")]  # R1 compares the level; R6 checks it
    d["properties"] = []
    taut = {"or": [{"cmp": [{"col": "level"}, "<", {"const": 1}]}, {"cmp": [{"col": "level"}, ">=", {"const": 1}]}]}
    d["rules"] += [policy("T1", "tautology", "select", taut), policy("T2", "owner_read", "select", OWNER)]
    assert kinds(lint_spec(make(d))) == []
    d["tables"]["docs"]["columns"]["level"]["nullable"] = False
    fs = lint_spec(make(d))
    assert ["T2", "T1"] in [f.rules for f in fs] and kinds(fs) == ["subsumption"] * len(fs)


# ----------------------------------------------------------------------------- redundancy
def test_redundancy():
    d = base()
    # a restrictive policy the permissive ones already imply: R6 (CHECK level >= 0) makes level >= 0 on
    # every stored row, so a restrictive `level >= 0` changes nothing
    d["rules"].append(policy("X1", "nonneg", "select", {"cmp": [{"col": "level"}, ">=", {"const": 0}]},
                             mode="restrictive"))
    fs = lint_spec(make(d))
    assert kinds(fs) == ["redundancy"] and fs[0].rules == ["X1"]
    assert fs[0].message == ("policy X1 (nonneg) on docs is redundant: without it authenticated can select exactly "
                             "the same rows")
    # negative: a restrictive policy that bites
    d["rules"][-1]["using"] = LEVEL0
    assert kinds(lint_spec(make(d))) == []
    # a permissive policy on an `all` command whose other commands matter is not redundant
    d["rules"][-1] = policy("X2", "owner_all", "all", OWNER)
    assert kinds(lint_spec(make(d))) == []


def test_findings_over_an_opaque_block_are_conditional():
    d = base()
    d["opaques"] = {"gate": {"table": "docs", "columns": ["level"], "context": ["clearance"], "sql": "level < 1"}}
    d["rules"] += [policy("O1", "gate_a", "delete", {"opaque": "gate"}),
                   policy("O2", "gate_b", "delete", {"opaque": "gate"})]
    fs = lint_spec(make(d))
    assert kinds(fs) == ["subsumption"] and fs[0].conditional_on == ["gate"]
    assert str(fs[0]).endswith("(conditional on opaque block gate)")
    # ... only when the finding needs the block (#27): `gate and level = 0` is subsumed by
    # `level = 0` whatever the block returns
    d = base()
    d["opaques"] = {"gate": {"table": "docs", "columns": ["level"], "context": ["clearance"], "sql": "level < 1"}}
    level0 = {"cmp": [{"col": "level"}, "=", {"const": 0}]}
    d["rules"] += [policy("O1", "gate_a", "delete", {"and": [{"opaque": "gate"}, level0]}),
                   policy("O2", "gate_b", "delete", level0)]
    fs = lint_spec(make(d))
    assert kinds(fs) == ["subsumption"] and fs[0].conditional_on == []


# ----------------------------------------------------------------------------- never a verdict
def test_findings_never_change_the_proof_report(tmp_path, capsys):
    d = base()
    r1 = next(r for r in d["rules"] if r["id"] == "R1")
    d["rules"].append({**r1, "id": "S2", "name": "member_read_again"})
    clean, noisy = make(base()), make(d)
    assert kinds(lint_spec(noisy)) == ["subsumption"]
    assert {r.id: r.verdict for r in run_all(noisy)} == {r.id: r.verdict for r in run_all(clean)}
    report = to_markdown(noisy, run_all(noisy))
    assert "subsum" not in report and "redundan" not in report and "lint" not in report
    p = tmp_path / "s.json"
    p.write_text(json.dumps(d))
    assert main(["prove", str(p)]) == 0
    capsys.readouterr()
    assert main(["lint", str(p)]) == 0  # hygiene: exit 0 even with findings
    out = capsys.readouterr().out
    assert out.startswith("subsumption: policy S2 (member_read_again) and policy R1 (member_read)")
    assert out.endswith("0 warning(s), 1 finding(s)\n")
    assert main(["lint", str(p), "--json"]) == 0
    j = json.loads(capsys.readouterr().out)
    assert j["warnings"] == [] and j["findings"][0]["kind"] == "subsumption" and j["findings"][0]["rules"] == ["S2", "R1"]


# ----------------------------------------------------------------------------- output (#151)
def test_findings_by_severity_and_at_most_five_lines_a_kind():
    fs = [Finding("coverage", f"t{i}", f"c{i}") for i in range(7)] + [Finding("subsumption", "t", "s"),
                                                                      Finding("exposure", "t", "e")]
    assert [f.kind for f in ranked(fs, DEFAULT)] == ["exposure", "subsumption"] + ["coverage"] * 7
    ws = [LintWarning(f"t{i}", "body", "text" if i else "enum", ["<"]) for i in range(6)]
    assert summary(fs, ws, pack=DEFAULT) == [
        "exposure: e", "subsumption: s", *[f"coverage: c{i}" for i in range(5)],
        "coverage: ... and 2 more (mls lint --all lists them)",
        "warning: 6 columns (5 text, 1 enum) have operators that are not leakproof, so a query filtering on them "
        "cannot use an index before the row policy (mls lint --all lists them)",
        "6 warning(s), 9 finding(s)"]
    every = summary(fs, ws, every=True)
    assert len(every) == 9 + 6 + 1 and "coverage: c6" in every and every[-2].startswith("warning: t5.body (text)")
    # five warnings or fewer are listed
    assert summary([], ws[:2])[0] == "warning: t0.body (enum): queries filtering on < cannot use an index before " \
                                     "the row policy (operator is not leakproof); equality is leakproof"


def test_bypass_paths_the_table_does_not_assume():
    spec = make(base())
    paths = {"docs": [
        {"path": "view docs_all", "kind": "view", "roles": ["authenticated"], "outside": [], "grantees": [],
         "public": False},
        {"path": "view docs_mine", "kind": "delegation", "owner": "authenticated", "roles": ["authenticated"],
         "outside": [], "grantees": [], "public": False}]}
    fs = dp(bypass_findings(spec, paths))
    assert [(f.kind, f.table, text(f)) for f in fs] == [
        ("bypass", "docs", "view docs_all reaches the rows of docs without its policies, used by authenticated; "
                           "mls drift prints the fix")]
    d = base()
    d["tables"]["docs"].update(mode="adopted", assume=[{"bypass": "view docs_all"}])
    assert bypass_findings(make(d), paths) == []


def test_lint_all(tmp_path, capsys):
    d = base()
    d["tables"].update({f"locked{i}": {"columns": {"id": {"type": "int", "nullable": False}}, "primary_key": ["id"]}
                        for i in range(7)})
    p = tmp_path / "s.json"
    p.write_text(json.dumps(d))
    assert main(["lint", str(p)]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[5] == "coverage: ... and 2 more (mls lint --all lists them)"
    assert main(["lint", str(p), "--all"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert sum(line.startswith("coverage: no role") for line in out) == 7


# ----------------------------------------------------------------------------- membership, opaque (#153)
def test_membership_a_user_who_can_add_themselves_to_a_relation():
    from mls.props.lint import membership

    d = base()
    d["rules"].append(policy("M1", "join_any", "insert", None, table="memberships",
                             check={"cmp": [{"col": "user_id"}, "=", {"ctx": "uid"}]}))
    fs = membership(make(d))
    assert [(f.kind, f.table, f.rules) for f in fs] == [("membership", "memberships", ["M1"])]
    assert fs[0].message.startswith("authenticated can insert a row of memberships that puts its own @uid into "
                                    "relation member_of as a pair it did not hold: a user can grant themselves what "
                                    "member_of grants, on 1 table (docs)")
    # negative: only a member of the tenant adds (their own row is already a fact) ...
    d["rules"][-1]["check"] = {"and": [{"cmp": [{"col": "user_id"}, "=", {"ctx": "uid"}]},
                                       {"member": {"relation": "member_of", "key": {"ctx": "uid"},
                                                   "value": {"col": "tenant_id"}}}]}
    assert membership(make(d)) == []
    # ... or a member adds someone else
    d["rules"][-1]["check"] = {"and": [{"not": {"cmp": [{"col": "user_id"}, "=", {"ctx": "uid"}]}},
                                       {"member": {"relation": "member_of", "key": {"ctx": "uid"},
                                                   "value": {"col": "tenant_id"}}}]}
    assert membership(make(d)) == []


def test_membership_owning_a_new_row_is_none_taking_over_one_is():
    from mls.props.lint import membership

    d = base()
    d["relations"]["owns"] = {"table": "docs", "key": "owner_id", "value": "id"}
    owns = {"member": {"relation": "owns", "key": {"ctx": "uid"}, "value": {"col": "id"}}}
    d["rules"] += [policy("O1", "owner_read", "select", owns),
                   policy("O2", "create_own", "insert", None, check={"cmp": [{"col": "owner_id"}, "=", {"ctx": "uid"}]})]
    # an insert makes a new document: owning it is no escalation.  The example's update policy (R4)
    # lets a member of the tenant set owner_id on any of its documents: taking one over is
    fs = membership(make(d))
    assert [(f.rules, f.message.split(":")[0]) for f in fs] == [
        (["R4"], "authenticated can update a row of docs that puts its own @uid on an existing id of relation owns")]
    d["rules"] = [r for r in d["rules"] if r["id"] != "R4"]
    assert membership(make(d)) == []


def test_shared_opaque_sql_is_one_finding():
    from mls.props.lint import shared_opaques

    d = base()
    d["opaques"] = {}
    for i in range(3):
        d["tables"][f"t{i}"] = {"columns": {"id": {"type": "int", "nullable": False},
                                            "team_id": {"type": "int", "nullable": False}}, "primary_key": ["id"]}
        d["opaques"][f"gate_{i}"] = {"table": f"t{i}", "columns": ["team_id"],
                                     "sql": f"allow_if_team_member(t{i}.team_id)"}
        d["rules"].append(policy(f"G{i}", "gate", "select", {"opaque": f"gate_{i}"}, table=f"t{i}"))
    spec = make(d)
    assert shared_opaques(spec, 4) == []
    fs = dp(shared_opaques(spec, 3))
    assert [(f.kind, text(f)) for f in fs] == [(
        "opaque", "3 tables (t0, t1, t2) depend on the same opaque SQL `allow_if_team_member(<table>.team_id)`, which "
                  "MLS cannot read: every proof about them is conditional on it; it calls allow_if_team_member: once "
                  "the import reads that helper inline (a SQL helper that is one `select`, or a plpgsql one of "
                  "declarations, assignments, guards and one `return`), the proofs need no block")]


def test_a_bypass_path_into_a_relation_table_says_so():
    paths = {"memberships": [{"path": "function add_member(uuid, integer)", "kind": "function",
                              "roles": ["authenticated"], "outside": [], "grantees": [], "public": False}]}
    fs = bypass_findings(make(base()), paths)
    assert fs[0].message.endswith("; relation member_of reads this table, so the path can change whom the "
                                  "policies admit")


def test_definer_functions_and_a_visitor_among_a_paths_users():
    from mls.props.lint import definer_findings

    spec = with_anon()
    paths = {"docs": [{"path": "function count_docs()", "kind": "function", "roles": ["authenticated", "anon"],
                       "outside": [], "grantees": [], "public": False, "writes": False}]}
    assert bypass_findings(spec, paths)[0].message.endswith(
        "; anon, whose sessions never have a current user, is among its users")
    fs = dp(definer_findings(spec, [
        {"function": "stamp()", "owner": "postgres", "trigger": True, "callers": []},
        {"function": "f(integer)", "owner": "postgres", "trigger": False, "callers": ["anon"]}]))
    assert [f.message.split(" runs as")[0] for f in fs] == ["function f(integer)", "trigger function stamp()"]
    assert "(anon may call it); pin it: alter function f(integer) set search_path = pg_catalog, public" in text(fs[0])


# ----------------------------------------------------------------------------- identity claims (#154)
def supabase_spec(extra_ctx: dict, rules: list[dict], opaques: dict | None = None) -> Spec:
    d = base()
    d["identity"] = {"adapter": "supabase", "context": {
        "uid": {"source": "auth.uid", "type": "uuid"}, "clearance": {"source": "jwt.claims.clearance", "type": "int"},
        **extra_ctx}}
    d["roles"] = ["authenticated"]
    d["rules"] += rules
    if opaques:
        d["opaques"] = opaques
    return make(d)


def test_claim_an_email_suffix_in_an_opaque_block_lists_the_auth_settings():
    from mls.props.lint import claims

    spec = supabase_spec({}, [policy("E1", "staff_read", "select", {"opaque": "staff"})],
                         {"staff": {"table": "docs", "sql": "lower(auth.email()) like '%@example.com'"}})
    fs = dp(claims(spec))
    assert [(f.kind, f.table, f.rules) for f in fs] == [("claim", "docs", ["E1"])]
    assert text(fs[0]).startswith(
        "1 policy on docs (select) trusts the session's email address (through opaque block staff): sound only if "
        "nobody can get a session with an address they do not own, which the identity service's settings decide, "
        "not the database; verify: email confirmation is required")
    assert "secure email change is on" in text(fs[0])
    assert text(fs[0]).endswith(".  MLS does not read those settings or query the service's accounts and "
                                  "sessions: check them by hand, in the service's settings")


def test_claim_user_metadata_is_client_controlled_and_comes_first():
    from mls.props.lint import claims

    role = {"cmp": [{"ctx": "meta_role"}, "=", {"const": "admin"}]}
    spec = supabase_spec(
        {"meta_role": {"source": "jwt.claims.user_metadata.role", "type": "text"},
         "email": {"source": "jwt.claims.email", "type": "text"}},
        [policy("E1", "by_mail", "select", {"cmp": [{"ctx": "email"}, "=", {"const": "boss@example.com"}]}),
         policy("M1", "meta_admin", "update", role), policy("M2", "meta_admin_read", "select", role)])
    fs = dp(claims(spec))
    assert [f.rules for f in fs] == [["M1", "M2"], ["E1"]]
    assert text(fs[0]) == (
        "2 policies on docs (update, select) trust the user_metadata.role claim, which a signed-in user sets "
        "themselves (supabase.auth.updateUser writes user_metadata) (through @meta_role): a user can give "
        "themselves whatever these policies grant; read the value from a claim only the server sets "
        "(app_metadata), or from a table")
    # a field of user_metadata in SQL is that, not the session's email; app_metadata is no finding
    spec = supabase_spec({"app_role": {"source": "jwt.claims.app_metadata.role", "type": "text"}},
                         [policy("O1", "o", "select", {"opaque": "m"}),
                          policy("A1", "a", "select", {"cmp": [{"ctx": "app_role"}, "=", {"const": "admin"}]})],
                         {"m": {"table": "docs", "sql": "(auth.jwt() -> 'user_metadata' ->> 'email') = 'x'"}})
    assert [(f.rules, f.message.split(" (through")[0].split("trusts ")[1][:22]) for f in claims(spec)] == [
        (["O1"], "the user_metadata clai")]
    assert claims(make(base())) == []  # the session_setting adapter vouches for its values


def test_an_unconditional_line_is_never_hidden_behind_opaque_ones():
    """#158: 300 opaque exposures in table order before one unconditional one."""
    fs = [Finding("exposure", f"t{i:03}", f"o{i}", level="opaque") for i in range(300)]
    fs.insert(150, Finding("exposure", "open", "every row", level="unconditional"))
    fs += [Finding("exposure", f"d{i}", f"d{i}", level="conditional") for i in range(3)]
    out = summary(fs, [], pack=DEFAULT)
    assert out[:5] == ["exposure: every row", "exposure: d0", "exposure: d1", "exposure: d2", "exposure: o0"]
    assert out[5] == "exposure: ... and 299 more (299 opaque; mls lint --all lists them)"
    # every unconditional line shows, up to fifty, before the others
    many = [Finding("exposure", f"u{i}", f"u{i}", level="unconditional") for i in range(60)] + fs[:3]
    out = summary(many, [], pack=DEFAULT)
    assert len([x for x in out if x.startswith("exposure: u")]) == 50
    assert out[50] == "exposure: ... and 13 more (10 unconditional, 3 opaque; mls lint --all lists them)"


def test_fail_on(tmp_path, capsys):
    from mls.props.lint import fails

    fs = [Finding("exposure", "a", "x", level="opaque"), Finding("exposure", "b", "y", level="unconditional"),
          Finding("coverage", "c", "z")]
    assert [f.table for f in fails(fs, ["exposure:unconditional"])] == ["b"]
    assert [f.table for f in fails(fs, ["exposure:opaque", "coverage"])] == ["a", "b", "c"]
    assert fails(fs, ["membership"]) == []
    d = base()
    d["roles"].append("anon")
    for cv in d["identity"]["context"].values():
        cv["unset_for"] = ["anon"]
    d["rules"].append(policy("A1", "anon_all", "select", {"lit": True}, role="anon"))
    p = tmp_path / "s.json"
    p.write_text(json.dumps(d))
    assert main(["lint", str(p), "--fail-on", "membership"]) == 0
    capsys.readouterr()
    assert main(["lint", str(p), "--fail-on", "exposure:unconditional"]) == 2
    assert "1 finding(s) match --fail-on exposure:unconditional" in capsys.readouterr().err
    assert main(["lint", str(p), "--json", "--fail-on", "exposure"]) == 2
    assert json.loads(capsys.readouterr().out)["findings"][0]["level"] == "unconditional"


# ----------------------------------------------------------------------------- content packs (#171)
def test_without_a_pack_the_findings_are_facts_in_kind_order():
    """`--pack none`: no hint, fix line or checklist, kinds by name, found order within a kind, no
    level shown first."""
    from mls.packs import NONE
    from mls.props.lint import claims, definer_findings

    spec = with_anon(policy("X1", "read_by_all_authenticated_users", "select", {"lit": True}, role="anon"))
    fs = exposure(spec) + definer_findings(spec, [
        {"function": "stamp()", "owner": "postgres", "trigger": True, "callers": []},
        {"function": "f(integer)", "owner": "postgres", "trigger": False, "callers": ["anon"]}])
    out = ranked(annotate(fs, NONE), NONE)
    assert [f.kind for f in out] == ["definer", "definer", "exposure"]
    assert out[0].message.startswith("trigger function stamp()")  # as found, not functions first
    assert all(f.notes == [] for f in out)
    assert not any("pin it" in str(f) or "the name of policy" in str(f) for f in out)
    assert out[2].facts["misnamed"] == [{"policy": "X1", "other": "authenticated", "role": "anon"}]
    many = [Finding("exposure", f"o{i}", f"o{i}", level="opaque") for i in range(9)]
    many.append(Finding("exposure", "u", "u", level="unconditional"))
    assert summary(many, [], pack=NONE)[:5] == [f"exposure: o{i}" for i in range(5)]
    assert claims(make(base())) == []


def test_a_user_pack_adds_ranking_annotations_and_a_default_gate(tmp_path, capsys):
    """A pack written by a user, with no code change: it extends the default, puts coverage first,
    adds a line to every subsumption finding from its facts and gates CI on it by default."""
    d = base()
    r1 = next(r for r in d["rules"] if r["id"] == "R1")
    d["rules"].append({**r1, "id": "S2", "name": "member_read_again"})
    spec_file = tmp_path / "s.json"
    spec_file.write_text(json.dumps(d))
    pack = tmp_path / "mine.toml"
    pack.write_text('''
name = "mine"
goals = "Keep the policy set small."
extends = "default"
fail_on = ["subsumption"]

[ranking]
kinds = ["subsumption"]

[[annotations]]
kind = "subsumption"
text = "merge them (policy set budget: {table})"
''')
    assert main(["lint", str(spec_file), "--pack", str(pack)]) == 2
    io = capsys.readouterr()
    assert "; merge them (policy set budget: docs)" in io.out.splitlines()[0], io.out
    assert "1 finding(s) match --fail-on subsumption (the default of pack default+mine)" in io.err
    assert main(["lint", str(spec_file), "--pack", str(pack), "--fail-on", "exposure"]) == 0
    capsys.readouterr()
    assert main(["lint", str(spec_file), "--pack", "none", "--json"]) == 0
    j = json.loads(capsys.readouterr().out)
    assert j["pack"] == "none" and j["findings"][0]["annotations"] == []
    assert main(["lint", str(spec_file), "--pack", str(pack), "--json"]) == 2
    j = json.loads(capsys.readouterr().out)
    assert j["findings"][0]["annotations"] == ["merge them (policy set budget: docs)"]
    assert "merge" not in j["findings"][0]["message"]


def test_a_pack_error_names_the_key_and_the_alternative(tmp_path, capsys):
    spec_file = tmp_path / "s.json"
    spec_file.write_text(EXAMPLE.read_text())
    bad = tmp_path / "bad.toml"
    bad.write_text('name = "bad"\n[[annotations]]\nkind = "exposures"\ntext = "x"\n')
    assert main(["lint", str(spec_file), "--pack", str(bad)]) == 1
    err = capsys.readouterr().err
    assert "annotations[0].kind 'exposures' is not a finding kind" in err and "fix: use one of exposure" in err
    assert main(["lint", str(spec_file), "--pack", "nosuch"]) == 1
    assert "'nosuch' is not a built-in pack" in capsys.readouterr().err
