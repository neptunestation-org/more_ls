"""mls: check | prove | compile | test | diff | migrate | preflight | drift | import | status | explain | fmt | lint | schema | eval | generate"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from mls.errors import CompileError, SpecError


def _load(path: str):
    from mls.spec import load_checked

    return load_checked(path)


def _print_errors(e: Exception, as_json: bool) -> None:
    errors = getattr(e, "errors", [])
    if as_json:
        print(json.dumps({"ok": False, "errors": [x.to_dict() for x in errors]}, indent=2))
    else:
        for x in errors:
            print(str(x), file=sys.stderr)


def _wrong_schema(conn, schema: str, tables: dict[str, str], as_json: bool) -> bool:
    """#70: print why the command stops when none of the spec's tables is in `schema`."""
    from mls.pg.catalog import schema_mismatch

    msg = schema_mismatch(conn, schema, tables)
    if msg is None:
        return False
    print(json.dumps({"ok": False, "error": msg}) if as_json else f"error: {msg}",
          file=sys.stdout if as_json else sys.stderr)
    return True


def _modes(spec) -> dict[str, str]:
    return {t: tb.mode for t, tb in spec.tables.items()}


def cmd_check(a) -> int:
    try:
        spec = _load(a.spec)
    except (SpecError, CompileError) as e:
        _print_errors(e, a.json)
        return 1
    from mls.compile.plan import soundness_errors

    errs = soundness_errors(spec)
    if not errs and a.dsn:  # D45: adopted tables are checked against the catalog
        import psycopg

        from mls.pg.adopt import verify_adopted

        with psycopg.connect(a.dsn) as conn:
            if _wrong_schema(conn, a.schema, _modes(spec), a.json):
                return 1
            errs = verify_adopted(conn, spec, schema=a.schema)
    if errs:
        from mls.spec import locate

        _print_errors(CompileError(locate(a.spec, errs)), a.json)
        return 1
    print(json.dumps({"ok": True}) if a.json else f"{a.spec}: OK")
    return 0


def cmd_fmt(a) -> int:
    """Convert between the two syntaxes (D50); `fmt` of a .mls file to terse is the formatter."""
    from mls.spec import is_terse, load_spec, spec_to_json
    from mls.terse import render

    try:
        spec = load_spec(a.spec)
    except SpecError as e:
        _print_errors(e, False)
        return 1
    to = a.to or ("json" if is_terse(a.spec) else "terse")
    text = render(spec) if to == "terse" else spec_to_json(spec)
    if a.out:
        Path(a.out).write_text(text)
    else:
        print(text, end="")
    return 0


def cmd_schema(a) -> int:
    from mls.spec import spec_json_schema

    print(json.dumps(spec_json_schema(), indent=2))
    return 0


def _refuted_gate(text: str) -> str:
    import argparse

    from mls.props.runner import LEVELS

    kind, _, level = text.partition(":")
    if kind != "refuted" or (level and level not in LEVELS):
        raise argparse.ArgumentTypeError(f"'{text}': write refuted or refuted:LEVEL, LEVEL one of {', '.join(LEVELS)}")
    return text


def _pack_properties(a, spec):
    """#171: the spec with the properties of the packs `--pack` names added (filled by `--param`),
    the pack, and the ids it added; a PackError or SpecError propagates."""
    from mls.packs import load, parse_params, properties
    from mls.props.lint import KINDS
    from mls.spec import check_spec, load_spec
    from mls.spec.model import Spec

    pack = load(a.pack, KINDS)
    added = properties(pack, parse_params(a.param))
    if not added:
        return spec, pack, []
    raw = load_spec(a.spec).model_dump(mode="json", by_alias=True, exclude_none=True)
    taken = {p["id"] for p in raw.get("properties", [])}
    clash = [p["id"] for p in added if p["id"] in taken]
    if clash:
        from mls.packs import PackError

        raise PackError(f"pack {pack.name} adds properties {', '.join(clash)}, which the spec already has\n"
                        f"  fix: rename them in the pack, or in the spec")
    for p in added:
        p.pop("_pack")
    full = check_spec(Spec.model_validate({**raw, "properties": raw.get("properties", []) + added}))
    ids = [x.id for p in added for x in (full.prop_expansions(p["id"]) or [p])]
    return full, pack, ids


def cmd_prove(a) -> int:
    from mls.packs import PackError
    from mls.props.report import dumps_json, fails, to_markdown
    from mls.props.runner import run_all

    try:
        spec = _load(a.spec)
        spec, pack, added = _pack_properties(a, spec)
    except SpecError as e:
        _print_errors(e, a.format == "json")
        return 1
    except PackError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    results = run_all(spec, timeout_ms=a.timeout * 1000)
    out = (dumps_json(spec, results, pack=pack, added=added) if a.format == "json"
           else to_markdown(spec, results, every=a.all, pack=pack, added=added))
    if a.out:
        Path(a.out).write_text(out)
    else:
        print(out)
    if a.fail_on:  # #163: only the named refutations fail (an unknown verdict still does)
        failing = fails(results, a.fail_on)
        if failing:
            print(f"{len(failing)} refutation{'s' if len(failing) != 1 else ''} match --fail-on", file=sys.stderr)
        return 2 if failing or any(r.verdict == "UNKNOWN" for r in results) else 0
    return 0 if all(r.verdict == "PROVED" for r in results) else 2


def cmd_compile(a) -> int:
    from mls.compile import compile_spec

    try:
        spec = _load(a.spec)
        script = compile_spec(spec)
    except (SpecError, CompileError) as e:
        _print_errors(e, False)
        return 1
    header = "-- generated by mls compile; do not edit\n-- assumptions:\n" + \
        "".join(f"--   {x}\n" for x in script.assumptions)
    out = header + _search_path(a.schema) + script.sql()
    if a.out:
        Path(a.out).write_text(out)
    else:
        print(out)
    return 0


def cmd_lint(a) -> int:
    from mls.pg.lint import lint_catalog, lint_static
    from mls.packs import PackError, load
    from mls.props.lint import (
        KINDS, annotate, bypass_findings, definer_findings, derive, fails, lint_spec, ranked, summary,
    )

    try:
        spec = _load(a.spec)
    except SpecError as e:
        _print_errors(e, a.json)
        return 1
    try:
        pack = load(a.pack, KINDS)
    except PackError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    gates = a.fail_on if a.fail_on is not None else pack.fail_on
    findings = lint_spec(spec, timeout_ms=a.timeout * 1000, shared=a.shared)  # D49: hygiene, never verdicts
    if a.dsn:
        import psycopg

        from mls.pg.catalog import bypass_paths, unpinned_definers

        with psycopg.connect(a.dsn) as conn:
            warnings = lint_catalog(spec, conn)
            findings += bypass_findings(spec, bypass_paths(conn, a.schema, list(spec.governed()), list(spec.roles)))
            findings += definer_findings(spec, unpinned_definers(conn, a.schema, list(spec.roles)))
    else:
        warnings = lint_static(spec)
    try:
        findings = ranked(annotate(findings + derive(findings, pack), pack), pack)
    except PackError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    if a.json:
        print(json.dumps({"pack": pack.name, "warnings": [{"table": w.table, "column": w.column, "type": w.type,
                                                           "operators": w.operators, "message": str(w)}
                                                          for w in warnings],
                          "findings": [f.to_dict() for f in findings]}, indent=2))
        return 2 if fails(findings, gates) else 0
    print("\n".join(summary(findings, warnings, every=a.all, pack=pack)))
    failed = fails(findings, gates)
    if failed:
        print(f"{len(failed)} finding(s) match --fail-on {', '.join(gates)}"
              + ("" if a.fail_on is not None else f" (the default of pack {pack.name})"), file=sys.stderr)
        return 2
    return 0


def cmd_test(a) -> int:
    from mls.compile import compile_spec
    from mls.pg.harness import run_differential
    from mls.pg.server import PG_VERSIONS, postgres_container

    try:
        spec = _load(a.spec)
        script = compile_spec(spec)
    except (SpecError, CompileError) as e:
        _print_errors(e, False)
        return 1

    if a.meanings:
        return _test_meanings(spec, a)

    def run(dsn: str, label: str) -> bool:
        res = run_differential(spec, script, dsn, a.dbname, seed=a.seed, rows_per_table=a.rows,
                               n_contexts=a.contexts, ops_per_context=a.ops)
        print(f"[{label}] differential: {res.summary()}")
        for m in res.mismatches[:10]:
            print(f"  MISMATCH {m}")
        ok = res.ok
        if a.explain:
            ok = _explain(spec, script, dsn, label, a.scale) and ok
        return ok

    ok = True
    if a.dsn:
        ok = run(a.dsn, "dsn")
    else:
        versions = a.versions.split(",") if a.versions else list(PG_VERSIONS)
        for v in versions:
            with postgres_container(v) as dsn:
                ok = run(dsn, f"pg{v}") and ok
    return 0 if ok else 1


def _test_meanings(spec, a) -> int:
    """#168: the declared meanings against their SQL, in the database --dsn names."""
    import psycopg

    from mls.pg.meanings import MeaningError, check_meanings

    if not a.dsn:
        print("error: --meanings needs --dsn: a database that has the functions the blocks' SQL calls\n"
              "  fix: restore a schema-only copy of your database (pg_dump --schema-only) and name it with --dsn",
              file=sys.stderr)
        return 1
    if not any(o.means is not None for o in spec.opaques.values()):
        print("no opaque block declares a meaning")
        return 0
    try:
        with psycopg.connect(a.dsn, autocommit=True) as conn:
            checked = check_meanings(conn, spec, rows=a.rows, sessions=a.contexts, seed=a.seed)
    except MeaningError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    ok = True
    for c in checked:
        if c.different:
            ok = False
            print(f"MISMATCH opaque block {c.block} on {c.table}: its SQL and its meaning differ on {c.different} "
                  f"of {c.rows * c.sessions} (row, session) pairs")
            for m in c.mismatches:
                print(f"  {m}")
        else:
            print(f"opaque block {c.block} on {c.table}: the SQL and the meaning agree on {c.rows} rows "
                  f"in {c.sessions} sessions (the SQL is true on {c.true} of the {c.rows * c.sessions} pairs)")
    print("(the rows written were rolled back)")
    return 0 if ok else 1


def _explain(spec, script, dsn: str, label: str, scale: int) -> bool:
    import psycopg
    from psycopg import sql as psql

    from mls.compile.plan import Script
    from mls.pg.explain import explain_checks, scale_load_sql
    from mls.pg.harness import Harness, ValueGen
    import random

    skinny = Script([s for s in script.statements if s.section not in ("checks", "fks", "transitions", "cardinalities")],
                    script.assumptions)
    h = Harness(spec, skinny, dsn, "mls_explain")
    try:
        h.deploy()
        with h.conn.cursor() as cur:
            for s in scale_load_sql(spec, h.adapter, scale):
                cur.execute(s)
        gen = ValueGen(spec, h.adapter, random.Random(0), n_users=100)
        results = explain_checks(h.conn, spec, h.adapter, lambda role: gen.context(role))
    finally:
        h.close()
    ok = True
    for r in results:
        print(f"[{label}] explain {r.table} as {r.role}: {'ok' if r.ok else 'FAIL ' + '; '.join(r.problems)}")
        ok = ok and r.ok
    return ok


def cmd_explain(a) -> int:
    from mls.english import spec_summary
    from mls.terse import spec_listing

    try:
        spec = _load(a.spec)
        if a.grouped:  # the rules the same on several tables, folded as import --fold would
            from mls.spec import check_spec, load_spec
            from mls.spec.fold import fold
            from mls.spec.model import Spec

            folded, _ = fold(load_spec(a.spec).model_dump(mode="json", by_alias=True, exclude_none=True))
            spec = check_spec(Spec.model_validate(folded))
    except SpecError as e:
        _print_errors(e, False)
        return 1
    print(spec_listing(spec) if a.terse else spec_summary(spec, grouped=a.grouped, every=a.all), end="")
    return 0


def cmd_diff(a) -> int:
    from mls.props.diff import diff, to_json, to_markdown

    try:
        old, new = _load(a.old), _load(a.new)
    except SpecError as e:
        _print_errors(e, a.format == "json")
        return 1
    d = diff(old, new, timeout_ms=a.timeout * 1000)
    out = json.dumps(to_json(old, new, d), indent=2, default=str) if a.format == "json" else to_markdown(old, new, d)
    if a.out:
        Path(a.out).write_text(out)
    else:
        print(out, end="")
    return 2 if d.any_change else 0


def _search_path(schema: str) -> str:
    """#70: the script names its objects unqualified; it runs in `schema` (MLS's functions keep the
    search path they are created with)."""
    from mls.sqltext import q

    return "" if schema == "public" else f"\nset search_path to {q(schema)}, public;\n"


def cmd_migrate(a) -> int:
    from mls.compile.migrate import migrate
    from mls.compile.plan import soundness_errors

    try:
        old, new = _load(a.old), _load(a.new)
        errs = soundness_errors(new)
        if errs:
            raise CompileError(errs)
        m = migrate(old, new, allow_destructive=a.allow_destructive)
    except (SpecError, CompileError) as e:
        _print_errors(e, a.format == "json")
        return 1
    out = json.dumps(m.to_dict(), indent=2) if a.format == "json" else _search_path(a.schema).lstrip("\n") + m.sql()
    if a.out:
        Path(a.out).write_text(out)
    else:
        print(out, end="")
    return 0


def cmd_preflight(a) -> int:
    import psycopg

    from mls.pg.preflight import preflight

    try:
        new = _load(a.new)
        old = _load(a.old) if a.old else None
    except SpecError as e:
        _print_errors(e, a.json)
        return 1
    with psycopg.connect(a.dsn) as conn:
        if _wrong_schema(conn, a.schema, _modes(new), a.json):
            return 1
        res = preflight(conn, new, old, schema=a.schema, samples=a.samples)
    if a.json:
        print(json.dumps({"ok": res.ok, "notes": res.notes, "errors": [x.to_dict() for x in res.errors],
                          "violations": [{"rule": v.rule_id, "table": v.table, "what": v.what, "count": v.count,
                                          "samples": v.samples, "sql": v.sql} for v in res.violations]},
                         indent=2, default=str))
    else:
        for n in res.notes:
            print(f"note: {n}")
        for v in res.violations:
            print(str(v))
        for x in res.errors:
            print(str(x))
        print("pre-flight: " + ("OK, no existing row violates the new constraints" if res.ok
                                else ", ".join(s for s in (
                                    f"{len(res.violations)} violation group(s)" if res.violations else "",
                                    f"{len(res.errors)} error(s)" if res.errors else "") if s)))
    return 0 if res.ok else 1


def cmd_drift(a) -> int:
    import psycopg

    from mls.compile import compile_spec
    from mls.pg.drift import DriftError, drift

    try:
        spec = _load(a.spec)
        script = compile_spec(spec)
    except (SpecError, CompileError) as e:
        _print_errors(e, a.json)
        return 1
    with psycopg.connect(a.dsn) as conn:
        if _wrong_schema(conn, a.schema, _modes(spec), a.json):
            return 1
        try:
            res = drift(conn, spec, script, schema=a.schema)
        except DriftError as e:
            print(json.dumps({"ok": False, "error": str(e)}) if a.json else f"error: {e}",
                  file=sys.stdout if a.json else sys.stderr)
            return 1
    if a.json:
        print(json.dumps({"ok": res.ok, "notes": res.notes,
                          "drift": [{"kind": i.kind, "object": i.object, "expected": i.expected, "actual": i.actual}
                                    for i in res.items]}, indent=2, default=str))
    else:
        for n in res.notes:
            print(f"note: {n}")
        for i in res.items:
            print(str(i))
        failing = [i for i in res.items if i.kind not in ("assumed", "foreign")]
        extra = ", ".join(f"{len(res.by_kind(k))} {k}" for k in ("assumed", "foreign") if res.by_kind(k))
        print("drift: " + ("none, the live schema matches the spec" if res.ok else f"{len(failing)} item(s)")
              + (f" ({extra})" if extra else ""))
    return 0 if res.ok else 1


def cmd_status(a) -> int:
    from mls.props.runner import run_all
    from mls.status import failing, table_statuses, to_json, to_text

    try:
        spec = _load(a.spec)
    except (SpecError, CompileError) as e:
        _print_errors(e, a.json)
        return 1
    results = run_all(spec, timeout_ms=a.timeout * 1000)
    snap = None
    if a.dsn:
        import psycopg

        from mls.pg.catalog import bypass_paths, snapshot
        from mls.pg.drift import _observed, _roles

        with psycopg.connect(a.dsn) as conn:
            if _wrong_schema(conn, a.schema, _modes(spec), a.json):
                return 1
            snap = snapshot(conn, a.schema, list(spec.governed()), _roles(spec), _observed(spec))
            present = [t for t in spec.governed() if snap["tables"].get(t) is not None]
            snap["bypass"] = bypass_paths(conn, a.schema, present, list(spec.roles))
    statuses = table_statuses(spec, results, snap)
    print(json.dumps(to_json(statuses), indent=2) if a.json else to_text(statuses))
    return 2 if failing(statuses) else 0


def cmd_roles(a) -> int:
    from mls.roles import role_reach, table_lines

    try:
        spec = _load(a.spec)
    except SpecError as e:
        _print_errors(e, a.json)
        return 1
    paths = None
    if a.dsn:  # #170: the functions each role can call that bypass the policies
        import psycopg

        from mls.pg.catalog import bypass_paths

        with psycopg.connect(a.dsn) as conn:
            paths = bypass_paths(conn, a.schema, list(spec.governed()), list(spec.roles))
    reach = role_reach(spec, paths)
    if a.role is not None:
        known = [r.role for r in reach]
        if a.role not in known:
            print(f"error: '{a.role}' is not a role of the spec\n"
                  f"  fix: name one of {', '.join(known) or 'none'}", file=sys.stderr)
            return 1
        reach = [r for r in reach if r.role == a.role]
    if a.json:
        print(json.dumps({"roles": [r.to_dict() for r in reach]}, indent=2))
        return 0
    for r in reach:
        if a.role is not None:
            print("\n".join(table_lines(r)))
        print(r.line(spec))
    return 0


def cmd_depends(a) -> int:
    """#169: whether each role's access depends on a column, per table and command."""
    from mls.depends import COMMANDS, depends, lines, to_json

    try:
        spec = _load(a.spec)
    except SpecError as e:
        _print_errors(e, a.json)
        return 1
    tables = [t for t in spec.governed() if a.column in spec.tables[t].columns]
    if not tables:
        print(f"error: no governed table has column '{a.column}'\n"
              f"  fix: name a column of a governed table", file=sys.stderr)
        return 1
    for r in a.role or []:
        if r not in spec.roles:
            print(f"error: '{r}' is not a role of the spec\n  fix: name one of {', '.join(spec.roles)}",
                  file=sys.stderr)
            return 1
    answers = depends(spec, a.column, a.role, a.command, a.timeout * 1000)
    uses = []
    if a.dsn:  # #170: the functions that reach these tables without their policies
        import psycopg

        from mls.depends import function_uses
        from mls.pg.catalog import bypass_paths

        with psycopg.connect(a.dsn) as conn:
            uses = function_uses(spec, a.column, bypass_paths(conn, a.schema, tables, list(spec.roles)))
        if a.role:
            uses = [u for u in uses if set(u.roles) & set(a.role)]
    if a.json:
        print(json.dumps({"column": a.column, "answers": to_json(answers),
                          **({"functions": [vars(u) for u in uses]} if a.dsn else {})}, indent=2))
    else:
        print("\n".join(lines(spec, a.column, answers, every=a.all)))
        if uses:
            print("Functions that reach these tables without their policies (not covered by the answers above):")
            print("\n".join(f"- {u.line(a.column)}" for u in uses))
    return 0


def _pack_args(p, what: str) -> None:
    p.add_argument("--pack", action="append", metavar="NAME|FILE",
                   help=f"a content pack: {what}; a built-in name or a .toml file; repeatable; 'none' for no pack "
                        f"(default: default)")
    p.add_argument("--param", action="append", metavar="NAME=VALUE",
                   help="a value the pack's property templates need, e.g. --param tenant_column=team_id; repeatable")


def cmd_suggest(a) -> int:
    from mls.packs import PackError, load, parse_params
    from mls.props.lint import KINDS
    from mls.spec import is_terse, load_spec
    from mls.spec.model import Spec
    from mls.suggest import suggest
    from mls.terse import prop, render

    try:
        spec = _load(a.spec)
        raw = load_spec(a.spec).model_dump(mode="json", by_alias=True, exclude_none=True)
    except SpecError as e:
        _print_errors(e, a.json)
        return 1
    try:
        props, notes = suggest(spec, raw, timeout_ms=a.timeout * 1000, strict=a.strict, pack=load(a.pack, KINDS),
                               params=parse_params(a.param))
    except PackError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    if a.json:
        print(json.dumps({"properties": props, "notes": notes}, indent=1))
        return 0
    for n in notes:
        print(f"note: {n}", file=sys.stderr)
    new = {p["id"]: p for p in props}
    mine = raw.get("properties", [])
    replaced = [p["id"] for p in mine if p["id"] in new]
    full = Spec.model_validate({**raw, "properties": [new.pop(p["id"], p) for p in mine] + list(new.values())})
    if a.out:
        Path(a.out).write_text(render(full) if is_terse(a.out) else json.dumps(
            full.model_dump(mode="json", by_alias=True, exclude_none=True), indent=1) + "\n")
        n = len(props) - len(replaced)
        print(f"{a.out}: {n} suggested propert{'y' if n == 1 else 'ies'} appended"
              + (f", {len(replaced)} replaced ({', '.join(replaced)})" if replaced else ""), file=sys.stderr)
    else:
        ids = {p["id"] for p in props}
        for p in full.properties:
            if p.id in ids:
                print(prop(p))
    return 0


def cmd_import(a) -> int:
    import psycopg

    from mls.pg.adopt import import_schema

    try:
        with psycopg.connect(a.dsn) as conn:
            res = import_schema(conn, schema=a.schema, roles=a.role or None, policies=a.policies,
                                observe=[t for o in a.observe or [] for t in o.split(",") if t])
    except SpecError as e:
        _print_errors(e, a.json)
        return 1
    if a.fold:
        from mls.spec.fold import fold

        res.spec, notes = fold(res.spec)
        res.notes.extend(notes)
    if a.suggest_properties:
        from mls.spec import check_spec
        from mls.spec.model import Spec
        from mls.suggest import suggest

        props, notes = suggest(check_spec(Spec.model_validate(res.spec)), res.spec)
        res.spec.setdefault("properties", []).extend(props)
        res.notes.extend(notes)
    text = json.dumps(res.spec, indent=1) + "\n"
    if a.out:
        from mls.spec import is_terse
        from mls.spec.model import Spec
        from mls.terse import render

        # the extension picks the syntax, as for every other command (D50)
        Path(a.out).write_text(render(Spec.model_validate(res.spec)) if is_terse(a.out) else text)
    if a.json:
        print(json.dumps({"ok": True, "spec": res.spec, "notes": res.notes}, indent=1))
    else:
        for n in res.notes:
            print(f"note: {n}", file=sys.stderr)
        if not a.out:
            print(text, end="")
        else:
            print(f"{a.out}: imported {len(res.spec['tables'])} table(s), {len(res.notes)} note(s)", file=sys.stderr)
    return 0


def cmd_eval(a) -> int:
    from mls.evals import case_files, generation_case, load_case, run_cases, run_llm_case, synthetic_cases

    paths = [Path(p) for p in a.cases]
    if a.mutate:
        total_written, total_missed = 0, 0
        for f in case_files(paths):
            if load_case(f).get("origin") == "synthetic":
                continue  # mutants of mutants are not cases; the command is idempotent over its own output
            written, missed = synthetic_cases(f, Path(a.mutate))
            total_written += len(written)
            total_missed += len(missed)
            print(f"{f.stem}: {len(written)} detected mutant(s) written, {len(missed)} undetected"
                  + (f" ({', '.join(missed)})" if missed else ""))
        caught = total_written + total_missed
        score = f"{total_written / caught:.0%}" if caught else "n/a"
        print(f"mutation score of the property sets: {score} ({total_written}/{caught})")
        return 0
    if a.llm:
        from mls.llm.client import client_from_env
        from mls.llm.grade import summarize

        from mls.llm.grade import CaseGrade, expected_status

        grades = []
        tokens = {"api_calls": 0, "input_tokens": 0, "output_tokens": 0, "cache_read_input_tokens": 0}
        for f in case_files(paths):
            case = load_case(f)
            why = generation_case(case, a.repair)
            if why:
                print(f"skip: {case['id']} — {why}")
                continue
            client = client_from_env(a.model, a.effort)
            try:
                g, result = run_llm_case(f, client, a.max_repairs, repair_from_reference=a.repair, syntax=a.syntax)
            except Exception as e:  # noqa: BLE001 - one case must not end the run
                g = CaseGrade(case["id"], expected_status(case), "failed", False, False, False,
                              differences=[f"{type(e).__name__}: {e}"])
                result = None
            grades.append(g)
            for x in getattr(client, "exchanges", []):
                tokens["api_calls"] += 1
                for k in ("input_tokens", "output_tokens", "cache_read_input_tokens"):
                    tokens[k] += x.usage.get(k) or 0
            mark = "ok" if g.correct else "FAIL"
            print(f"{mark}: {g.case_id} — {g.status} (expected {g.expected_status}), "
                  f"{g.repair_rounds} repair round(s), net_equivalent={g.net_equivalent}, "
                  f"reference_properties_hold={g.reference_properties_hold}"
                  + (f"; {'; '.join(g.net_differences[:3])}" if g.net_differences else "")
                  + (f"; {'; '.join(g.differences[:2])}" if result is None and g.differences else ""))
            if result is None:
                continue
            if a.transcripts:
                d = Path(a.transcripts)
                d.mkdir(parents=True, exist_ok=True)
                (d / f"{g.case_id}.json").write_text(json.dumps(
                    {"grade": g.to_dict(), "result": result.to_dict(),
                     "spec_terse": _terse_lines(result.spec),
                     "exchanges": [{"name": x.request.name, "user": x.request.user, "response": x.response,
                                    "usage": x.usage} for x in getattr(client, "exchanges", [])]},
                    indent=1, default=str))
        summary = {"syntax": a.syntax, **summarize(grades), "tokens": tokens}
        print(json.dumps(summary, indent=1) if a.json else
              "\n".join(f"{k}: {v}" for k, v in summary.items()))
        return 0 if all(g.correct for g in grades) else 1
    results = run_cases(paths)
    bad = 0
    for r in results:
        status = "ok" if r.ok else "FAIL"
        print(f"{status}: {r.case_id} — {r.message}")
        bad += 0 if r.ok else 1
    return 0 if bad == 0 else 1


def _terse_lines(spec) -> list[str] | None:
    """The generated spec, one line per rule and property (D44), for reading a transcript."""
    from mls.terse import spec_listing

    return spec_listing(spec).rstrip("\n").split("\n") if spec is not None else None


def cmd_generate(a) -> int:
    from mls import english
    from mls.llm.client import client_from_env
    from mls.llm.loop import generate
    from mls.llm.schemas import skeleton_of

    requirements = sys.stdin.read() if a.requirements == "-" else Path(a.requirements).read_text()
    from mls.spec import is_terse, load_spec

    data = (load_spec(a.skeleton).model_dump(mode="json", by_alias=True, exclude_none=True)
            if is_terse(a.skeleton) else json.loads(Path(a.skeleton).read_text()))
    skeleton = skeleton_of(data)
    client = client_from_env(a.model, a.effort)
    database_errors = None
    if a.dsn:  # the database's own keys and triggers, read once, check every spec the loop builds
        import psycopg

        from mls.pg.adopt import database_checks

        with psycopg.connect(a.dsn) as conn:
            modes = {t: tb.get("mode", "owned") for t, tb in (data.get("tables") or {}).items()}
            if _wrong_schema(conn, a.schema, modes, a.json):
                return 1
            database_errors = database_checks(conn, a.schema)
    # the skeleton's own rules (an import's CHECKs and inclusions) are kept as they are (#26);
    # the relations the model adds to the skeleton are written after its own (#28)
    result = generate(requirements, skeleton, client, a.max_repairs, syntax=a.syntax,
                      fixed_rules=data.get("rules") or [], database_errors=database_errors)
    if a.transcript:
        Path(a.transcript).write_text(json.dumps(
            {"result": result.to_dict(), "spec_terse": _terse_lines(result.spec),
             "exchanges": [{"name": x.request.name, "system": x.request.system, "user": x.request.user,
                            "response": x.response, "usage": x.usage} for x in getattr(client, "exchanges", [])]},
            indent=1, default=str))
    if a.out and result.spec is not None:
        from pydantic import ValidationError

        from mls.spec import is_terse, spec_to_json
        from mls.spec.model import Spec
        from mls.terse import render

        try:  # as written (`in` lists kept), not as the checker expanded it
            out = Spec.model_validate({**skeleton, "relations": {**(skeleton.get("relations") or {}), **result.relations},
                                       "rules": result.rules, "properties": result.properties})
        except ValidationError:
            out = result.spec
        Path(a.out).write_text(render(out) if is_terse(a.out) else spec_to_json(out))
    if a.json:
        print(json.dumps(result.to_dict(), indent=1, default=str))
        return 0 if result.status == "proved" else 1
    print(f"status: {result.status} after {result.repair_rounds} repair round(s)")
    for st in result.steps:
        print(f"  {st.stage}: {st.detail}")
    if result.spec is not None and result.relations:
        print("\n# Relations added to the schema (for approval)")
        for n in result.relations:
            print(f"- {n}: {english.relation_line(result.spec, n)}")
    if result.spec is not None:
        print("\n# Properties (for approval)")
        for p in result.spec.properties:
            print(f"- {p.id} ({result.verdicts.get(p.id, '?')}): {english.prop(result.spec, p)}")
    if result.errors:
        print("\n# Errors")
        for e in result.errors:
            print(f"- {e}")
    if result.escalations:
        print("\n# Needs a human decision (the rules and a property disagree)")
        for e in result.escalations:
            print(f"- {e}")
    for k, v in result.notes.items():
        print(f"\nnotes from the {k} pass: {v}")
    return 0 if result.status == "proved" else 1


def main(argv: list[str] | None = None) -> int:
    from mls import __version__

    ap = argparse.ArgumentParser(prog="mls", description=__doc__)
    ap.add_argument("--version", action="version", version=f"mls {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("check", help="validate, typecheck and fragment-check a spec")
    p.add_argument("spec")
    p.add_argument("--dsn", help="also verify the adopted tables against this database's catalog")
    p.add_argument("--schema", default="public")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_check)

    p = sub.add_parser("fmt", help="convert a spec between the JSON and the terse syntax; the other syntax "
                                   "by default, `--to terse` on a .mls file formats it")
    p.add_argument("spec")
    p.add_argument("--to", choices=["json", "terse"])
    p.add_argument("--out")
    p.set_defaults(fn=cmd_fmt)

    p = sub.add_parser("schema", help="print the JSON Schema of the spec language")
    p.set_defaults(fn=cmd_schema)

    p = sub.add_parser("prove", help="prove the spec's properties")
    p.add_argument("spec")
    p.add_argument("--format", choices=["md", "json"], default="md")
    p.add_argument("--out")
    p.add_argument("--timeout", type=int, default=20, help="seconds per obligation")
    p.add_argument("--all", action="store_true",
                   help="every refuted obligation and every table an assumption names (by default a property "
                        "shows its unconditional refutations and at most 5 in all, and counts the rest)")
    p.add_argument("--fail-on", action="append", metavar="refuted[:LEVEL]", type=_refuted_gate,
                   help="exit 2 only when a refutation of this level or above (unconditional, conditional, "
                        "opaque) is found, or a verdict is unknown; repeatable, e.g. --fail-on refuted:unconditional")
    _pack_args(p, "adds its property templates to the spec's and orders the report")
    p.set_defaults(fn=cmd_prove)

    p = sub.add_parser("compile", help="compile the spec to DDL")
    p.add_argument("spec")
    p.add_argument("--out")
    p.add_argument("--schema", default="public", help="the schema the tables are in: the script runs there")
    p.set_defaults(fn=cmd_compile)

    p = sub.add_parser("lint", help="findings about the policy set (exposure, bypass, membership, claim, definer, opaque, "
                                    "contradiction, subsumption, redundancy, coverage) and leakproof warnings, "
                                    "ordered and annotated by a content pack; never verdicts")
    p.add_argument("spec")
    p.add_argument("--dsn", help="read the leakproof operators from the server and report its bypass paths and its "
                                       "SECURITY DEFINER functions that do not pin search_path")
    p.add_argument("--schema", default="public")
    p.add_argument("--shared", type=int, default=20, metavar="N",
                   help="report an opaque block's SQL shared by at least N tables once (default 20)")
    p.add_argument("--all", action="store_true",
                   help="every finding and warning (by default a kind shows at most 5 lines)")
    p.add_argument("--fail-on", action="append", metavar="KIND[:LEVEL]",
                   help="exit 2 when a finding of this kind (at this level or above: unconditional, conditional, "
                        "opaque) is found, for CI; repeatable, e.g. --fail-on exposure:unconditional (default: the "
                        "pack's)")
    p.add_argument("--pack", action="append", metavar="NAME|FILE",
                   help="the content pack that orders the findings and adds hints, checklists and fix lines: a "
                        "built-in name or a .toml file; repeatable; 'none' for the engine's facts alone (default: "
                        "default)")
    p.add_argument("--timeout", type=int, default=20, help="per-question solver timeout in seconds")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_lint)

    p = sub.add_parser("test", help="differential test against real Postgres (Docker or --dsn)")
    p.add_argument("spec")
    p.add_argument("--dsn", help="superuser DSN; without it, Docker containers are started")
    p.add_argument("--versions", help="comma-separated Postgres major versions (default 15,16,17,18)")
    p.add_argument("--dbname", default="mls_difftest")
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--rows", type=int, default=25)
    p.add_argument("--contexts", type=int, default=12)
    p.add_argument("--ops", type=int, default=20)
    p.add_argument("--explain", action="store_true", help="also run EXPLAIN checks at --scale rows")
    p.add_argument("--scale", type=int, default=1_000_000)
    p.add_argument("--meanings", action="store_true",
                   help="instead, compare each opaque block's declared meaning with its SQL in the database "
                        "--dsn names (a schema-only copy of yours: rows are written, then rolled back)")
    p.set_defaults(fn=cmd_test)

    p = sub.add_parser("explain", help="render the rules and properties in plain English")
    p.add_argument("spec")
    p.add_argument("--terse", action="store_true",
                   help="the terse one-line-per-item rendering instead of English (for reading, not input)")
    p.add_argument("--grouped", action="store_true",
                   help="a rule that applies to several tables, or is the same on several tables, once")
    p.add_argument("--all", action="store_true",
                   help="name every table in every list and every table assumption (by default a long list "
                        "is a count and the first five, and each kind of assumption shows five lines)")
    p.set_defaults(fn=cmd_explain)

    p = sub.add_parser("diff", help="access diff between two spec versions, with scenarios")
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("--format", choices=["md", "json"], default="md")
    p.add_argument("--out")
    p.add_argument("--timeout", type=int, default=20, help="seconds per obligation")
    p.set_defaults(fn=cmd_diff)

    p = sub.add_parser("migrate", help="DDL that takes a database from the old spec to the new one")
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("--format", choices=["sql", "json"], default="sql")
    p.add_argument("--out")
    p.add_argument("--allow-destructive", action="store_true", help="include DROP COLUMN / DROP TABLE")
    p.add_argument("--schema", default="public", help="the schema the tables are in: the script runs there")
    p.set_defaults(fn=cmd_migrate)

    p = sub.add_parser("preflight", help="count existing rows the new spec's constraints would reject")
    p.add_argument("new")
    p.add_argument("--old", help="the deployed spec (only new or changed constraints are checked)")
    p.add_argument("--dsn", required=True)
    p.add_argument("--schema", default="public")
    p.add_argument("--samples", type=int, default=5)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_preflight)

    p = sub.add_parser("drift", help="compare the live catalog with a shadow deploy of the spec")
    p.add_argument("spec")
    p.add_argument("--dsn", required=True)
    p.add_argument("--schema", default="public")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_drift)

    p = sub.add_parser("status", help="governance status per table: ungoverned, refuted, opaque, unproved or proved")
    p.add_argument("spec")
    p.add_argument("--dsn", help="also read the live catalog: RLS state, missing tables, tables outside the spec")
    p.add_argument("--schema", default="public")
    p.add_argument("--timeout", type=int, default=20, help="per-obligation solver timeout in seconds")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_status)

    p = sub.add_parser("roles", help="what each role reaches: tables it reads and writes, every row or some, "
                                     "through opaque blocks, and the roles that bypass row level security")
    p.add_argument("spec")
    p.add_argument("--role", help="list the tables this role reaches, each command with how")
    p.add_argument("--dsn", help="also read the database: the functions each role can call that run as an owner "
                                 "who bypasses a table's policies, what they read and write, and their filters")
    p.add_argument("--schema", default="public")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_roles)

    p = sub.add_parser("depends", help="whether each role's access depends on a column: for every governed table "
                                       "with it, per command, can two rows that differ only in that column be "
                                       "one admitted and the other not")
    p.add_argument("spec")
    p.add_argument("--column", required=True)
    p.add_argument("--role", action="append", help="only this role (repeatable; default every role the "
                                                   "policies bind)")
    p.add_argument("--command", action="append", choices=["select", "insert", "update", "delete"],
                   help="only this command (repeatable)")
    p.add_argument("--all", action="store_true", help="name every table, not a count and the first five")
    p.add_argument("--dsn", help="also read the database: the functions that reach these tables without their "
                                 "policies, and whether their filters compare the column")
    p.add_argument("--schema", default="public")
    p.add_argument("--timeout", type=int, default=20, help="per-question solver timeout in seconds")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_depends)

    p = sub.add_parser("suggest", help="starter properties for the spec: no_access for each role with no current "
                                       "user, least_privilege as granted today, tenant_isolation where a policy "
                                       "reads a membership")
    p.add_argument("spec")
    p.add_argument("--out", help="write the spec with the suggestions appended (.mls terse, else JSON)")
    p.add_argument("--strict", action="store_true",
                   help="no_access without exceptions (refuted where the role reaches rows today), not a baseline")
    p.add_argument("--timeout", type=int, default=20, help="per-question solver timeout in seconds")
    p.add_argument("--json", action="store_true")
    _pack_args(p, "chooses what to propose and adds its property templates")
    p.set_defaults(fn=cmd_suggest)

    p = sub.add_parser("import", help="write a spec from a live schema: tables adopted, policies lifted into the "
                                      "fragment where the lifter reads them, opaque otherwise")
    p.add_argument("--dsn", required=True)
    p.add_argument("--schema", default="public")
    p.add_argument("--role", action="append", help="app role (repeatable); default: the roles the policies and grants name")
    p.add_argument("--policies", choices=["keep", "discard"], default="keep",
                   help="keep: lift the existing policies (default); discard: a skeleton for a takeover, every "
                        "table adopted, no policy imported (each listed in the notes)")
    p.add_argument("--observe", action="append", metavar="T1,T2",
                   help="with --policies discard: tables to leave observed (repeatable, comma-separated)")
    p.add_argument("--out", help="write the spec here (default: stdout); the notes go to stderr")
    p.add_argument("--fold", action="store_true",
                   help="write a rule that is the same on several tables once, as a rule applying to those tables")
    p.add_argument("--suggest-properties", action="store_true",
                   help="append starter properties, as mls suggest does")
    p.add_argument("--json", action="store_true", help="print {spec, notes} as JSON")
    p.set_defaults(fn=cmd_import)

    p = sub.add_parser("eval", help="run eval cases (expected verdicts of reference specs; --llm runs the loop)")
    p.add_argument("cases", nargs="+")
    p.add_argument("--llm", action="store_true", help="generate specs from the requirements with the LLM loop and grade them")
    p.add_argument("--repair", action="store_true", help="with --llm: start from the case's reference rules (repair benchmark)")
    p.add_argument("--mutate", metavar="DIR", help="write solver-graded synthetic mutants of the cases to DIR")
    p.add_argument("--model", default="claude-opus-5-5")
    p.add_argument("--effort", default="high")
    p.add_argument("--max-repairs", type=int, default=3)
    p.add_argument("--syntax", choices=["json", "terse"], default="terse",
                   help="with --llm: what the passes answer in (terse: the prompt carries the grammar, json: the JSON Schema)")
    p.add_argument("--transcripts", metavar="DIR", help="with --llm: write one transcript per case")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_eval)

    p = sub.add_parser("generate", help="write a spec from requirements with the LLM loop")
    p.add_argument("requirements", help="text file of business requirements, or - for stdin")
    p.add_argument("--skeleton", required=True, help="spec (or skeleton) JSON giving identity, roles, tables, relations")
    p.add_argument("--out", help="write the generated spec here (.mls for the terse syntax, else JSON)")
    p.add_argument("--model", default="claude-opus-5-5")
    p.add_argument("--effort", default="high")
    p.add_argument("--max-repairs", type=int, default=3)
    p.add_argument("--syntax", choices=["json", "terse"], default="terse",
                   help="what the passes answer in (terse: the prompt carries the grammar, json: the JSON Schema)")
    p.add_argument("--transcript", help="write the full prompt/answer transcript here")
    p.add_argument("--dsn", help="also check every spec against this database's own foreign keys and triggers "
                                 "(a key cycle an inclusion closes, a clashing delete action, a trigger a column "
                                 "guard must fire before), and repair what that finds")
    p.add_argument("--schema", default="public")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_generate)

    a = ap.parse_args(argv)
    try:
        return a.fn(a)
    except ModuleNotFoundError as e:
        module = (e.name or "").split(".")[0]
        if module not in _EXTRAS:
            raise
        what, extra, other = _EXTRAS[module]
        print(f"mls {a.cmd}: {what} needs the Python package '{module}', which is not installed\n"
              f"  fix: install mls with the '{extra}' extra: uv tool install --force "
              f"'mls[{extra}] @ git+https://github.com/neptunestation-org/more_ls@<release tag>' "
              f"(from a clone: uv sync --extra {extra}){other}", file=sys.stderr)
        return 1
    except OSError as e:  # #165: a spec or file that cannot be read or written is one line, not a traceback
        if e.filename is None:
            raise
        why = {FileNotFoundError: "no such file", IsADirectoryError: "is a directory",
               PermissionError: "permission denied"}.get(type(e), (e.strerror or str(e)).lower())
        print(f"mls: {e.filename}: {why}", file=sys.stderr)
        return 1


# The import name of an optional dependency -> (what needs it, the extra that installs it, another way).
_EXTRAS = {
    "testcontainers": ("starting Postgres in Docker", "docker", "; or pass --dsn of a server you provide"),
    "anthropic": ("the LLM loop", "llm", ""),
}


if __name__ == "__main__":
    sys.exit(main())
