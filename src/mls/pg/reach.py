"""#110: what a foreign trigger reads and writes with the caller's privileges, and the privileges the
deploy takes away.

The deploy grants a role on a governed table only what its rules use (`compile.column.privileges`).
A trigger the spec does not declare, whose function is not SECURITY DEFINER, runs its statements as
the role that fired it: a write to another table that the role lost the privilege for fails the
whole statement with `permission denied`, though the proofs (which never see that trigger) say the
statement is allowed.  And a privilege the role holds today with no policy that admits a row (a read
that returns nothing, an INSERT ... SELECT that inserts nothing) turns from an empty result into an
error.  Neither changes which rows anyone can reach, so the diff shows neither: drift reports the
first as `hardening`, preflight both as notes, import notes the triggers.

The body is read with a scan for the statements that need a privilege (`insert into t`, `update t`,
`delete from t`, `from t` / `join t`), matched against the governed tables only: a statement on any
other table needs privileges the deploy never touches.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

import psycopg

from mls.compile.column import COMMANDS, privileges
from mls.compile.hardening import platform_table_revokes
from mls.identity import get_adapter
from mls.pg.catalog import without_comments
from mls.spec.model import Spec

INVOKER_TRIGGERS = """
select c.relname, t.tgname, pg_get_triggerdef(t.oid),
       case when pn.nspname = %(schema)s then quote_ident(p.proname)
            else quote_ident(pn.nspname) || '.' || quote_ident(p.proname) end, p.prosrc
from pg_trigger t join pg_class c on c.oid = t.tgrelid join pg_namespace n on n.oid = c.relnamespace
join pg_proc p on p.oid = t.tgfoid join pg_namespace pn on pn.oid = p.pronamespace
where n.nspname = %(schema)s and not t.tgisinternal and not p.prosecdef
order by 1, 2
"""


@dataclass(frozen=True)
class Trigger:
    table: str
    name: str
    definition: str
    function: str   # as SQL spells it from the schema (quoted where needed, qualified when in another schema)
    body: str


def invoker_triggers(conn: psycopg.Connection, schema: str) -> list[Trigger]:
    """Every trigger on a table of `schema` whose function runs as the caller."""
    return [Trigger(*r) for r in conn.execute(INVOKER_TRIGGERS, {"schema": schema}).fetchall()]


def trigger_events(definition: str) -> set[str]:
    """The commands that fire a trigger, from `pg_get_triggerdef` (`AFTER INSERT OR UPDATE OF c ON t`)."""
    m = re.search(r"\b(?:BEFORE|AFTER|INSTEAD OF)\s+(.*?)\s+ON\s", definition)
    return {e.lower() for e in re.findall(r"\b(INSERT|UPDATE|DELETE)\b", m.group(1))} if m else set()


_IDENT = r'(?:"(?:[^"]|"")+"|[a-z_][\w$]*)'
_NAME = rf"({_IDENT})(?:\s*\.\s*({_IDENT}))?"


def _plain(body: str) -> str:
    """The body without comments and string literals, lower-cased outside quoted identifiers."""
    body = without_comments(body)  # #170: a `--` inside a string is no comment
    body = re.sub(r"'(?:[^']|'')*'", "''", body)
    return re.sub(r'"(?:[^"]|"")+"|[^"]+', lambda m: m.group(0) if m.group(0).startswith('"') else m.group(0).lower(),
                  body)


def _unquote(i: str) -> str:
    return i[1:-1].replace('""', '"') if i.startswith('"') else i


def body_reach(body: str, tables: set[str], schema: str) -> dict[str, set[str]]:
    """The privileges a function body's statements need on `tables`: table -> commands.  An UPDATE
    or DELETE with a WHERE also reads (SELECT on the columns it tests)."""
    text = _plain(body)
    out: dict[str, set[str]] = {}

    def table(m: re.Match) -> str | None:
        a, b = m.group(1), m.group(2)
        if b is not None and _unquote(a) != schema:
            return None
        t = _unquote(b if b is not None else a)
        return t if t in tables else None

    for kw, cmd in ((r"insert\s+into", "insert"), (r"update(?:\s+only)?", "update"), (r"delete\s+from(?:\s+only)?", "delete")):
        for m in re.finditer(rf"\b{kw}\s+{_NAME}", text):
            t = table(m)
            if t is None:
                continue
            out.setdefault(t, set()).add(cmd)
            if cmd != "insert" and re.search(r"\bwhere\b", text[m.end():].split(";", 1)[0]):
                out[t].add("select")
    for m in re.finditer(rf"\b(?:from|join)(?:\s+only)?\s+{_NAME}", text):
        if re.search(r"\bdelete\s*$", text[:m.start()]):
            continue
        t = table(m)
        if t is not None:
            out.setdefault(t, set()).add("select")
    return out


def _roles(spec: Spec) -> list[str]:
    a = get_adapter(spec)
    return [r for r in spec.roles if r not in a.trusted_roles and r not in a.service_roles]


@dataclass(frozen=True)
class LostWrite:
    """A role fires `trigger` but lacks `missing` on `target` after the deploy."""
    trigger: Trigger
    role: str
    events: tuple[str, ...]
    target: str
    missing: tuple[str, ...]

    def __str__(self) -> str:
        t = self.trigger
        verbs = {"select": "reads", "insert": "inserts into", "update": "updates", "delete": "deletes from"}
        does = " and ".join(verbs[c] for c in self.missing)
        cmd = self.missing[0]
        clause = "using false" if cmd in ("select", "delete") else "check false"
        return (f"trigger {t.name} on {t.table} runs {t.function}() as the caller, and it {does} table "
                f"{self.target}: {self.role} fires it (on {' or '.join(self.events)}) but has no "
                f"{', '.join(self.missing)} privilege on {self.target} under the spec, so the statement fails "
                f"with permission denied (fix: alter function {t.function}() security definer, so that it runs "
                f"as its owner, or give {self.role} {'an' if cmd[0] in 'iu' else 'a'} {cmd} policy on {self.target} that admits no row "
                f"({clause}), which keeps the privilege)")


def lost_writes(spec: Spec, triggers: list[Trigger], schema: str = "public",
                own: frozenset[tuple[str, str]] = frozenset()) -> list[LostWrite]:
    """The foreign invoker triggers on governed tables that a role of the spec fires and whose body
    needs a privilege on a governed table the spec does not give that role.  `own` are the spec's
    own triggers, (table, name)."""
    governed = set(spec.governed())
    after = privileges(spec)
    out: list[LostWrite] = []
    for tg in triggers:
        if tg.table not in governed or (tg.table, tg.name) in own or tg.function.startswith("mls_"):
            continue
        events = trigger_events(tg.definition)
        reach = body_reach(tg.body, governed, schema)
        if not events or not reach:
            continue
        for r in _roles(spec):
            fires = tuple(e for e in COMMANDS if e in events and e in after.get((r, tg.table), {}))
            if not fires:
                continue
            for target, cmds in sorted(reach.items()):
                held = after.get((r, target), {})
                missing = tuple(c for c in COMMANDS if c in cmds and c not in held)
                if missing:
                    out.append(LostWrite(tg, r, fires, target, missing))
    return out


def trigger_note(tg: Trigger, reach: dict[str, set[str]]) -> str:
    """Import's note on a foreign invoker trigger that touches a governed table."""
    parts = "; ".join(f"{', '.join(c for c in COMMANDS if c in cmds)} on {t}" for t, cmds in sorted(reach.items()))
    return (f"trigger {tg.name} on {tg.table} runs {tg.function}() as the caller, which needs {parts}: the "
            f"deploy grants a role only what its rules use, so a role that fires it without those privileges "
            f"fails with permission denied (make the function SECURITY DEFINER, or give the role a policy for "
            f"each command; preflight and drift name the roles)")


LIVE_ACCESS = """
select c.relname, c.relrowsecurity,
       array(select distinct coalesce(nullif(x.grantee, 0)::regrole::text, 'public') || ' ' || lower(x.privilege_type)
             from aclexplode(c.relacl) x
             union
             select distinct coalesce(nullif(x.grantee, 0)::regrole::text, 'public') || ' ' || lower(x.privilege_type)
             from pg_attribute a, aclexplode(a.attacl) x
             where a.attrelid = c.oid and a.attnum > 0 and not a.attisdropped),
       array(select p.polcmd::text || ' ' || coalesce((select string_agg(r.rolname, ',') from pg_roles r
                                                  where r.oid = any (p.polroles)), 'public')
             from pg_policy p where p.polrelid = c.oid and p.polpermissive)
from pg_class c join pg_namespace n on n.oid = c.relnamespace
where n.nspname = %(schema)s and c.relname = any (%(tables)s) and c.relkind in ('r', 'p')
"""

_POLCMD = {"r": "select", "a": "insert", "w": "update", "d": "delete"}


def silent_revokes(conn: psycopg.Connection, spec: Spec, schema: str) -> list[str]:
    """The privileges the deploy revokes on a governed table where today no permissive policy admits
    the role for that command (RLS on): a statement that matches no row now fails with permission
    denied.  One note per (table, role)."""
    tables = list(spec.governed())
    after = privileges(spec)
    roles = set(_roles(spec)) | set(platform_table_revokes(spec)) | {"public"}
    notes = []
    for table, rls, acl, pols in sorted(conn.execute(LIVE_ACCESS, {"schema": schema, "tables": tables}).fetchall()):
        if not rls:
            continue
        held: dict[str, set[str]] = {}
        for e in acl:
            who, cmd = e.rsplit(" ", 1)
            held.setdefault(who.strip('"'), set()).add(cmd)
        admitted: dict[str, set[str]] = {}
        for p in pols:
            cmd, who = p.split(" ", 1)
            for w in who.split(","):
                admitted.setdefault(w, set()).update(COMMANDS if cmd == "*" else {_POLCMD[cmd]})
        for r in sorted(roles & set(held)):
            lost = [c for c in COMMANDS if c in held[r] and c not in after.get((r, table), {})
                    and c not in admitted.get(r, set()) | admitted.get("public", set())]
            if lost:
                notes.append(f"table '{table}': the deploy revokes {', '.join(lost)} from {r}, which no policy "
                             f"admits today: a statement of {r}'s that matches no row there now fails with "
                             f"permission denied instead (an application may treat the error differently)")
    return notes


_TRIGGER_DEF = re.compile(r"create (?:constraint )?trigger (?P<name>\S+) (?P<timing>before|after|instead of) "
                          r"(?P<events>.+?) on \S+ .*?(?P<level>for each (?:row|statement)).*? execute "
                          r"(?:function|procedure) (?P<function>[\w.\"$]+)\(", re.IGNORECASE | re.DOTALL)


def trigger_head(definition: str) -> str | None:
    """#170: a trigger's definition (`pg_get_triggerdef`, schema stripped) as the assumption spells its
    start: `name after insert or update of a for each row executes f()`."""
    m = _TRIGGER_DEF.match(" ".join(definition.split()))
    if m is None:
        return None
    events = " ".join(m["events"].lower().split())
    return f"{m['name']} {m['timing'].lower()} {events} {m['level'].lower()} executes {m['function']}()"


def trigger_assumption(definition: str, definer: bool, body: str, tables: set[str], schema: str) -> str | None:
    """#170: the whole assumption: the head, ` definer` for a SECURITY DEFINER function, and `writes`
    the governed tables its body inserts into, updates or deletes from."""
    head = trigger_head(definition)
    if head is None:
        return None
    writes = sorted(t for t, cmds in body_reach(body, tables, schema).items() if cmds & {"insert", "update", "delete"})
    return head + (" definer" if definer else "") + (f" writes {', '.join(writes)}" if writes else "")
