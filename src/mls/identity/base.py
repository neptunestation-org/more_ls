"""Identity adapters (D1, SEMANTICS §6): map context names to SQL expressions and state the
trust assumption that every proof report repeats."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from mls.spec.model import CONTEXT_NOW, Spec

SQL_TYPE = {"int": "integer", "bigint": "bigint", "text": "text", "bool": "boolean", "timestamp": "timestamptz",
            "date": "date", "time": "time", "uuid": "uuid", "citext": "citext", "numeric": "numeric"}


def ctx_type_sql(cv) -> str:
    """A context value's SQL type: an enum value's is its Postgres type, quoted (#89); an array
    value's is its element type's array (#121)."""
    from mls.sqltext import q

    return (q(cv.enum) if cv.type == "enum" else SQL_TYPE[cv.type]) + ("[]" if cv.array else "")


def setting_text(cv, value) -> str:
    """The text a harness setting holds for a context value: Postgres's own input form (an array's
    `{"a",NULL}`, #121), quoted for a SQL string literal."""
    if cv.type == "bool" and not cv.array:
        return "true" if value else "false"
    if cv.array:
        value = "{" + ",".join("NULL" if x is None else '"' + str(x).replace("\\", "\\\\").replace('"', '\\"') + '"'
                               for x in value) + "}"
    return str(value).replace("'", "''")


class Adapter(ABC):
    name: str
    assumption: str
    # Roles the platform creates and grants by default privileges (D55).  The deploy revokes every
    # privilege on governed tables and MLS functions from those the spec does not use, except the
    # trusted ones: roles the platform gives BYPASSRLS on purpose, which every proof report names
    # and whose privileges drift does not compare (they bypass the policies whatever they hold).
    platform_roles: tuple[str, ...] = ()
    trusted_roles: tuple[str, ...] = ()
    trusted_note: str = ""
    # #68: the platform's own service roles.  They log in and reach rows through their own rules,
    # which a spec states and the compiler keeps, but they can act as a trusted role (become one,
    # or create roles), so no upper bound holds for them and the deploy never alters them.
    service_roles: tuple[str, ...] = ()
    service_note: str = ""
    def __init__(self, spec: Spec):
        self.spec = spec

    def ctx_sql(self, name: str) -> str:
        """SQL expression for a context value, wrapped as an InitPlan (constant per statement)."""
        if name == CONTEXT_NOW:
            return "(select now())"
        cv = self.spec.identity.context[name]
        return self._ctx_sql(name, cv.source, ctx_type_sql(cv))

    def claim_trust(self, source: str) -> tuple[str, str, list[str]] | None:
        """#154: whether a context value's source is a claim the user influences: ("client", what it is,
        []) for one the user sets directly, ("settings", what it is, the settings to verify) for one
        that is sound only under the identity service's settings; None for one it vouches for."""
        return None

    def sql_claims(self, sql: str) -> list[str]:
        """#154: the claim sources an opaque block's SQL reads directly (not through a context value)."""
        return []

    @classmethod
    def unstated_availability(cls, roles, cv) -> list[tuple[str, str]]:
        """#98: (role, why) for each role of the spec whose sessions the platform starts without the
        context value by default, where the value does not say whether that role's sessions have it.
        The checker refuses those, and import declares them, as an assumption it names."""
        return []

    @abstractmethod
    def _ctx_sql(self, name: str, source: str, sql_type: str) -> str: ...

    # --- differential-test harness hooks (plain Postgres stands in for the real environment)
    @abstractmethod
    def harness_setup_sql(self, spec: Spec) -> list[str]:
        """Statements (run once as superuser) that make the adapter's SQL work on plain Postgres."""

    @abstractmethod
    def harness_context_sql(self, role: str, ctx: dict[str, Any]) -> list[str]:
        """Statements to run inside a transaction so the session carries `ctx` for `role`."""

    @abstractmethod
    def harness_user_values(self, n: int) -> list[Any]:
        """n distinct identity values for the user context (uuid strings or role names)."""

    @abstractmethod
    def user_context_name(self) -> str | None:
        """The context name that identifies the user (auth.uid / current_user), if declared."""


def bounded_roles(spec: Spec) -> list[str]:
    """The roles an upper bound speaks for (#68): the spec's roles but the platform's service roles."""
    service = get_adapter(spec).service_roles
    return [r for r in spec.roles if r not in service]


def adapter_class(name: str) -> type[Adapter]:
    from mls.identity.pg_roles import PgRolesAdapter
    from mls.identity.session_setting import SessionSettingAdapter
    from mls.identity.supabase import SupabaseAdapter
    from mls.identity.trusted_function import TrustedFunctionAdapter

    return {"supabase": SupabaseAdapter, "pg_roles": PgRolesAdapter, "session_setting": SessionSettingAdapter,
            "trusted_function": TrustedFunctionAdapter}[name]


def get_adapter(spec: Spec) -> Adapter:
    return adapter_class(spec.identity.adapter)(spec)
