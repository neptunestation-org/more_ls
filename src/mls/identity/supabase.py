"""Supabase adapter: identity from auth.uid() and auth.jwt() claims, always as InitPlans."""
from __future__ import annotations

import json
import uuid
from typing import Any

from mls.identity.base import Adapter
from mls.sqltext import q
from mls.spec.model import Spec


# the claims of Supabase's anon key (its own JWT, signed by the project)
ANON_KEY_CLAIMS = frozenset({"iss", "ref", "role", "iat", "exp"})


# #154: the Auth settings an email or phone claim is sound under (a session's address is one its
# user owns only if every way of getting a session proves it)
CONTACT_CHECKLIST = [
    "email confirmation is required before a new user can sign in (Auth > Providers > Email > Confirm email)",
    "every external OAuth or SSO provider enabled verifies the addresses it passes on",
    "secure email change is on, so a changed address is confirmed by both the old and the new one",
    "no server code creates users with email_confirm set for addresses it has not checked",
]
_CLAIM_IN_SQL = [  # (pattern, the claim source it reads)
    (r"\bauth\.email\s*\(\s*\)", "jwt.claims.email"),
    (r"->>?\s*'email'", "jwt.claims.email"),
    (r"->>?\s*'phone'", "jwt.claims.phone"),
    (r"->\s*'user_metadata'|\braw_user_meta_data\b", "jwt.claims.user_metadata"),
]


def claim_sql(path: str, flatten: bool = False) -> str:
    """#120: the claim at a dotted path, as text: `auth.jwt() -> 'app_metadata' ->> 'role'`.  The checker
    admits only names as its steps, so none needs quoting.  `flatten` is the mutation that reads the
    whole path as one top-level claim's name."""
    *outer, last = [path] if flatten else path.split(".")
    return "auth.jwt()" + "".join(f" -> '{k}'" for k in outer) + f" ->> '{last}'"


class SupabaseAdapter(Adapter):
    name = "supabase"
    platform_roles = ("anon", "authenticated", "service_role")
    trusted_roles = ("service_role",)
    trusted_note = ("service_role has BYPASSRLS (Supabase's backend key) and is trusted: it reads and "
                    "writes every row whatever the policies say")
    service_roles = ("authenticator", "supabase_auth_admin")
    service_note = ("authenticator (the API's login, which can become service_role) and "
                    "supabase_auth_admin (the auth service, which can create roles) are the platform's "
                    "service roles and are trusted: their own rules are deployed and what they must be "
                    "able to do is proved, but no property bounds what they can reach, and the deploy "
                    "never alters them")
    assumption = ("Clients reach the database only through Supabase's API layer, which verifies "
                  "the JWT before setting request.jwt.claims; direct database connections by "
                  "untrusted clients are out of scope.")

    def claim_trust(self, source: str) -> tuple[str, str, list[str]] | None:
        """`user_metadata` is the user's own (`auth.updateUser({data})` writes it); `email` and `phone`
        are as sound as the Auth settings that decide who gets a session with an address.
        `app_metadata` is set only by the server."""
        claim = source[len("jwt.claims."):] if source.startswith("jwt.claims.") else None
        if claim is None:
            return None
        if claim.split(".")[0] == "user_metadata":
            return ("client", f"the {claim} claim, which a signed-in user sets themselves "
                              f"(supabase.auth.updateUser writes user_metadata)", [])
        if claim in ("email", "phone"):
            return ("settings", f"the session's {claim} address", CONTACT_CHECKLIST)
        return None

    def sql_claims(self, sql: str) -> list[str]:
        import re

        found = [src for pat, src in _CLAIM_IN_SQL[3:] if re.search(pat, sql, re.I)]
        # a field of user_metadata named email is user_metadata, not the session's address
        rest = re.sub(r"'user_metadata'\s*->>?\s*'\w+'", "", sql, flags=re.I)
        return [src for pat, src in _CLAIM_IN_SQL[:3] if re.search(pat, rest, re.I)] + found

    @classmethod
    def unstated_availability(cls, roles, cv) -> list[tuple[str, str]]:
        """#98: Supabase's API serves a request without a user's token as `anon` (PostgREST's anonymous
        role, as Supabase configures it), whose key carries only its own claims: no `sub`, so
        auth.uid() is NULL, and no claim the auth service adds."""
        if "anon" not in roles or cv.optional or "anon" in cv.unset_for or "anon" in cv.optional_for:
            return []
        if cv.source == "auth.uid":
            return [("anon", "Supabase starts anon's sessions with its anon key, which has no user, so "
                             "auth.uid() is NULL there")]
        claim = cv.source[len("jwt.claims."):]
        if cv.source.startswith("jwt.claims.") and claim not in ANON_KEY_CLAIMS:
            return [("anon", f"Supabase starts anon's sessions with its anon key, which carries no "
                             f"'{claim}' claim")]
        return []

    def _ctx_sql(self, name: str, source: str, sql_type: str) -> str:
        if source == "auth.uid":
            return "(select auth.uid())"
        return f"(select ({claim_sql(source[len('jwt.claims.'):])})::{sql_type})"

    def user_context_name(self) -> str | None:
        for n, cv in self.spec.identity.context.items():
            if cv.source == "auth.uid":
                return n
        return None

    # Supabase's own definitions (supabase/postgres, migrations 20210809183423 / 20211124212715)
    def harness_setup_sql(self, spec: Spec) -> list[str]:
        return [
            "create schema if not exists auth",
            """create or replace function auth.jwt() returns jsonb language sql stable as $$
                 select coalesce(
                   nullif(current_setting('request.jwt.claim', true), ''),
                   nullif(current_setting('request.jwt.claims', true), '')
                 )::jsonb $$""",
            """create or replace function auth.uid() returns uuid language sql stable as $$
                 select coalesce(
                   nullif(current_setting('request.jwt.claim.sub', true), ''),
                   (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')
                 )::uuid $$""",
            *[f"grant usage on schema auth to {q(r)}; grant execute on function auth.jwt(), auth.uid() to {q(r)}"
              for r in spec.roles],
        ]

    def harness_context_sql(self, role: str, ctx: dict[str, Any]) -> list[str]:
        claims: dict[str, Any] = {}
        for n, cv in self.spec.identity.context.items():
            if ctx.get(n) is None:  # #75: an optional value the caller lacks: no claim
                continue
            if cv.source == "auth.uid":
                claims["sub"] = str(ctx[n])
            else:  # #120: a nested claim is an object in the token
                *outer, last = cv.source[len("jwt.claims."):].split(".")
                at = claims
                for k in outer:
                    at = at.setdefault(k, {})
                at[last] = ctx[n]
        j = json.dumps(claims).replace("'", "''")
        return [f"select set_config('request.jwt.claims', '{j}', true)", f"set local role {q(role)}"]

    def harness_user_values(self, n: int) -> list[Any]:
        return [str(uuid.UUID(int=i + 1)) for i in range(n)]
