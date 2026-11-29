"""
Authorisation dependencies.

Default-deny: every route declares what it needs. tests/test_routes_declare_
permissions.py asserts that no route slips through undeclared, which is what
keeps this true six weeks from now.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone

from fastapi import Depends, Header, HTTPException, Request

from ..crypto import sha256
from ..db import one, query


def client_ip(request: Request) -> str | None:
    """
    The caller's address, or None when there isn't a usable one.

    `sessions.ip` and `audit_log.ip` are both `inet`, so anything that is not
    a parseable address makes Postgres reject the INSERT. The login path used
    to substitute the literal string "?" when the ASGI server supplied no
    client — which every ASGI server is permitted to do — and that turned a
    missing address into a 500 on sign-in.

    NULL is the honest answer to "where did this come from" when we do not
    know, and it is what the column already allows.
    """
    client = getattr(request, "client", None)
    host = getattr(client, "host", None) if client else None
    if not host:
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return None
    return host

# Routes that carry no session. Every one of them authenticates by another
# means — an agent's HMAC signature, or a single-use invite token — and this
# set is the list a reviewer should be able to check in one glance.
#
# Nothing reads it at runtime: each route declares its own dependency, which
# is what actually enforces access. Keeping the list accurate matters anyway,
# because it is the inventory of the ways into this system that do not
# involve signing in.
PUBLIC_PATHS = {
    "/api/v1/enroll", "/api/v1/ingest", "/api/v1/ping",
    # Agents dial out for work and report results over the same HMAC path
    # they use for ingest. /jobs/{id}/result is prefix-matched.
    "/api/v1/jobs/pull", "/api/v1/jobs/*/result",
    "/api/v1/auth/login", "/healthz",
    # Activation is two calls, both made by someone who by definition has no
    # session yet. The invite token is the credential; it is single-use,
    # expiring, and only its hash is stored.
    "/api/v1/auth/activate", "/api/v1/auth/activate/start",
    "/docs", "/openapi.json", "/redoc",
}


# The session cookie name, defined HERE and imported by auth.py.
#
# It used to be a literal in both files: auth.py set one name and this
# function read another spelling of it. Renaming the cookie therefore left
# login returning 200 and every authenticated route afterwards returning 401
# -- a dashboard that accepts your password and then behaves as though you
# never signed in. Forty-two tests caught it the first time the API suite ran
# against a database; none of them could run without one.
#
# auth.py imports deps, so the constant lives in the lower module and travels
# upward. Do not re-declare it there.
SESSION_COOKIE = "cygnus_session"


def current_user(request: Request) -> dict:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(status_code=401, detail="not authenticated")
    row = one(
        "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.token_hash = %s AND s.revoked_at IS NULL AND s.expires_at > %s "
        "AND u.disabled_at IS NULL",
        (sha256(token.encode()), datetime.now(timezone.utc)),
    )
    if not row:
        raise HTTPException(status_code=401, detail="session invalid or expired")
    return row


def require_superadmin(user: dict = Depends(current_user)) -> dict:
    """
    Non-delegable capabilities: creating users, granting permissions, rotating
    agent credentials, issuing enrolment tokens, managing LLM providers.

    Deliberately not expressible as a grant. A member who could grant
    permissions could grant itself anything.
    """
    if user["role"] != "superadmin":
        raise HTTPException(
            status_code=403,
            detail={"code": "superadmin_required", "message": "Superadmin only."},
        )
    return user


def require(resource: str, verb: str = "read", server_param: str | None = None):
    """
    Gate a single-object route.

    Objects on servers the caller cannot see return 404, not 403. A 403 would
    confirm that the object exists, which for a dashboard holding several
    clients' fleets is exactly the leak scoping exists to prevent.
    """

    def dependency(request: Request, user: dict = Depends(current_user)) -> dict:
        server_id = request.path_params.get(server_param) if server_param else None
        row = one(
            "SELECT has_permission(%s, %s, %s, %s) AS ok",
            (user["id"], resource, verb, server_id),
        )
        if not row or not row["ok"]:
            if server_id:
                raise HTTPException(status_code=404, detail="not found")
            raise HTTPException(
                status_code=403,
                detail={
                    "code": "permission_denied",
                    "resource": resource,
                    "verb": verb,
                    "message": f"You don't have permission to {verb} {resource}.",
                },
            )
        return user

    return dependency


def visible_servers(user: dict, resource: str, verb: str = "read") -> list[str]:
    """
    Every list query filters through this. A router that builds a list query
    without it leaks another client's fleet, so there is exactly one way in.
    """
    rows = query(
        "SELECT server_id FROM visible_server_ids(%s, %s, %s)",
        (user["id"], resource, verb),
    )
    return [str(r["server_id"]) for r in rows]


# ---------------------------------------------------------------------------
# agent identity on the wire
# ---------------------------------------------------------------------------


def agent_identity(
    x_cygnus_server: str | None = Header(default=None, alias="x-cygnus-server"),
    x_cygnus_signature: str | None = Header(default=None, alias="x-cygnus-signature"),
    x_siaga_server: str | None = Header(default=None, alias="x-siaga-server"),
    x_siaga_signature: str | None = Header(default=None, alias="x-siaga-signature"),
) -> tuple[str | None, str | None]:
    """
    Which server is calling, and its HMAC over the body.

    BOTH SPELLINGS, FOR ONE RELEASE

    A fleet does not convert in the same second. While the siaga -> cygnus
    migration is rolling, some hosts send x-siaga-* and some send x-cygnus-*,
    and the control plane has to accept either or it locks out every host it
    has not reached yet — including the ones whose migration failed and which
    therefore need to keep reporting most of all.

    Accepting both is safe because the header names are not a credential.
    Authentication is the HMAC, computed with the per-server secret from
    agent_credentials; the header only says which secret to check against.
    Renaming it changes nothing an attacker could not already choose.

    The new spelling wins when both are present, so a half-migrated agent
    that somehow sends both is read as the new one.

    Drop the siaga fallback once every server shows an agent_version from
    after the migration. The fleet page is what tells you.
    """
    return (
        x_cygnus_server or x_siaga_server,
        x_cygnus_signature or x_siaga_signature,
    )
