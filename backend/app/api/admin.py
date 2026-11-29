"""
User administration, permissions, and baseline management.

TWO THINGS THAT LOOK UNRELATED AND ARE NOT
------------------------------------------
Both halves of this file are about the same idea: an operator being able to
say something the system then enforces. Inviting a colleague with a narrow
grant, and telling the baseline that a particular process is fine, are the two
places where a human's judgement enters a system that otherwise decides
everything from rules.

A SUPERADMIN NEVER SETS ANOTHER PERSON'S PASSWORD
-------------------------------------------------
The invite flow issues a single-use link. The invitee chooses their own
password and enrols TOTP, and the account does not activate until both are
done. Nobody else ever knows their secret, which is what makes the audit log's
"this user approved that action" mean anything at all.

WHY THE BASELINE NEEDS AN EDITOR
--------------------------------
Triage distinguishes two kinds of "known": `benign`, which the baseline
learned by seeing something three times, and `suppressed`, which a human
decided. The ungated rules — the ones written so that surviving an observation
window confers no permanent invisibility — honour only the second. Without a
way to set it, those rules could never be silenced, so a genuinely unpackaged
daemon would report forever and the operator would learn to ignore the whole
category. That is the failure this endpoint prevents.
"""
from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

import pyotp
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from .. import audit
from ..crypto import encrypt, hash_password, sha256
from ..db import conn, one, query
from .deps import (client_ip, current_user, require, require_superadmin,
                   visible_servers)

router = APIRouter(prefix="/api/v1", tags=["admin"])

INVITE_TTL_HOURS = 48

# Mirrors the perm_resource and perm_verb enums. Kept here so the UI can draw
# the grid without a schema introspection endpoint; a test asserts it matches.
RESOURCES = [
    "servers", "incidents", "analyses", "reports",
    "knowledge_base", "baselines", "action_jobs",
]
VERBS = ["read", "create", "update", "delete",
         "approve_investigative", "approve_destructive"]

# The database CHECK constraint says the same thing. This is only so the UI
# can grey the cells out rather than offering a click that will fail.
APPROVAL_VERBS = {"approve_investigative", "approve_destructive"}


# ---------------------------------------------------------------------------
# users and invites
# ---------------------------------------------------------------------------


class InviteRequest(BaseModel):
    model_config = {"extra": "forbid"}

    email: str = Field(max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    role: str = Field(default="member", pattern="^(member|superadmin)$")


@router.get("/users")
def list_users(user: dict = Depends(require_superadmin)) -> dict:
    rows = query(
        "SELECT u.id, u.email, u.role, u.totp_enabled, u.created_at,"
        "       u.last_login_at, u.activated_at, u.disabled_at,"
        "       u.invite_expires_at, i.email AS invited_by_email "
        "FROM users u LEFT JOIN users i ON i.id = u.invited_by "
        "ORDER BY u.created_at"
    )
    now = datetime.now(timezone.utc)
    return {
        "implemented": True,
        "resources": RESOURCES,
        "verbs": VERBS,
        "approval_verbs": sorted(APPROVAL_VERBS),
        "users": [
            {
                "id": str(r["id"]),
                "email": r["email"],
                "role": r["role"],
                "totp_enabled": r["totp_enabled"],
                "activated": r["activated_at"] is not None,
                "disabled": r["disabled_at"] is not None,
                "invite_pending": (
                    r["activated_at"] is None
                    and r["invite_expires_at"] is not None
                    and r["invite_expires_at"] > now
                ),
                "invite_expired": (
                    r["activated_at"] is None
                    and (r["invite_expires_at"] is None or r["invite_expires_at"] <= now)
                ),
                "invited_by": r["invited_by_email"],
                "created_at": r["created_at"].isoformat(),
                "last_login_at": (
                    r["last_login_at"].isoformat() if r["last_login_at"] else None
                ),
                "permissions": [
                    {
                        "resource": p["resource"],
                        "verb": p["verb"],
                        "server_id": str(p["server_id"]) if p["server_id"] else None,
                    }
                    for p in query(
                        "SELECT resource, verb, server_id FROM user_permissions "
                        "WHERE user_id = %s ORDER BY resource, verb",
                        (r["id"],),
                    )
                ],
            }
            for r in rows
        ],
    }


@router.post("/users/invite", status_code=201)
def invite_user(body: InviteRequest, user: dict = Depends(require_superadmin)) -> dict:
    """
    Create an account with no password and return a single-use link.

    The token is returned exactly once, here. Only its hash is stored, so it
    cannot be recovered later and a database dump does not hand an attacker a
    working invite. If the operator loses it, they re-invite.
    """
    if one("SELECT id FROM users WHERE email = %s", (body.email,)):
        raise HTTPException(status_code=409, detail="that email already has an account")

    token = secrets.token_urlsafe(32)
    with conn() as c:
        row = c.execute(
            "INSERT INTO users(email, role, invited_by, invite_token_hash,"
            " invite_expires_at) VALUES(%s,%s,%s,%s,%s) RETURNING id",
            (
                body.email, body.role, user["id"], sha256(token.encode()),
                datetime.now(timezone.utc) + timedelta(hours=INVITE_TTL_HOURS),
            ),
        ).fetchone()
        # Read everything, change nothing. The superadmin then grants more.
        c.execute("SELECT grant_default_permissions(%s, %s)", (row["id"], user["id"]))

    audit.record(
        "user", "user.invite", actor_id=str(user["id"]),
        target_type="user", target_id=str(row["id"]),
        detail={"email": body.email, "role": body.role},
    )
    return {
        "id": str(row["id"]),
        "email": body.email,
        "invite_path": f"/activate?token={token}",
        "expires_in_hours": INVITE_TTL_HOURS,
        "note": (
            "This link is shown once and cannot be recovered. Send it over a "
            "channel you trust; anyone holding it can set this account's "
            "password."
        ),
    }


@router.post("/users/{user_id}/reinvite")
def reinvite(user_id: str, user: dict = Depends(require_superadmin)) -> dict:
    row = one("SELECT id, email, activated_at FROM users WHERE id = %s", (user_id,))
    if not row:
        raise HTTPException(status_code=404, detail="not found")
    if row["activated_at"]:
        raise HTTPException(status_code=400, detail="that account is already active")

    token = secrets.token_urlsafe(32)
    with conn() as c:
        c.execute(
            "UPDATE users SET invite_token_hash = %s, invite_expires_at = %s "
            "WHERE id = %s",
            (
                sha256(token.encode()),
                datetime.now(timezone.utc) + timedelta(hours=INVITE_TTL_HOURS),
                user_id,
            ),
        )
    audit.record("user", "user.reinvite", actor_id=str(user["id"]),
                 target_type="user", target_id=user_id)
    return {"invite_path": f"/activate?token={token}", "email": row["email"]}


class ActivateRequest(BaseModel):
    model_config = {"extra": "forbid"}

    token: str = Field(max_length=200)
    password: str = Field(min_length=12, max_length=1024)
    totp_code: str = Field(max_length=10)


@router.post("/auth/activate/start")
def activate_start(token: str) -> dict:
    """
    Exchange an invite token for a TOTP secret to enrol.

    Deliberately does not create a session or reveal anything beyond the email
    the invite was addressed to. The secret is stored immediately but the
    account stays inactive until the next call proves the invitee can produce
    a code from it — enrolling a secret nobody can use would lock them out.
    """
    row = one(
        "SELECT id, email, invite_expires_at, activated_at FROM users "
        "WHERE invite_token_hash = %s",
        (sha256(token.encode()),),
    )
    if not row or row["activated_at"]:
        raise HTTPException(status_code=400, detail="invalid or already used invite")
    if row["invite_expires_at"] < datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="this invite has expired")

    secret = pyotp.random_base32()
    with conn() as c:
        c.execute("UPDATE users SET totp_secret_enc = %s WHERE id = %s",
                  (encrypt(secret), row["id"]))

    return {
        "email": row["email"],
        "totp_secret": secret,
        "totp_uri": pyotp.TOTP(secret).provisioning_uri(
            name=row["email"], issuer_name="Siaga"
        ),
    }


@router.post("/auth/activate")
def activate(body: ActivateRequest, request: Request) -> dict:
    """
    Set the password and finish enrolment.

    The TOTP code is checked before anything is written. An account that
    activates without a working authenticator is an account locked out of a
    console that requires MFA to sign in.
    """
    from ..crypto import decrypt

    row = one(
        "SELECT id, email, totp_secret_enc, invite_expires_at, activated_at "
        "FROM users WHERE invite_token_hash = %s",
        (sha256(body.token.encode()),),
    )
    if not row or row["activated_at"]:
        raise HTTPException(status_code=400, detail="invalid or already used invite")
    if row["invite_expires_at"] < datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="this invite has expired")
    if not row["totp_secret_enc"]:
        raise HTTPException(status_code=400, detail="start the activation first")

    secret = decrypt(bytes(row["totp_secret_enc"]))
    if not pyotp.TOTP(secret).verify(body.totp_code, valid_window=1):
        raise HTTPException(
            status_code=400,
            detail="that code did not match. Check your authenticator's clock.",
        )

    with conn() as c:
        c.execute(
            "UPDATE users SET password_hash = %s, totp_enabled = true,"
            " activated_at = now(), invite_token_hash = NULL,"
            " invite_expires_at = NULL WHERE id = %s",
            (hash_password(body.password), row["id"]),
        )

    audit.record(
        "user", "user.activate", actor_id=str(row["id"]),
        target_type="user", target_id=str(row["id"]),
        ip=client_ip(request),
    )
    return {"ok": True, "email": row["email"]}


@router.post("/users/{user_id}/disable")
def disable_user(user_id: str, user: dict = Depends(require_superadmin)) -> dict:
    """
    Disable an account and revoke its sessions immediately.

    Sessions are database-backed rather than JWTs precisely so this takes
    effect on their next request instead of whenever a token would have
    expired. The last-superadmin trigger refuses to leave the system
    unadministrable.
    """
    if str(user["id"]) == user_id:
        raise HTTPException(status_code=400, detail="you cannot disable yourself")
    with conn() as c:
        c.execute("UPDATE users SET disabled_at = now() WHERE id = %s", (user_id,))
        c.execute(
            "UPDATE sessions SET revoked_at = now() "
            "WHERE user_id = %s AND revoked_at IS NULL",
            (user_id,),
        )
    audit.record("user", "user.disable", actor_id=str(user["id"]),
                 target_type="user", target_id=user_id)
    return {"ok": True}


@router.post("/users/{user_id}/enable")
def enable_user(user_id: str, user: dict = Depends(require_superadmin)) -> dict:
    with conn() as c:
        c.execute("UPDATE users SET disabled_at = NULL WHERE id = %s", (user_id,))
    audit.record("user", "user.enable", actor_id=str(user["id"]),
                 target_type="user", target_id=user_id)
    return {"ok": True}


# ---------------------------------------------------------------------------
# permissions
# ---------------------------------------------------------------------------


class PermissionRequest(BaseModel):
    model_config = {"extra": "forbid"}

    resource: str
    verb: str
    server_id: str | None = None      # null means every server
    granted: bool


@router.post("/users/{user_id}/permissions")
def set_permission(
    user_id: str,
    body: PermissionRequest,
    user: dict = Depends(require_superadmin),
) -> dict:
    """
    Grant or revoke one permission.

    Superadmin-only and not delegable: an account that can grant permissions
    can grant itself anything, so this is deliberately not expressible as a
    permission of its own.
    """
    if body.resource not in RESOURCES:
        raise HTTPException(status_code=400, detail=f"unknown resource: {body.resource}")
    if body.verb not in VERBS:
        raise HTTPException(status_code=400, detail=f"unknown verb: {body.verb}")
    if body.verb in APPROVAL_VERBS and body.resource != "action_jobs":
        raise HTTPException(
            status_code=400,
            detail="approval verbs only apply to action_jobs",
        )
    if not one("SELECT id FROM users WHERE id = %s", (user_id,)):
        raise HTTPException(status_code=404, detail="not found")

    with conn() as c:
        if body.granted:
            c.execute(
                "INSERT INTO user_permissions(user_id, resource, verb, server_id,"
                " granted_by) VALUES(%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                (user_id, body.resource, body.verb, body.server_id, user["id"]),
            )
        else:
            c.execute(
                "DELETE FROM user_permissions WHERE user_id = %s AND resource = %s "
                "AND verb = %s AND server_id IS NOT DISTINCT FROM %s",
                (user_id, body.resource, body.verb, body.server_id),
            )

    audit.record(
        "user", "permission.grant" if body.granted else "permission.revoke",
        actor_id=str(user["id"]), target_type="user", target_id=user_id,
        detail={"resource": body.resource, "verb": body.verb,
                "server_id": body.server_id},
    )
    return {"ok": True}


# ---------------------------------------------------------------------------
# audit durability
# ---------------------------------------------------------------------------


@router.get("/audit/seals")
def list_seals(limit: int = 20, user: dict = Depends(require_superadmin)) -> dict:
    """
    What has been committed to off-box, and whether the log still matches it.

    The verification is the useful part. The audit log has always been
    tamper-EVIDENT; until seals existed it was not durable, because restoring
    a database from before something inconvenient happened leaves a chain that
    verifies perfectly. A shorter honest chain looks exactly like a complete
    one — unless something outside the database remembers how long it was.
    """
    from ..audit_export import EXPORT_DIR, SHIP_URL, verify

    rows = query(
        "SELECT id, from_id, to_id, entry_count, sealed_at, export_path,"
        "       exported_at, shipped_at, ship_error, encode(head_hash,'hex') AS head "
        "FROM audit_seals ORDER BY id DESC LIMIT %s",
        (max(1, min(limit, 200)),),
    )
    return {
        "implemented": True,
        "export_dir": EXPORT_DIR,
        "shipping_to": SHIP_URL or None,
        "verification": verify(),
        "seals": [
            {
                "id": r["id"],
                "from_id": r["from_id"],
                "to_id": r["to_id"],
                "entry_count": r["entry_count"],
                "head": r["head"][:16],
                "sealed_at": r["sealed_at"].isoformat(),
                "export_path": r["export_path"],
                "exported": r["exported_at"] is not None,
                "shipped": r["shipped_at"] is not None,
                "ship_error": r["ship_error"],
            }
            for r in rows
        ],
    }


@router.post("/audit/seal")
def seal_now(user: dict = Depends(require_superadmin)) -> dict:
    """Seal outstanding entries immediately rather than waiting for the worker."""
    from ..audit_export import seal_pending

    result = seal_pending(force=True)
    audit.record("user", "audit.seal", actor_id=str(user["id"]),
                 detail={"sealed": result.get("sealed", 0)})
    return result


@router.post("/audit/verify")
def verify_audit(deep: bool = False, user: dict = Depends(require_superadmin)) -> dict:
    from ..audit_export import verify

    return verify(deep=deep)


# ---------------------------------------------------------------------------
# baselines
# ---------------------------------------------------------------------------

BASELINE_STATES = ("observing", "benign", "watch", "suppressed")


@router.get("/servers/{server_id}/baselines")
def list_baselines(
    server_id: str,
    dimension: str | None = None,
    state: str | None = None,
    q: str | None = None,
    limit: int = 200,
    user: dict = Depends(require("baselines", "read", server_param="server_id")),
) -> dict:
    sql = (
        "SELECT b.*, u.email AS suppressed_by_email FROM baselines b "
        "LEFT JOIN users u ON u.id = b.suppressed_by WHERE b.server_id = %s"
    )
    params: list = [server_id]
    if dimension:
        sql += " AND b.dimension = %s"
        params.append(dimension)
    if state:
        sql += " AND b.state = %s"
        params.append(state)
    if q:
        # Parameterised, never interpolated: this text is matched against
        # identities an attacker chose.
        sql += " AND b.key ILIKE %s"
        params.append(f"%{q}%")
    sql += " ORDER BY b.occurrence_count DESC, b.last_seen DESC LIMIT %s"
    params.append(max(1, min(limit, 1000)))

    counts = {
        r["state"]: r["n"]
        for r in query(
            "SELECT state, count(*) AS n FROM baselines WHERE server_id = %s "
            "GROUP BY state",
            (server_id,),
        )
    }

    return {
        "implemented": True,
        "states": list(BASELINE_STATES),
        "counts": counts,
        "entries": [
            {
                "id": str(r["id"]),
                "dimension": r["dimension"],
                "key": r["key"],
                "sample": r["sample"],
                "state": r["state"],
                "occurrence_count": r["occurrence_count"],
                "first_seen": r["first_seen"].isoformat(),
                "last_seen": r["last_seen"].isoformat(),
                "suppress_reason": r["suppress_reason"],
                "suppressed_by": r["suppressed_by_email"],
            }
            for r in query(sql, tuple(params))
        ],
    }


class BaselineUpdate(BaseModel):
    model_config = {"extra": "forbid"}

    state: str
    reason: str | None = Field(default=None, max_length=500)


@router.patch("/baselines/{baseline_id}")
def update_baseline(
    baseline_id: str,
    body: BaselineUpdate,
    user: dict = Depends(current_user),
) -> dict:
    """
    Change one baseline entry's state.

    `suppressed` is the consequential one. It is the only thing that silences
    a rule which deliberately ignores the baseline — `exe_deleted` and
    `unpackaged_daemon_name` — so it is recorded with who did it and why, and
    it lands in the audit log.
    """
    if body.state not in BASELINE_STATES:
        raise HTTPException(status_code=400,
                            detail=f"state must be one of {BASELINE_STATES}")

    row = one("SELECT server_id, key, state FROM baselines WHERE id = %s", (baseline_id,))
    if not row:
        raise HTTPException(status_code=404, detail="not found")

    allowed = visible_servers(user, "baselines", "update")
    if str(row["server_id"]) not in allowed:
        # 404 rather than 403: a 403 confirms the entry exists.
        raise HTTPException(status_code=404, detail="not found")

    suppressing = body.state == "suppressed"
    with conn() as c:
        c.execute(
            "UPDATE baselines SET state = %s,"
            " suppressed_by = CASE WHEN %s THEN %s ELSE NULL END,"
            " suppress_reason = CASE WHEN %s THEN %s ELSE NULL END "
            "WHERE id = %s",
            (body.state, suppressing, user["id"], suppressing, body.reason, baseline_id),
        )

    audit.record(
        "user", "baseline.state_change", actor_id=str(user["id"]),
        target_type="baseline", target_id=baseline_id,
        detail={
            "server_id": str(row["server_id"]),
            "key": row["key"][:200],
            "from": row["state"],
            "to": body.state,
            "reason": body.reason,
        },
    )
    return {"ok": True, "state": body.state}


# ---------------------------------------------------------------------------
# enrolment tokens
# ---------------------------------------------------------------------------
#
# There was no way to create one. The enrol endpoint consumed tokens and
# nothing minted them, so onboarding a server meant an INSERT by hand against
# production Postgres -- which is most of why installing agents hurt.
#
# Superadmin only, and deliberately not delegable: require_superadmin's own
# docstring lists "issuing enrolment tokens" beside creating users and
# rotating agent credentials. A token is enough to add a machine to the
# fleet, so it is the same class of capability.

ENROLL_TOKEN_MAX_TTL_HOURS = 168
ENROLL_TOKEN_MAX_USES = 500


class EnrollTokenRequest(BaseModel):
    model_config = {"extra": "forbid"}

    label: str = Field(min_length=1, max_length=120)
    # A batch install needs one token for many hosts. Bounded so a typo
    # cannot mint something that enrols the internet.
    max_uses: int = Field(default=1, ge=1, le=ENROLL_TOKEN_MAX_USES)
    # Short by default. The token is only needed for as long as the install
    # run takes, and anyone holding it can add a server.
    ttl_hours: int = Field(default=2, ge=1, le=ENROLL_TOKEN_MAX_TTL_HOURS)


@router.post("/enrollment-tokens", status_code=201)
def create_enrollment_token(
    body: EnrollTokenRequest, user: dict = Depends(require_superadmin)
) -> dict:
    """
    Mint an enrolment token and return it exactly once.

    Only the hash is stored, like an invite: a database dump does not yield a
    working token, and a lost one is re-minted rather than recovered.
    """
    token = secrets.token_urlsafe(32)
    expires = datetime.now(timezone.utc) + timedelta(hours=body.ttl_hours)
    with conn() as c:
        row = c.execute(
            "INSERT INTO enrollment_tokens(token_hash, created_by, expires_at,"
            " label, max_uses) VALUES(%s,%s,%s,%s,%s) RETURNING id",
            (sha256(token.encode()), user["id"], expires, body.label, body.max_uses),
        ).fetchone()

    audit.record(
        "user", "enrollment_token.create", actor_id=str(user["id"]),
        target_type="enrollment_token", target_id=str(row["id"]),
        # The token itself is never written to the audit log. Its hash is in
        # the table and that is the only copy that should survive this call.
        detail={"label": body.label, "max_uses": body.max_uses,
                "ttl_hours": body.ttl_hours},
    )
    return {
        "id": str(row["id"]),
        "token": token,
        "label": body.label,
        "max_uses": body.max_uses,
        "expires_at": expires.isoformat(),
        "note": (
            "Shown once and not recoverable. Anyone holding it can add a "
            "server to this fleet until it expires or is exhausted."
        ),
    }


@router.get("/enrollment-tokens")
def list_enrollment_tokens(user: dict = Depends(require_superadmin)) -> dict:
    """Every token ever minted, minus the one thing that matters."""
    rows = query(
        "SELECT t.id, t.label, t.max_uses, t.use_count, t.created_at,"
        " t.expires_at, t.used_at, u.email AS created_by,"
        " (t.expires_at <= now()) AS expired,"
        " (t.use_count >= t.max_uses) AS exhausted"
        " FROM enrollment_tokens t LEFT JOIN users u ON u.id = t.created_by"
        " ORDER BY t.created_at DESC LIMIT 200"
    )
    return {"tokens": [dict(r) for r in rows]}


@router.post("/enrollment-tokens/{token_id}/revoke")
def revoke_enrollment_token(
    token_id: str, user: dict = Depends(require_superadmin)
) -> dict:
    """
    Stop a token working, now.

    Implemented by expiring it rather than by a revoked_at column, because
    the enrol path already refuses anything past expires_at -- so there is
    exactly one rule deciding whether a token is usable, and no way for a
    second one to disagree with it.
    """
    row = one("SELECT id, expires_at FROM enrollment_tokens WHERE id = %s", (token_id,))
    if not row:
        raise HTTPException(status_code=404, detail="not found")

    with conn() as c:
        c.execute(
            "UPDATE enrollment_tokens SET expires_at = now() "
            "WHERE id = %s AND expires_at > now()",
            (token_id,),
        )
    audit.record(
        "user", "enrollment_token.revoke", actor_id=str(user["id"]),
        target_type="enrollment_token", target_id=token_id,
    )
    return {"id": token_id, "revoked": True}
