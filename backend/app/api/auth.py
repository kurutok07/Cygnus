"""
Authentication and session management.

Sessions are database-backed cookies, not JWTs. That is deliberate: permissions
are read per request, so revoking someone's access takes effect on their next
click rather than on their next login. A JWT would carry stale grants until it
expired.

The cookie is httpOnly, so no script can read it. Combined with the CSP in
main.py, that means an XSS in the report viewer cannot lift a session.
"""
from __future__ import annotations

import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

import pyotp
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from .. import audit
from ..config import settings
from ..crypto import decrypt, sha256, verify_password
from ..db import conn, one, query
from .deps import SESSION_COOKIE, client_ip, current_user

router = APIRouter(prefix="/api/v1", tags=["auth"])

# Imported, never re-declared. Two literals for one cookie is what broke
# authentication wholesale when the name changed: this file set one and
# deps.current_user read the other, so login succeeded and every request
# after it was 401. See SESSION_COOKIE in deps.py.
#
# Renaming it invalidated every session in flight, once, at the upgrade that
# introduced it. There is no dual-read: a stale cookie is simply not
# presented and the holder signs in again, which is cheaper than carrying two
# cookie names forever.
COOKIE = SESSION_COOKIE

# Login attempts are throttled per source address. Deliberately strict: this
# endpoint guards a control plane for a whole fleet.
_attempts: dict[str, deque[float]] = defaultdict(deque)
MAX_ATTEMPTS, WINDOW = 10, 300.0


def _throttle(key: str) -> None:
    now_ts = time.monotonic()
    q = _attempts[key]
    while q and now_ts - q[0] > WINDOW:
        q.popleft()
    if len(q) >= MAX_ATTEMPTS:
        raise HTTPException(status_code=429, detail="too many attempts, wait five minutes")
    q.append(now_ts)


class LoginRequest(BaseModel):
    model_config = {"extra": "forbid"}

    email: str = Field(max_length=254)
    password: str = Field(max_length=1024)
    totp_code: str = Field(max_length=10)


class MeResponse(BaseModel):
    id: str
    email: str
    role: str
    totp_enabled: bool
    permissions: list[dict]


@router.post("/auth/login")
def login(body: LoginRequest, request: Request, response: Response) -> dict:
    # None when the server supplies no client address. Both columns this
    # lands in are inet, and a placeholder string is not one.
    ip = client_ip(request)
    _throttle(ip or "unknown")

    user = one(
        "SELECT * FROM users WHERE email = %s AND disabled_at IS NULL", (body.email,)
    )

    # One generic failure for every cause, so the response cannot be used to
    # enumerate which accounts exist.
    def reject() -> HTTPException:
        audit.record(
            "user", "auth.login_failed", detail={"email": body.email[:64]}, ip=ip
        )
        return HTTPException(status_code=401, detail="invalid credentials")

    if not user or not user["password_hash"]:
        raise reject()
    if not verify_password(user["password_hash"], body.password):
        raise reject()
    if not user["totp_enabled"] or not user["totp_secret_enc"]:
        raise reject()
    if not pyotp.TOTP(decrypt(bytes(user["totp_secret_enc"]))).verify(
        body.totp_code, valid_window=1
    ):
        raise reject()

    token = secrets.token_urlsafe(48)
    expires = datetime.now(timezone.utc) + timedelta(hours=settings().session_ttl_hours)
    with conn() as c:
        c.execute(
            "INSERT INTO sessions(user_id, token_hash, expires_at, ip, user_agent) "
            "VALUES(%s,%s,%s,%s,%s)",
            (
                user["id"], sha256(token.encode()), expires, ip,
                request.headers.get("user-agent", "")[:512],
            ),
        )
        c.execute("UPDATE users SET last_login_at = now() WHERE id = %s", (user["id"],))

    response.set_cookie(
        COOKIE, token,
        httponly=True,
        secure=True,
        samesite="lax",
        max_age=settings().session_ttl_hours * 3600,
        path="/",
    )
    audit.record("user", "auth.login", actor_id=str(user["id"]), ip=ip)
    return {"ok": True}


@router.post("/auth/logout")
def logout(request: Request, response: Response) -> dict:
    token = request.cookies.get(COOKIE)
    if token:
        with conn() as c:
            c.execute(
                "UPDATE sessions SET revoked_at = now() WHERE token_hash = %s",
                (sha256(token.encode()),),
            )
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


@router.get("/me", response_model=MeResponse)
def me(user: dict = Depends(current_user)) -> MeResponse:
    """
    Drives the UI's permission gating. Buttons are rendered with a lock
    affordance rather than hidden, so people can see what exists and ask for
    access. The server enforces independently regardless of what the UI shows.
    """
    if user["role"] == "superadmin":
        grants = [{"resource": "*", "verb": "*", "server_id": None}]
    else:
        grants = [
            {
                "resource": r["resource"],
                "verb": r["verb"],
                "server_id": str(r["server_id"]) if r["server_id"] else None,
            }
            for r in query(
                "SELECT resource, verb, server_id FROM user_permissions WHERE user_id = %s",
                (user["id"],),
            )
        ]
    return MeResponse(
        id=str(user["id"]),
        email=user["email"],
        role=user["role"],
        totp_enabled=user["totp_enabled"],
        permissions=grants,
    )
