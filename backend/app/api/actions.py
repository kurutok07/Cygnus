"""
Action jobs: propose, approve, dispatch, report.

THIS IS THE PHASE WHERE SIAGA STOPS ONLY WATCHING
-------------------------------------------------
Everything before P6 fails safe. A wrong triage rule produces a false
positive; a wrong analyzer produces bad prose. This is the first code path
where a mistake runs something as root on a production server, so the whole
file is written on the assumption that every other layer will eventually be
wrong about something.

THE GATES, IN THE ORDER THEY APPLY
----------------------------------
 1. The model may only ever propose an id from the registry, and only an
    investigative one — analyzer/engine.py drops the rest before they are
    stored (P3).
 2. Creating a job re-validates the action and its parameters against
    actions/registry.py, which lives in code precisely so it cannot be
    INSERTed into.
 3. Destructive actions need SIAGA_ENABLE_DESTRUCTIVE on the control plane.
    Off by default. An operator turns this on deliberately, once.
 4. Approval needs action_jobs:approve_investigative or
    :approve_destructive, scoped to that server.
 5. The database refuses a destructive job past 'proposed' with no approver
    (CHECK, migration 001), and refuses an approver without MFA or without
    the grant on that server (trigger, migration 003).
 6. An approved job's action, params and target cannot be edited (trigger,
    migration 009).
 7. The job is signed with the server's own HMAC secret, carries a nonce and
    a short expiry.
 8. The agent re-validates against its OWN copy of the registry, checks the
    signature, the nonce and the expiry, and refuses destructive actions
    unless the monitored server itself was configured to allow them.

Gate 8 is the one that matters most, because it is the only one that still
holds if this control plane is compromised. Gates 3 and 8 are separate
switches in separate places on purpose: turning execution on requires
touching both the control plane and the monitored server.

NO FREEFORM COMMANDS, ANYWHERE
------------------------------
No endpoint here accepts a command string, and no action in the registry has
a parameter from which one could be assembled. tests/test_action_registry.py
asserts this and is the thing that keeps it true.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field

from .. import audit
from ..actions.registry import REGISTRY, validate
from ..crypto import decrypt
from ..db import conn, one, query
from .deps import client_ip, current_user, require, visible_servers

router = APIRouter(prefix="/api/v1", tags=["actions"])

# How long an approved job stays collectable. Short on purpose: an approval is
# a decision about a server's state at a moment, and that state moves.
JOB_TTL_MINUTES = int(os.environ.get("SIAGA_JOB_TTL_MINUTES", "15"))

# Bytes of result an agent may report. Results come from a machine that may be
# hostile, so this is a cap on what one can put in the database.
MAX_RESULT_BYTES = int(os.environ.get("SIAGA_MAX_RESULT_BYTES", str(256 * 1024)))


def destructive_enabled() -> bool:
    """
    Control-plane switch for destructive actions. Off unless deliberately set.

    Read at call time rather than import time so flipping it needs a restart
    of nothing and can be verified from a live console.
    """
    return os.environ.get("SIAGA_ENABLE_DESTRUCTIVE", "").strip().lower() in (
        "1", "true", "yes", "on"
    )


def _canonical(payload: dict) -> bytes:
    """Byte-for-byte stable form, so both sides sign exactly the same thing."""
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()


def _sign(secret_hex: str, payload: dict) -> str:
    return hmac.new(bytes.fromhex(secret_hex), _canonical(payload), hashlib.sha256).hexdigest()


def _agent_secret(server_id: str) -> str | None:
    row = one(
        "SELECT secret_encrypted FROM agent_credentials "
        "WHERE server_id = %s AND revoked_at IS NULL",
        (server_id,),
    )
    return decrypt(bytes(row["secret_encrypted"])) if row else None


def _job_row(r: dict) -> dict:
    action = REGISTRY.get(r["action_id"])
    return {
        "id": str(r["id"]),
        "server_id": str(r["server_id"]),
        "hostname": r.get("hostname"),
        "incident_id": str(r["incident_id"]) if r.get("incident_id") else None,
        "action_id": r["action_id"],
        "summary": action.summary if action else "unknown action",
        "params": r["params"],
        "kind": r["kind"],
        "status": r["status"],
        "proposed_by": r["proposed_by"],
        "proposed_by_email": r.get("proposed_by_email"),
        "approved_by_email": r.get("approved_by_email"),
        "rationale": r["rationale"],
        "approved_at": r["approved_at"].isoformat() if r["approved_at"] else None,
        "dispatched_at": r["dispatched_at"].isoformat() if r["dispatched_at"] else None,
        "completed_at": r["completed_at"].isoformat() if r["completed_at"] else None,
        "expires_at": r["expires_at"].isoformat(),
        "exit_code": r["exit_code"],
        "result": r["result"],
        "error": r.get("error"),
        "created_at": r["created_at"].isoformat(),
    }


_JOB_SELECT = (
    "SELECT j.*, s.hostname, p.email AS proposed_by_email, a.email AS approved_by_email "
    "FROM action_jobs j JOIN servers s ON s.id = j.server_id "
    "LEFT JOIN users p ON p.id = j.proposed_by_user "
    "LEFT JOIN users a ON a.id = j.approved_by "
)


# ---------------------------------------------------------------------------
# the library
# ---------------------------------------------------------------------------


@router.get("/actions/library")
def action_library(user: dict = Depends(current_user)) -> dict:
    """Everything this system can do to a monitored server, and nothing else."""
    return {
        "destructive_enabled": destructive_enabled(),
        "actions": [
            {
                "id": a.id,
                "kind": a.kind,
                "summary": a.summary,
                "params": [
                    {"name": p.name, "type": p.type, "description": p.description}
                    for p in a.params
                ],
            }
            for a in REGISTRY.values()
        ],
    }


# ---------------------------------------------------------------------------
# propose
# ---------------------------------------------------------------------------


class JobRequest(BaseModel):
    model_config = {"extra": "forbid"}

    server_id: str
    action_id: str = Field(max_length=64)
    params: dict = Field(default_factory=dict)
    incident_id: str | None = None
    rationale: str | None = Field(default=None, max_length=500)


@router.post("/jobs", status_code=201)
def create_job(
    body: JobRequest,
    user: dict = Depends(require("action_jobs", "create")),
) -> dict:
    """
    Propose a job. Proposing never runs anything.

    A job arrives here either because an operator asked for it or because they
    accepted one of the analyzer's suggestions. Either way a person chose it;
    the model's proposals are stored as text on the analysis and become jobs
    only when someone clicks.
    """
    if body.server_id not in visible_servers(user, "action_jobs", "create"):
        raise HTTPException(status_code=404, detail="not found")

    action = REGISTRY.get(body.action_id)
    if action is None:
        raise HTTPException(status_code=400,
                            detail=f"unknown action: {body.action_id}")

    if action.kind == "destructive" and not destructive_enabled():
        raise HTTPException(
            status_code=403,
            detail={
                "code": "destructive_disabled",
                "message": (
                    "Destructive actions are switched off on this control "
                    "plane. Set SIAGA_ENABLE_DESTRUCTIVE=true and restart the "
                    "api container to allow them — and note the monitored "
                    "server must opt in separately in "
                    "/etc/siaga/executor.conf."
                ),
            },
        )

    try:
        params = validate(body.action_id, body.params)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if body.incident_id and not one(
        "SELECT id FROM incidents WHERE id = %s AND server_id = %s",
        (body.incident_id, body.server_id),
    ):
        raise HTTPException(status_code=400,
                            detail="that incident is not on that server")

    with conn() as c:
        row = c.execute(
            "INSERT INTO action_jobs(server_id, incident_id, action_id, params,"
            " kind, status, proposed_by, proposed_by_user, rationale, nonce,"
            " expires_at) "
            "VALUES(%s,%s,%s,%s,%s,'proposed','user',%s,%s,%s,%s) RETURNING *",
            (
                body.server_id, body.incident_id, body.action_id,
                json.dumps(params), action.kind, user["id"], body.rationale,
                secrets.token_bytes(32),
                datetime.now(timezone.utc) + timedelta(minutes=JOB_TTL_MINUTES),
            ),
        ).fetchone()

    audit.record(
        "user", "action_job.propose", actor_id=str(user["id"]),
        target_type="action_job", target_id=str(row["id"]),
        detail={"action_id": body.action_id, "kind": action.kind,
                "server_id": body.server_id, "params": params},
    )
    return {"id": str(row["id"]), "status": "proposed", "kind": action.kind}


# ---------------------------------------------------------------------------
# approve
# ---------------------------------------------------------------------------


class ApprovalRequest(BaseModel):
    model_config = {"extra": "forbid"}

    note: str | None = Field(default=None, max_length=500)


@router.post("/jobs/{job_id}/approve")
def approve_job(
    job_id: str,
    body: ApprovalRequest,
    request: Request,
    user: dict = Depends(current_user),
) -> dict:
    """
    Approve a proposed job, which makes it collectable by the agent.

    The permission needed depends on the action's kind, and for destructive
    actions the database independently re-checks the approver's MFA and grant.
    This endpoint agreeing is not sufficient and is not meant to be.
    """
    job = one(_JOB_SELECT + "WHERE j.id = %s", (job_id,))
    if not job:
        raise HTTPException(status_code=404, detail="not found")

    verb = ("approve_destructive" if job["kind"] == "destructive"
            else "approve_investigative")
    if str(job["server_id"]) not in visible_servers(user, "action_jobs", verb):
        # 404 rather than 403: a 403 confirms the job exists.
        raise HTTPException(status_code=404, detail="not found")

    if job["status"] != "proposed":
        raise HTTPException(status_code=409,
                            detail=f"that job is already {job['status']}")

    if job["kind"] == "destructive" and not destructive_enabled():
        raise HTTPException(status_code=403,
                            detail="destructive actions are switched off here")

    # Self-approval is allowed for investigative work and refused for
    # destructive. One person deciding alone to kill a process on a production
    # box is exactly the decision that benefits from a second pair of eyes.
    if job["kind"] == "destructive" and str(job["proposed_by_user"] or "") == str(user["id"]):
        raise HTTPException(
            status_code=403,
            detail={
                "code": "four_eyes_required",
                "message": (
                    "A destructive job must be approved by someone other than "
                    "whoever proposed it."
                ),
            },
        )

    if not user.get("totp_enabled"):
        raise HTTPException(status_code=403,
                            detail="approving requires MFA on your account")

    try:
        with conn() as c:
            c.execute(
                "UPDATE action_jobs SET status = 'approved', approved_by = %s,"
                " approved_at = now(), expires_at = now() + make_interval(mins => %s) "
                "WHERE id = %s AND status = 'proposed'",
                (user["id"], JOB_TTL_MINUTES, job_id),
            )
    except Exception as exc:
        # The trigger from migration 003 raises here when the approver lacks
        # MFA or the scoped grant. Surfaced rather than swallowed.
        audit.record(
            "user", "action_job.approve_refused", actor_id=str(user["id"]),
            target_type="action_job", target_id=job_id,
            detail={"reason": str(exc)[:300]}, ip=client_ip(request),
        )
        raise HTTPException(status_code=403, detail=str(exc)[:300])

    audit.record(
        "user", "action_job.approve", actor_id=str(user["id"]),
        target_type="action_job", target_id=job_id,
        detail={"action_id": job["action_id"], "kind": job["kind"],
                "server_id": str(job["server_id"]), "note": body.note},
        ip=client_ip(request),
    )
    return {"ok": True, "status": "approved",
            "expires_in_minutes": JOB_TTL_MINUTES}


@router.post("/jobs/{job_id}/cancel")
def cancel_job(
    job_id: str,
    body: ApprovalRequest,
    user: dict = Depends(require("action_jobs", "update")),
) -> dict:
    job = one("SELECT * FROM action_jobs WHERE id = %s", (job_id,))
    if not job or str(job["server_id"]) not in visible_servers(
        user, "action_jobs", "update"
    ):
        raise HTTPException(status_code=404, detail="not found")
    if job["status"] in ("succeeded", "failed", "expired", "cancelled"):
        raise HTTPException(status_code=409, detail="that job already finished")

    with conn() as c:
        c.execute(
            "UPDATE action_jobs SET status = 'cancelled', cancelled_by = %s,"
            " cancel_reason = %s, completed_at = now() WHERE id = %s",
            (user["id"], body.note, job_id),
        )
    audit.record(
        "user", "action_job.cancel", actor_id=str(user["id"]),
        target_type="action_job", target_id=job_id,
        detail={"reason": body.note},
    )
    return {"ok": True, "status": "cancelled"}


# ---------------------------------------------------------------------------
# read
# ---------------------------------------------------------------------------


@router.get("/jobs")
def list_jobs(
    incident_id: str | None = None,
    server_id: str | None = None,
    status: str | None = None,
    limit: int = 100,
    user: dict = Depends(require("action_jobs", "read")),
) -> dict:
    ids = visible_servers(user, "action_jobs", "read")
    sql = _JOB_SELECT + "WHERE j.server_id = ANY(%s)"
    params: list = [ids]
    if incident_id:
        sql += " AND j.incident_id = %s"
        params.append(incident_id)
    if server_id:
        sql += " AND j.server_id = %s"
        params.append(server_id)
    if status:
        sql += " AND j.status = %s"
        params.append(status)
    sql += " ORDER BY j.created_at DESC LIMIT %s"
    params.append(max(1, min(limit, 500)))

    return {
        "implemented": True,
        "destructive_enabled": destructive_enabled(),
        "jobs": [_job_row(r) for r in query(sql, tuple(params))],
    }


@router.get("/jobs/{job_id}")
def get_job(job_id: str, user: dict = Depends(require("action_jobs", "read"))) -> dict:
    job = one(_JOB_SELECT + "WHERE j.id = %s", (job_id,))
    if not job or str(job["server_id"]) not in visible_servers(
        user, "action_jobs", "read"
    ):
        raise HTTPException(status_code=404, detail="not found")
    return _job_row(job)


# ---------------------------------------------------------------------------
# the agent side
# ---------------------------------------------------------------------------
# Agents dial out. The control plane never connects to a monitored server and
# holds no credential to one, so a compromised dashboard yields a fleet
# inventory and the ability to propose actions — not shell on the fleet.


async def _agent_request(
    request: Request, server_id: str | None, signature: str | None
) -> dict:
    """Same HMAC path as ingest. Verify before trusting a byte."""
    from ..config import settings
    from ..crypto import verify_hmac

    if not server_id or not signature:
        raise HTTPException(status_code=401, detail="missing agent credentials")

    raw = await request.body()
    if len(raw) > settings().max_body_bytes:
        raise HTTPException(status_code=413, detail="payload too large")

    secret = _agent_secret(server_id)
    if not secret:
        raise HTTPException(status_code=401, detail="unknown or revoked agent")
    if not verify_hmac(secret, raw, signature):
        audit.record("agent", "jobs.bad_signature", target_type="server",
                     target_id=server_id, ip=client_ip(request))
        raise HTTPException(status_code=401, detail="signature mismatch")

    try:
        return json.loads(raw or b"{}")
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="malformed JSON")


@router.post("/jobs/pull")
async def pull_jobs(
    request: Request,
    x_siaga_server: str | None = Header(default=None),
    x_siaga_signature: str | None = Header(default=None),
) -> dict:
    """
    Hand an agent the jobs approved for it.

    Each job is signed with that server's own secret and carries a nonce and
    an expiry, so the agent can refuse a replayed or stale job on its own
    rather than trusting that whatever handed it over was honest.
    """
    await _agent_request(request, x_siaga_server, x_siaga_signature)
    server_id = x_siaga_server

    # Expire anything that sat too long before anyone collected it.
    with conn() as c:
        c.execute(
            "UPDATE action_jobs SET status = 'expired', completed_at = now() "
            "WHERE server_id = %s AND status IN ('approved','dispatched') "
            "AND expires_at < now()",
            (server_id,),
        )

    rows = query(
        "SELECT * FROM action_jobs WHERE server_id = %s AND status = 'approved' "
        "AND expires_at > now() ORDER BY approved_at LIMIT 10",
        (server_id,),
    )
    if not rows:
        return {"jobs": []}

    secret = _agent_secret(server_id)
    jobs = []
    with conn() as c:
        for r in rows:
            envelope = {
                "job_id": str(r["id"]),
                "server_id": str(r["server_id"]),
                "action_id": r["action_id"],
                "params": r["params"],
                "kind": r["kind"],
                "nonce": bytes(r["nonce"]).hex(),
                "expires_at": r["expires_at"].isoformat(),
            }
            jobs.append({"job": envelope, "signature": _sign(secret, envelope)})
            c.execute(
                "UPDATE action_jobs SET status = 'dispatched', dispatched_at = now(),"
                " dispatch_count = dispatch_count + 1 WHERE id = %s",
                (r["id"],),
            )
            audit.record(
                "system", "action_job.dispatch", target_type="action_job",
                target_id=str(r["id"]),
                detail={"action_id": r["action_id"], "kind": r["kind"]},
            )

    return {"jobs": jobs}


@router.post("/jobs/{job_id}/result")
async def report_result(
    job_id: str,
    request: Request,
    x_siaga_server: str | None = Header(default=None),
    x_siaga_signature: str | None = Header(default=None),
) -> dict:
    """
    Record what happened.

    The body comes from a machine that may be hostile, so it is size-capped
    and stored as opaque JSON. Nothing here is interpolated anywhere, and the
    dashboard escapes it on render like every other agent-authored string.
    """
    body = await _agent_request(request, x_siaga_server, x_siaga_signature)

    job = one("SELECT * FROM action_jobs WHERE id = %s", (job_id,))
    if not job:
        raise HTTPException(status_code=404, detail="not found")
    if str(job["server_id"]) != x_siaga_server:
        # An agent may only report on its own jobs.
        raise HTTPException(status_code=403, detail="that job is not yours")
    if job["status"] in ("succeeded", "failed", "expired", "cancelled"):
        # A terminal job is final — migration 009 enforces this too.
        return {"ok": True, "ignored": f"job already {job['status']}"}

    ok = bool(body.get("ok"))
    result = body.get("result")
    encoded = json.dumps(result if result is not None else {})
    if len(encoded) > MAX_RESULT_BYTES:
        encoded = json.dumps({
            "truncated": True,
            "reason": f"result exceeded {MAX_RESULT_BYTES} bytes",
        })

    with conn() as c:
        c.execute(
            "UPDATE action_jobs SET status = %s, completed_at = now(),"
            " started_at = COALESCE(started_at, now()), exit_code = %s,"
            " result = %s, error = %s WHERE id = %s",
            (
                "succeeded" if ok else "failed",
                int(body.get("exit_code") or 0),
                encoded,
                str(body.get("error") or "")[:2000] or None,
                job_id,
            ),
        )

    audit.record(
        "agent", "action_job.result", target_type="action_job", target_id=job_id,
        detail={"ok": ok, "action_id": job["action_id"], "kind": job["kind"],
                "error": str(body.get("error") or "")[:200] or None},
        ip=client_ip(request),
    )
    return {"ok": True}
