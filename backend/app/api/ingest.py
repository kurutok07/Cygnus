"""
Ingest and enrolment.

THIS IS THE UNTRUSTED BOUNDARY. Every request handled here comes from a
monitored server, and a monitored server may be under attacker control. The
rules that follow from that, all enforced below:

  * signature verified before the body is parsed as anything but bytes
  * body size capped before it is read into memory
  * per-agent rate limiting, so one hostile agent cannot fill the disk
  * strict schema validation with extra="forbid"; unknown fields are rejected
    rather than stored
  * duplicate collections collapse on (server_id, agent_run_id)
  * nothing here writes to the malware knowledge base, ever
"""
from __future__ import annotations

import hashlib
import json
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, ValidationError

from .. import audit
from ..config import settings
from ..crypto import decrypt, encrypt, sha256, verify_hmac
from .deps import agent_identity, client_ip
from ..db import conn, one
from ..schemas.events import Collection

router = APIRouter(prefix="/api/v1", tags=["agent"])

# In-process rate limiter. Fine for a single worker; move to Postgres or Redis
# when you run more than one.
_hits: dict[str, deque[float]] = defaultdict(deque)


def _rate_limit(key: str) -> None:
    window, limit = 60.0, settings().ingest_rate_per_minute
    now_ts = time.monotonic()
    q = _hits[key]
    while q and now_ts - q[0] > window:
        q.popleft()
    if len(q) >= limit:
        raise HTTPException(status_code=429, detail="rate limited")
    q.append(now_ts)


# ---------------------------------------------------------------------------
# enrolment
# ---------------------------------------------------------------------------


class EnrollRequest(BaseModel):
    model_config = {"extra": "forbid"}

    token: str = Field(max_length=128)
    hostname: str = Field(max_length=253)
    agent_version: str = Field(max_length=32)
    os_pretty_name: str = Field(max_length=256)
    kernel: str = Field(max_length=128)


class EnrollResponse(BaseModel):
    server_id: str
    secret: str
    owner_note: str | None = None


@router.post("/enroll", response_model=EnrollResponse)
def enroll(body: EnrollRequest, request: Request) -> EnrollResponse:
    _rate_limit(f"enroll:{client_ip(request) or 'unknown'}")

    token_hash = sha256(body.token.encode())
    row = one(
        "SELECT id, expires_at, max_uses, use_count FROM enrollment_tokens "
        "WHERE token_hash = %s",
        (token_hash,),
    )
    if not row:
        raise HTTPException(status_code=401, detail="invalid enrolment token")
    if row["expires_at"] < datetime.now(timezone.utc):
        raise HTTPException(status_code=401, detail="enrolment token expired")
    if row["use_count"] >= row["max_uses"]:
        raise HTTPException(status_code=401, detail="enrolment token exhausted")

    os_family = "other"
    pretty = body.os_pretty_name.lower()
    if any(k in pretty for k in ("alma", "centos", "rocky", "rhel", "red hat", "fedora")):
        os_family = "rhel"
    elif any(k in pretty for k in ("ubuntu", "debian")):
        os_family = "debian"

    secret = secrets.token_hex(32)

    with conn() as c:
        server = c.execute(
            "INSERT INTO servers(hostname, display_name, os_family, os_version, "
            "agent_version, status, trust, observation_until) "
            "VALUES(%s,%s,%s,%s,%s,'observing','provisional', now() + %s) RETURNING id",
            (
                body.hostname, body.hostname, os_family, body.os_pretty_name,
                body.agent_version, timedelta(hours=settings().observation_hours),
            ),
        ).fetchone()
        c.execute(
            "INSERT INTO agent_credentials(server_id, secret_encrypted) VALUES(%s,%s)",
            (server["id"], encrypt(secret)),
        )
        c.execute(
            "UPDATE enrollment_tokens SET use_count = use_count + 1, "
            "used_at = COALESCE(used_at, now()), used_by_server_id = %s WHERE id = %s",
            (server["id"], row["id"]),
        )

    audit.record(
        "agent", "server.enroll",
        target_type="server", target_id=str(server["id"]),
        detail={"hostname": body.hostname, "os": body.os_pretty_name},
        ip=client_ip(request),
    )
    return EnrollResponse(server_id=str(server["id"]), secret=secret)


# ---------------------------------------------------------------------------
# authenticated agent requests
# ---------------------------------------------------------------------------


async def _authenticated_body(
    request: Request, server_id: str | None, signature: str | None
) -> tuple[dict, bytes]:
    """Read, size-check, and verify before trusting a single byte of content."""
    if not server_id or not signature:
        raise HTTPException(status_code=401, detail="missing agent credentials")

    declared = request.headers.get("content-length")
    if declared and int(declared) > settings().max_body_bytes:
        raise HTTPException(status_code=413, detail="payload too large")

    raw = await request.body()
    if len(raw) > settings().max_body_bytes:
        raise HTTPException(status_code=413, detail="payload too large")

    _rate_limit(f"ingest:{server_id}")

    cred = one(
        "SELECT secret_encrypted FROM agent_credentials "
        "WHERE server_id = %s AND revoked_at IS NULL",
        (server_id,),
    )
    if not cred:
        raise HTTPException(status_code=401, detail="unknown or revoked agent")

    if not verify_hmac(decrypt(bytes(cred["secret_encrypted"])), raw, signature):
        audit.record(
            "agent", "ingest.bad_signature",
            target_type="server", target_id=server_id,
            ip=client_ip(request),
        )
        raise HTTPException(status_code=401, detail="signature mismatch")

    try:
        return json.loads(raw), raw
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="malformed JSON")


@router.post("/ping")
async def ping(
    request: Request,
    identity: tuple[str | None, str | None] = Depends(agent_identity),
) -> dict:
    """Used by the agent to probe a new endpoint before committing to it."""
    server_id, signature = identity
    await _authenticated_body(request, server_id, signature)
    return {"ok": True, "server_id": server_id}


# Optional parts of a collection this build understands. Add to this when
# adding a field to Collection, in the same commit, or agents will never
# send it.
ACCEPTS = ["configs"]


def _store_configs(c, server_id: str, configs) -> None:
    """
    Record what each captured file currently says.

    One row per (server, path) per CHANGE. An unchanged file touches
    last_seen_at on the live row and writes nothing else, so a host whose
    nginx.conf has not moved since March has one snapshot, not twenty
    thousand.

    Content is addressed by its own hash in config_blobs and shared across
    every host and snapshot that has it. Forty hosts in a tier running the
    same nginx.conf store the text once, which is also what makes fleet
    drift a GROUP BY rather than a text comparison across forty rows.
    """
    if not configs:
        return

    reported: set[str] = set()

    for cf in configs:
        reported.add(cf.path)
        digest = bytes.fromhex(cf.sha256)

        if cf.content is not None:
            # First sighting of this exact text anywhere in the fleet.
            c.execute(
                "INSERT INTO config_blobs"
                " (sha256, content, byte_length, line_count, truncated)"
                " VALUES(%s,%s,%s,%s,%s) ON CONFLICT (sha256) DO NOTHING",
                (digest, cf.content, len(cf.content.encode()),
                 len(cf.content.splitlines()), cf.truncated),
            )

        live = c.execute(
            "SELECT id, sha256, mode, uid, gid, gone_at FROM config_snapshots"
            " WHERE server_id = %s AND path = %s AND superseded_at IS NULL",
            (server_id, cf.path),
        ).fetchone()

        unchanged = (
            live is not None
            and live["gone_at"] is None
            and bytes(live["sha256"]) == digest
            and live["mode"] == cf.mode
            and live["uid"] == cf.uid
            and live["gid"] == cf.gid
        )
        if unchanged:
            c.execute(
                "UPDATE config_snapshots SET last_seen_at = now() WHERE id = %s",
                (live["id"],),
            )
            continue

        # The agent sends content only when the hash differs from what it
        # last shipped. If it believes we have this blob and we do not --
        # a restored backup, a rebuilt control plane -- there is nothing to
        # reference, so the snapshot is skipped rather than written with a
        # dangling hash. It will arrive the next time the file changes, and
        # until then the previous snapshot stands, which is honest: we do
        # not know what it says now.
        if cf.content is None:
            have = c.execute(
                "SELECT 1 FROM config_blobs WHERE sha256 = %s", (digest,)
            ).fetchone()
            if not have:
                audit.record(
                    "agent", "config.blob_missing",
                    target_type="server", target_id=server_id,
                    detail={"path": cf.path, "sha256": cf.sha256},
                )
                continue

        if live is not None:
            c.execute(
                "UPDATE config_snapshots SET superseded_at = now() WHERE id = %s",
                (live["id"],),
            )
        c.execute(
            "INSERT INTO config_snapshots"
            " (server_id, path, sha256, size, mode, uid, gid, mtime,"
            "  redactions) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (server_id, cf.path, digest, cf.size, cf.mode, cf.uid, cf.gid,
             cf.mtime, cf.redactions),
        )

    # A path that stopped being reported. Marked, not deleted: a config file
    # disappearing is a finding, and what it used to say is what somebody
    # will want.
    #
    # Only when the agent reported at least one config. An empty list means
    # the stage failed or capture is off, and treating that as "every file
    # was deleted" would raise the whole fleet at once.
    c.execute(
        "UPDATE config_snapshots SET gone_at = now()"
        " WHERE server_id = %s AND superseded_at IS NULL AND gone_at IS NULL"
        "   AND NOT (path = ANY(%s))",
        (server_id, list(reported)),
    )


@router.post("/ingest")
async def ingest(
    request: Request,
    identity: tuple[str | None, str | None] = Depends(agent_identity),
) -> dict:
    authenticated_server_id, signature = identity
    payload, raw = await _authenticated_body(request, authenticated_server_id, signature)

    try:
        collection = Collection.model_validate(payload)
    except ValidationError as exc:
        # 422 is permanent: the agent drops the batch rather than retrying
        # forever. Recorded so a flood of them is visible.
        audit.record(
            "agent", "ingest.schema_rejected",
            target_type="server", target_id=authenticated_server_id,
            detail={"errors": exc.errors()[:5]},
        )
        # Say WHICH field, in the response the agent will log.
        #
        # This used to be the bare string "schema validation failed", and a
        # 422 is how an agent newer than its control plane presents: every
        # collection discarded, nothing kept, and no way to tell from either
        # side what the disagreement was about. P7.6 shipped an agent with a
        # health field this model did not have, and finding that out required
        # reading the schema.
        #
        # Locations and messages only. `exc.errors()` also carries `input`,
        # which on this endpoint is the contents of the monitored host's
        # files — that goes to the audit log, which is access-controlled, and
        # never into an HTTP response.
        where = "; ".join(
            f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}"
            for e in exc.errors()[:5]
        )[:500]
        raise HTTPException(
            status_code=422,
            detail=f"schema validation failed: {where}",
        )

    if str(collection.server_id) != authenticated_server_id:
        raise HTTPException(status_code=403, detail="server_id does not match credentials")

    accepted = 0
    new_ids: list[int] = []
    with conn() as c:
        row = c.execute(
            "INSERT INTO collections(server_id, agent_run_id, collected_at, agent_version,"
            " schema_version, payload_sha256, signature_ok, event_count, health) "
            "VALUES(%s,%s,%s,%s,%s,%s,true,%s,%s) "
            "ON CONFLICT (server_id, agent_run_id) DO NOTHING RETURNING id",
            (
                collection.server_id, collection.agent_run_id, collection.collected_at,
                collection.agent_version, collection.schema_version,
                hashlib.sha256(raw).digest(), len(collection.events),
                # Kept, finally. The agent has been reporting which collector
                # hit its ceiling since P2 and it has been discarded here on
                # arrival ever since, which made the one deployment question
                # that mattered — "is this server actually looking?" —
                # unanswerable without reading the agent's own logs.
                collection.health.model_dump_json(),
            ),
        ).fetchone()

        if row is None:
            # A retry of a batch we already have. Idempotent by design.
            return {"accepted": 0, "duplicate": True}

        for ev in collection.events:
            inserted = c.execute(
                "INSERT INTO events(server_id, collection_id, event_type, observed_at,"
                " subject, dedupe_key, payload) VALUES(%s,%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (server_id, dedupe_key) DO NOTHING RETURNING id",
                (
                    collection.server_id, row["id"], ev.data.event_type.value,
                    ev.observed_at, ev.subject, ev.dedupe_key,
                    ev.data.model_dump_json(),
                ),
            ).fetchone()
            if inserted:
                accepted += 1
                new_ids.append(inserted["id"])

        # Entities, in one statement for the whole collection.
        #
        # Which payload keys count is defined once, in SQL, by
        # event_entity_rows (migration 016) -- the same function the backfill
        # used. Extracting here in Python would be a second copy of that rule
        # and would drift the first time a key is added.
        #
        # Only ids that actually inserted: a replayed collection conflicts on
        # the dedupe key, returns nothing, and its entities are already here.
        if new_ids:
            c.execute(
                "INSERT INTO event_entities"
                " (event_id, server_id, entity_type, value, role, observed_at)"
                " SELECT * FROM event_entity_rows(%s) ON CONFLICT DO NOTHING",
                (new_ids,),
            )

        _store_configs(c, str(collection.server_id), collection.configs)

        c.execute(
            "UPDATE servers SET last_seen_at = now(), agent_version = %s, "
            "exec_monitor = %s, "
            "status = CASE WHEN status = 'enrolling' THEN 'observing' ELSE status END "
            "WHERE id = %s",
            (collection.agent_version, collection.health.exec_monitor,
             collection.server_id),
        )

    # Truncation means the agent had more to say than it could fit. Mass
    # process spawning looks exactly like this, so it is never ignored.
    if collection.events_truncated:
        audit.record(
            "agent", "ingest.truncated",
            target_type="server", target_id=authenticated_server_id,
            detail={"dropped": collection.events_truncated},
        )

    # Endpoint rotation directives are attached here in P6, signed and probed.
    #
    # `accepts` tells the agent which optional parts of a collection this
    # control plane understands. The Collection model forbids unknown keys,
    # so an agent newer than its server would otherwise have every
    # collection rejected with a 422 and discarded while reporting success
    # -- which happened in 0.4.1 with a health field. An agent sends an
    # optional section only after seeing it named here, so an upgrade in
    # either order costs at most one collection interval of that section
    # rather than the whole fleet going quiet.
    return {
        "accepted": accepted,
        "duplicate": False,
        "accepts": ACCEPTS,
    }
