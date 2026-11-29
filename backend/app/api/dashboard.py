"""
Dashboard read endpoints.

Every list query filters through visible_servers(). A router that builds a list
without it leaks another client's fleet, so there is exactly one way in.

Endpoints for phases that don't exist yet return an explicit
{"implemented": false, "phase": "Pn"} rather than an empty list. An empty list
means "nothing to show"; this means "nothing is watching yet". Conflating the
two in a security tool is how people end up trusting a blank screen.
"""
from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

from ..actions.registry import REGISTRY
from .. import audit
from ..db import conn, one, query
from .deps import current_user, require, require_superadmin, visible_servers

router = APIRouter(prefix="/api/v1", tags=["dashboard"])


@router.get("/stats")
def stats(user: dict = Depends(require("servers", "read"))) -> dict:
    ids = visible_servers(user, "servers", "read")
    if not ids:
        return {"servers": 0, "events_24h": 0, "events_total": 0, "by_status": {}}

    counts = query(
        "SELECT status, count(*) AS n FROM servers WHERE id = ANY(%s) GROUP BY status",
        (ids,),
    )
    ev = one(
        "SELECT count(*) FILTER (WHERE observed_at > now() - interval '24 hours') AS d1,"
        " count(*) AS total FROM events WHERE server_id = ANY(%s)",
        (ids,),
    )
    stale = one(
        "SELECT count(*) AS n FROM servers WHERE id = ANY(%s) "
        "AND (last_seen_at IS NULL OR last_seen_at < now() - interval '30 minutes')",
        (ids,),
    )
    return {
        "servers": len(ids),
        "events_24h": ev["d1"] or 0,
        "events_total": ev["total"] or 0,
        "silent": stale["n"] or 0,
        "by_status": {r["status"]: r["n"] for r in counts},
    }


@router.get("/servers")
def list_servers(user: dict = Depends(require("servers", "read"))) -> list[dict]:
    ids = visible_servers(user, "servers", "read")
    if not ids:
        return []
    return [
        {
            "id": str(r["id"]),
            "hostname": r["hostname"],
            "display_name": r["display_name"],
            "os_family": r["os_family"],
            "os_version": r["os_version"],
            "agent_version": r["agent_version"],
            "status": r["status"],
            "trust": r["trust"],
            "last_seen_at": r["last_seen_at"].isoformat() if r["last_seen_at"] else None,
            "observation_until": (
                r["observation_until"].isoformat()
                if r["observation_until"] else None
            ),
            "event_count": r["event_count"],
            # A server that has stopped reporting is a finding, not an absence.
            # An agent killed by an attacker looks exactly like this.
            "silent": r["silent"],
        }
        for r in query(
            "SELECT s.*, "
            " (SELECT count(*) FROM events e WHERE e.server_id = s.id) AS event_count,"
            " (s.last_seen_at IS NULL OR s.last_seen_at < now() - interval '30 minutes')"
            "   AS silent "
            "FROM servers s WHERE s.id = ANY(%s) ORDER BY s.hostname",
            (ids,),
        )
    ]


@router.get("/fleet-map")
def fleet_map(user: dict = Depends(require("servers", "read"))) -> dict:
    """
    Everything the fleet view needs about a host, in one round trip.

    The Fleet page previously made three calls and reassembled them in the
    browser: /servers, /stats and the whole open-incident list, the last of
    which it fetched only to count by severity. That is a page whose cost
    grows with the number of incidents in the estate, and the estate has just
    demonstrated it can produce thirty in an afternoon.

    WHAT EACH FIELD IS FOR

    `worst_severity` and `open_incidents` colour the node. `silent` and
    `check_in_age_seconds` are the other half of the same question: a host
    with no incidents and no agent is not a quiet host, it is a host that
    stopped answering, and an attacker's first move once they notice the
    agent is to kill it. Green must mean "reporting and clean", never
    "not reporting".

    `blind_spots` is what this host cannot see about itself — auditd absent,
    a package database that failed its probe, a webroot sweep that matched
    nothing or was truncated. A node that looks healthy while blind is the
    thing an operator most needs distinguished from one that is actually
    healthy, and every one of those blind spots has cost this project a
    missed detection already.
    """
    ids = visible_servers(user, "servers", "read")
    if not ids:
        return {"servers": []}

    rows = query(
        "SELECT s.id, s.hostname, s.display_name, s.os_family, s.os_version,"
        "       s.agent_version, s.status, s.trust, s.last_seen_at,"
        "       s.observation_until,"
        "  (s.last_seen_at IS NULL"
        "   OR s.last_seen_at < now() - interval '30 minutes') AS silent,"
        "  EXTRACT(EPOCH FROM (now() - s.last_seen_at))::bigint AS check_in_age,"
        "  (SELECT count(*) FROM incidents i"
        "    WHERE i.server_id = s.id AND i.closed_at IS NULL) AS open_incidents,"
        "  (SELECT max(CASE i.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4"
        "                              WHEN 'medium' THEN 3 WHEN 'low' THEN 2"
        "                              ELSE 1 END)"
        "     FROM incidents i"
        "    WHERE i.server_id = s.id AND i.closed_at IS NULL) AS worst,"
        "  (SELECT c.health FROM collections c WHERE c.server_id = s.id"
        "    ORDER BY c.received_at DESC LIMIT 1) AS health "
        "FROM servers s WHERE s.id = ANY(%s) ORDER BY s.hostname",
        (ids,),
    )

    names = {5: "critical", 4: "high", 3: "medium", 2: "low", 1: "info"}
    out = []
    for r in rows:
        health = r["health"] or {}
        blind: list[str] = []

        monitor = health.get("exec_monitor")
        if not monitor or str(monitor).startswith("unavailable"):
            blind.append("short-lived processes not watched (auditd)")
        if health.get("package_probe") == "failed":
            blind.append("package database unreadable — ownership rules inert")
        if health.get("webroots_found") == 0 and r["os_family"] != "unknown":
            blind.append("no webroots matched — file monitoring may be inert")
        if health.get("webroot_scan_truncated"):
            blind.append("webroot sweep hit its ceiling — files were skipped")
        if health.get("truncated_by_stage"):
            blind.append(
                "collectors truncated: "
                + ", ".join(sorted(health["truncated_by_stage"]))
            )

        out.append({
            "id": str(r["id"]),
            "hostname": r["hostname"],
            "display_name": r["display_name"],
            "os_family": r["os_family"],
            "os_version": r["os_version"],
            "agent_version": r["agent_version"],
            "status": r["status"],
            "trust": r["trust"],
            "last_seen_at": r["last_seen_at"].isoformat() if r["last_seen_at"] else None,
            "check_in_age_seconds": int(r["check_in_age"]) if r["check_in_age"] is not None else None,
            "silent": r["silent"],
            "observing": bool(r["observation_until"]) and r["status"] == "observing",
            "open_incidents": r["open_incidents"],
            "worst_severity": names.get(r["worst"]),
            "blind_spots": blind,
        })
    return {"servers": out}


@router.get("/servers/{server_id}")
def get_server(
    server_id: str, user: dict = Depends(require("servers", "read", "server_id"))
) -> dict:
    row = one(
        "SELECT s.*, "
        " (SELECT count(*) FROM events e WHERE e.server_id = s.id) AS event_count "
        "FROM servers s WHERE s.id = %s",
        (server_id,),
    )
    if not row:
        raise HTTPException(status_code=404, detail="not found")

    breakdown = query(
        "SELECT event_type, count(*) AS n FROM events WHERE server_id = %s "
        "GROUP BY 1 ORDER BY 2 DESC",
        (server_id,),
    )
    collections = query(
        "SELECT agent_run_id, collected_at, received_at, event_count, signature_ok "
        "FROM collections WHERE server_id = %s ORDER BY collected_at DESC LIMIT 20",
        (server_id,),
    )
    return {
        "id": str(row["id"]),
        "hostname": row["hostname"],
        "display_name": row["display_name"],
        "os_family": row["os_family"],
        "os_version": row["os_version"],
        "agent_version": row["agent_version"],
        "status": row["status"],
        "trust": row["trust"],
        "trust_note": row["trust_note"],
        "owner_note": row["owner_note"],
        "last_seen_at": row["last_seen_at"].isoformat() if row["last_seen_at"] else None,
        "observation_until": (
            row["observation_until"].isoformat()
            if row["observation_until"] else None
        ),
        "created_at": row["created_at"].isoformat(),
        "event_count": row["event_count"],
        "event_breakdown": {r["event_type"]: r["n"] for r in breakdown},
        "collections": [
            {
                "agent_run_id": str(c["agent_run_id"]),
                "collected_at": c["collected_at"].isoformat(),
                "received_at": c["received_at"].isoformat(),
                "event_count": c["event_count"],
                "signature_ok": c["signature_ok"],
            }
            for c in collections
        ],
    }


@router.get("/events")
def list_events(
    user: dict = Depends(require("incidents", "read")),
    server_id: str | None = None,
    event_type: str | None = None,
    q: str | None = Query(default=None, max_length=200),
    before_id: int | None = None,
    limit: int = Query(default=100, ge=1, le=500),
) -> dict:
    ids = visible_servers(user, "incidents", "read")
    if not ids:
        return {"events": [], "next_before_id": None}
    if server_id:
        if server_id not in ids:
            raise HTTPException(status_code=404, detail="not found")
        ids = [server_id]

    sql = [
        "SELECT e.id, e.server_id, s.hostname, e.event_type, e.observed_at,"
        " e.subject, e.payload FROM events e JOIN servers s ON s.id = e.server_id"
        " WHERE e.server_id = ANY(%s)"
    ]
    params: list = [ids]
    if event_type:
        sql.append("AND e.event_type = %s")
        params.append(event_type)
    if q:
        # Parameterised. The search term reaches the planner as a value, never
        # as SQL text.
        sql.append("AND (e.subject ILIKE %s OR e.payload::text ILIKE %s)")
        params += [f"%{q}%", f"%{q}%"]
    if before_id:
        sql.append("AND e.id < %s")
        params.append(before_id)
    sql.append("ORDER BY e.id DESC LIMIT %s")
    params.append(limit)

    rows = query(" ".join(sql), tuple(params))
    return {
        "events": [
            {
                "id": r["id"],
                "server_id": str(r["server_id"]),
                "hostname": r["hostname"],
                "event_type": r["event_type"],
                "observed_at": r["observed_at"].isoformat(),
                "subject": r["subject"],
                "payload": r["payload"],
            }
            for r in rows
        ],
        "next_before_id": rows[-1]["id"] if len(rows) == limit else None,
    }


@router.get("/event-types")
def event_types(
    user: dict = Depends(require("incidents", "read")),
    server_id: str | None = None,
) -> list[dict]:
    """
    Counts must be scoped the same way the event list is. Otherwise the
    dropdown offers a type with zero events on the server being viewed, and
    the filter looks broken when it is working correctly.
    """
    ids = visible_servers(user, "incidents", "read")
    if not ids:
        return []
    if server_id:
        if server_id not in ids:
            raise HTTPException(status_code=404, detail="not found")
        ids = [server_id]
    return [
        {"event_type": r["event_type"], "count": r["n"]}
        for r in query(
            "SELECT event_type, count(*) AS n FROM events WHERE server_id = ANY(%s) "
            "GROUP BY 1 ORDER BY 2 DESC",
            (ids,),
        )
    ]


@router.get("/actions")
def list_actions(user: dict = Depends(current_user)) -> list[dict]:
    """The allow-list, so the UI can show what exists and what it would need."""
    return [
        {
            "id": a.id,
            "kind": a.kind,
            "summary": a.summary,
            "params": [{"name": p.name, "type": p.type, "description": p.description}
                       for p in a.params],
        }
        for a in REGISTRY.values()
    ]


@router.get("/audit")
def list_audit(
    user: dict = Depends(require_superadmin),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict]:
    return [
        {
            "id": r["id"],
            "occurred_at": r["occurred_at"].isoformat(),
            "actor_type": r["actor_type"],
            "actor_id": str(r["actor_id"]) if r["actor_id"] else None,
            "action": r["action"],
            "target_type": r["target_type"],
            "target_id": r["target_id"],
            "detail": r["detail"],
            "ip": str(r["ip"]) if r["ip"] else None,
        }
        for r in query(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT %s", (limit,)
        )
    ]


# ---------------------------------------------------------------------------
# placeholders
# ---------------------------------------------------------------------------
# "implemented": false is not the same as an empty list, and the UI says so
# plainly. A security dashboard that shows "0 incidents" when nothing is
# actually looking for incidents is worse than one that shows nothing at all.


@router.get("/incidents")
def list_incidents(
    user: dict = Depends(require("incidents", "read")),
    status: str | None = None,
    bucket: str | None = Query(
        default=None, description="open | examined | closed | all"
    ),
    severity: str | None = Query(default=None, description="comma-separated"),
    server_id: str | None = None,
    signal: str | None = Query(default=None, description="a triage signal code"),
    since: str | None = Query(default=None, description="ISO-8601"),
    until: str | None = Query(default=None, description="ISO-8601"),
    q: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=100, ge=1, le=500),
) -> dict:
    """
    The incident list, filtered.

    WHY FILTERS ARE NOT COSMETIC HERE

    A console nobody can narrow is a console people stop reading, and this
    one has already proved it: a single empty rpmdb opened eight high-severity
    incidents on a clean host, and one composer install opened twenty-eight
    more. Being able to say "show me critical on this host" or "show me
    everything that fired executable_dropped_in_webroot" is what lets an
    operator find the real one in that list rather than scrolling past it.

    `signal` searches triage_reasons, which is where that arithmetic lives —
    it is the filter that separates "what is wrong" from "which rule is
    misbehaving", and both are questions worth asking.

    Every filter narrows within the caller's visible servers. None of them
    can widen it.
    """
    ids = visible_servers(user, "incidents", "read")
    if not ids:
        return {"implemented": True, "incidents": [], "total": 0}

    if server_id:
        # Intersect rather than replace: a server_id the caller cannot see
        # must return nothing, not everything.
        ids = [i for i in ids if str(i) == server_id]
        if not ids:
            return {"implemented": True, "incidents": [], "total": 0}

    sql = [
        "SELECT i.*, s.hostname, s.trust FROM incidents i "
        "JOIN servers s ON s.id = i.server_id WHERE i.server_id = ANY(%s)"
    ]
    params: list = [ids]

    # `bucket` drives the tabs, `status` picks one exact disposition. They
    # answer different questions and both are useful: "show me everything
    # examined" and "show me the ones marked benign" are not the same list.
    #
    # Membership is computed from the timestamps rather than from the status
    # word, so a row can never appear in two tabs at once — which is the
    # failure this shape exists to prevent.
    if bucket == "open":
        sql.append("AND i.closed_at IS NULL AND i.examined_at IS NULL")
    elif bucket == "examined":
        sql.append("AND i.closed_at IS NULL AND i.examined_at IS NOT NULL")
    elif bucket == "closed":
        sql.append("AND i.closed_at IS NOT NULL")
    elif bucket and bucket != "all":
        raise HTTPException(
            status_code=400,
            detail="bucket must be open, examined, closed or all",
        )

    if status == "open":
        sql.append("AND i.closed_at IS NULL")
    elif status:
        sql.append("AND i.status = %s")
        params.append(status)

    sev = [s.strip() for s in (severity or "").split(",") if s.strip()]
    if sev:
        sql.append("AND i.severity::text = ANY(%s)")
        params.append(sev)

    if signal:
        # Matched against the code field specifically, not anywhere in the
        # blob. A substring search over the whole JSON would also match a
        # signal's prose detail, so searching for "cron_new" would return
        # incidents whose reasons merely mention cron.
        sql.append(
            "AND EXISTS (SELECT 1 FROM jsonb_array_elements(i.triage_reasons) r"
            " WHERE r->>'code' = %s)"
        )
        params.append(signal)

    for clause, value in (("AND i.opened_at >= %s", since),
                          ("AND i.opened_at <= %s", until)):
        if value:
            try:
                params.append(datetime.fromisoformat(value.replace("Z", "+00:00")))
            except ValueError:
                raise HTTPException(
                    status_code=400,
                    detail=f"not a date I can read: {value[:40]}",
                )
            sql.append(clause)

    if q:
        # Title and hostname. Escaped for LIKE so a search containing % or _
        # searches for those characters instead of becoming a wildcard.
        needle = "%" + q.replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_") + "%"
        sql.append("AND (i.title ILIKE %s ESCAPE '\\' OR s.hostname ILIKE %s ESCAPE '\\')")
        params.extend([needle, needle])

    sql.append(
        "ORDER BY CASE i.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4"
        " WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC,"
        " i.triage_score DESC, i.opened_at DESC LIMIT %s"
    )
    params.append(limit)

    rows = query(" ".join(sql), tuple(params))

    return {
        "implemented": True,
        "incidents": [
            {
                "id": str(r["id"]),
                "server_id": str(r["server_id"]),
                "hostname": r["hostname"],
                "trust": r["trust"],
                "title": r["title"],
                "status": r["status"],
                "severity": r["severity"],
                "score": float(r["triage_score"]),
                "reasons": r["triage_reasons"],
                "opened_at": r["opened_at"].isoformat(),
                "last_seen_at": r["last_seen_at"].isoformat() if r["last_seen_at"] else None,
                "closed_at": r["closed_at"].isoformat() if r["closed_at"] else None,
                "examined_at": r["examined_at"].isoformat() if r["examined_at"] else None,
                "kb_entry_id": str(r["kb_entry_id"]) if r["kb_entry_id"] else None,
            }
            for r in rows
        ],
        # So the UI can say "showing 100 of 500" rather than silently
        # truncating, which is how a filtered view quietly hides the one that
        # mattered.
        "total": len(rows),
        "truncated": len(rows) >= limit,
    }


@router.get("/incident-signals")
def incident_signals(
    user: dict = Depends(require("incidents", "read")),
) -> dict:
    """
    Which signal codes actually appear, with counts.

    Populates the signal filter from reality rather than from a hardcoded
    list that drifts out of step with rules.py every time a rule is added.
    It is also the fastest way to see a rule misbehaving across the fleet:
    `unpackaged_daemon_name` sitting at the top with a count matching the
    number of daemons on a host is the shape of a broken check, and is what
    detector_fault.py now catches automatically.
    """
    ids = visible_servers(user, "incidents", "read")
    if not ids:
        return {"signals": []}
    rows = query(
        "SELECT r->>'code' AS code, count(*) AS n,"
        "       count(*) FILTER (WHERE i.closed_at IS NULL) AS open "
        "  FROM incidents i,"
        "       LATERAL jsonb_array_elements(i.triage_reasons) r "
        " WHERE i.server_id = ANY(%s) AND r->>'code' IS NOT NULL "
        " GROUP BY 1 ORDER BY 2 DESC LIMIT 100",
        (ids,),
    )
    return {
        "signals": [
            {"code": r["code"], "count": r["n"], "open": r["open"]} for r in rows
        ]
    }


@router.get("/incidents/{incident_id}")
def get_incident(
    incident_id: str, user: dict = Depends(require("incidents", "read"))
) -> dict:
    ids = visible_servers(user, "incidents", "read")
    row = one(
        "SELECT i.*, s.hostname, s.trust FROM incidents i "
        "JOIN servers s ON s.id = i.server_id "
        "WHERE i.id = %s AND i.server_id = ANY(%s)",
        (incident_id, ids),
    )
    if not row:
        raise HTTPException(status_code=404, detail="not found")

    evs = query(
        "SELECT e.id, e.event_type, e.observed_at, e.subject, e.payload "
        "FROM events e JOIN incident_events ie ON ie.event_id = e.id "
        "WHERE ie.incident_id = %s ORDER BY e.observed_at DESC LIMIT 200",
        (incident_id,),
    )
    return {
        "id": str(row["id"]),
        "server_id": str(row["server_id"]),
        "hostname": row["hostname"],
        "trust": row["trust"],
        "title": row["title"],
        "status": row["status"],
        "severity": row["severity"],
        "score": float(row["triage_score"]),
        "reasons": row["triage_reasons"],
        "opened_at": row["opened_at"].isoformat(),
        "last_seen_at": row["last_seen_at"].isoformat() if row["last_seen_at"] else None,
        "closed_at": row["closed_at"].isoformat() if row["closed_at"] else None,
        "examined_at": row["examined_at"].isoformat() if row["examined_at"] else None,
        "kb_entry_id": str(row["kb_entry_id"]) if row["kb_entry_id"] else None,
        "resolution_note": row["resolution_note"],
        "analysis": None,
        "analysis_note": "LLM analysis is P3. This incident was scored by rules only.",
        "events": [
            {
                "id": e["id"],
                "event_type": e["event_type"],
                "observed_at": e["observed_at"].isoformat(),
                "subject": e["subject"],
                "payload": e["payload"],
            }
            for e in evs
        ],
    }


class IncidentStatusIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str
    note: str | None = Field(default=None, max_length=4000)
    # Only meaningful with status='benign': also add this incident's
    # identities to the server's baseline as suppressed, so the same
    # authorised activity stops opening the same incident every week.
    suppress: bool = False


# What a person may set. 'analyzing' and 'awaiting_review' are the machine's
# own states and are not settable by hand.
#
# THE FOUR ENDINGS, AND WHY THERE ARE FOUR
#
# Each implies a different next action, and collapsing any two of them
# destroys the signal that tells you which action to take:
#
#   examined        real, understood, on the record   -> write it up
#   resolved        real, and dealt with              -> nothing
#   benign          real, and authorised              -> suppress the identity
#   false_positive  the rule was wrong                -> fix the rule
#
# `benign` and `false_positive` are the pair people conflate, and the cost of
# conflating them is concrete. Eight incidents on kp1 came from an empty rpmdb
# reporting every daemon as unpackaged: the rule was wrong, and the fix was in
# the agent. Twenty-eight on tenggirivm-c came from a composer install landing
# a vendored libsvm tree in a webroot with the executable bit set: the rule
# was right and the activity was authorised. File the second as a false
# positive and the next person learns that executable_dropped_in_webroot is
# unreliable — and the person after that deletes it, at which point a real web
# shell walks in unchallenged.
TERMINAL = {"resolved", "false_positive", "benign"}
EXAMINED = "examined"
REOPEN = "open"
SETTABLE = TERMINAL | {EXAMINED, REOPEN}

# A claim that the rules were wrong, or that hostile-looking activity was
# authorised, is a claim the next person has to be able to check. One
# sentence is the difference between a record and a cleared list.
NEEDS_NOTE = {"false_positive", "benign"}


@router.post("/incidents/{incident_id}/status")
def set_incident_status(
    incident_id: str,
    body: IncidentStatusIn,
    user: dict = Depends(require("incidents", "update")),
) -> dict:
    """
    Close an incident, or reopen one that was closed in error.

    THE GAP THIS FILLS

    The schema has carried status, closed_at, closed_by and resolution_note
    since P1, the enum has had 'resolved' and 'false_positive' just as long,
    and until now nothing wrote any of them. Incidents could be opened and
    never closed.

    That is not a cosmetic omission. `_persist` matches open incidents by
    cluster key, so an incident that cannot be closed also cannot be
    superseded: the same cluster keeps updating one ever-growing row
    forever. And a console where every false positive stays on the list
    permanently is a console people stop reading, which defeats the point of
    the tool more completely than a missed detection would.

    Closing is a decision, so it is audited with whatever reason was given.
    Reopening is audited too — a wrongly closed incident must be
    recoverable, and the fact that it was closed and reopened is part of the
    record rather than something to erase.
    """
    ids = visible_servers(user, "incidents", "update")
    inc = one(
        "SELECT i.*, s.hostname FROM incidents i JOIN servers s ON s.id = i.server_id "
        "WHERE i.id = %s AND i.server_id = ANY(%s)",
        (incident_id, ids),
    )
    if not inc:
        raise HTTPException(status_code=404, detail="not found")

    if body.status not in SETTABLE:
        raise HTTPException(
            status_code=400,
            detail=f"status must be one of {sorted(SETTABLE)}",
        )

    if body.status in NEEDS_NOTE and not (body.note or "").strip():
        what = (
            "a false positive needs a note saying what was actually going on"
            if body.status == "false_positive"
            else "marking this benign needs a note saying who authorised the "
                 "activity — the rule was right, so the next person needs to "
                 "know why it is fine here"
        )
        raise HTTPException(status_code=400, detail=what)

    suppressed = 0
    with conn() as c:
        if body.status == REOPEN:
            # Clears examined_at as well as closed_at. Reopening means it is
            # back in the live queue, and a row that is both open and
            # examined would sit in two tabs at once. The history is not
            # lost: every transition is in the audit log.
            c.execute(
                "UPDATE incidents SET status = 'open', closed_at = NULL,"
                " closed_by = NULL, examined_at = NULL, examined_by = NULL"
                " WHERE id = %s",
                (incident_id,),
            )
        elif body.status == EXAMINED:
            # Deliberately does NOT set closed_at. Examined is the middle
            # state: off the live queue, because a queue nobody can clear is
            # a queue people stop reading, but not filed away as finished —
            # this is exactly the set somebody returns to in order to write
            # the incident up.
            c.execute(
                "UPDATE incidents SET status = 'examined', examined_at = now(),"
                " examined_by = %s, resolution_note = COALESCE(%s, resolution_note),"
                " closed_at = NULL, closed_by = NULL WHERE id = %s",
                (user["id"], (body.note or "").strip() or None, incident_id),
            )
        else:
            c.execute(
                "UPDATE incidents SET status = %s, closed_at = now(),"
                " closed_by = %s, resolution_note = %s WHERE id = %s",
                (body.status, user["id"], (body.note or "").strip() or None,
                 incident_id),
            )

        if body.status == "benign" and body.suppress:
            suppressed = _suppress_incident_identities(
                c, incident_id, str(inc["server_id"]), user, body.note or ""
            )

    audit.record(
        "user",
        "incident.reopen" if body.status == REOPEN
        else "incident.examined" if body.status == EXAMINED
        else "incident.close",
        actor_id=str(user["id"]),
        target_type="incident", target_id=incident_id,
        detail={
            "from": inc["status"], "to": body.status,
            "severity": inc["severity"], "score": float(inc["triage_score"]),
            "hostname": inc["hostname"],
            "note": (body.note or "")[:500] or None,
            "suppressed_identities": suppressed,
        },
    )
    return {"status": body.status, "suppressed": suppressed}


def _suppress_incident_identities(
    c, incident_id: str, server_id: str, user: dict, reason: str
) -> int:
    """
    Stop authorised activity from reopening the same incident every week.

    Only reachable from `benign`, and never from `false_positive`: a wrong
    rule must be fixed, not silenced, and silencing it here would hide the
    next genuine hit on the same identity as well.

    The identities come from the incident's own events, through the same
    `_baseline_identity` the triage engine uses to decide what is normal, so
    what gets suppressed is exactly what would otherwise be scored again.
    Existing rows are moved to 'suppressed'; rows that do not exist yet are
    created in that state, because the whole point is the NEXT occurrence.

    Returns how many identities were affected — the caller audits it, and an
    operator who expected one and got forty has learned something useful
    about what that incident actually contained.
    """
    from ..triage.engine import _baseline_identity

    rows = c.execute(
        "SELECT e.event_type, e.payload FROM events e "
        "JOIN incident_events ie ON ie.event_id = e.id "
        "WHERE ie.incident_id = %s LIMIT 500",
        (incident_id,),
    ).fetchall()

    identities = set()
    for r in rows:
        ident = _baseline_identity(r["event_type"], r["payload"] or {})
        if ident and ident[1]:
            identities.add(ident)

    for dimension, key in identities:
        c.execute(
            "INSERT INTO baselines(server_id, dimension, key, state, first_seen,"
            " last_seen, suppressed_by, suppress_reason)"
            " VALUES(%s,%s,%s,'suppressed', now(), now(), %s, %s)"
            " ON CONFLICT (server_id, dimension, key) DO UPDATE SET"
            " state = 'suppressed', suppressed_by = EXCLUDED.suppressed_by,"
            " suppress_reason = EXCLUDED.suppress_reason",
            (server_id, dimension, key, user["id"], reason[:500] or None),
        )
    return len(identities)


# Reports moved to api/reports.py when P4 was built.


@router.get("/llm-providers")
def list_providers(user: dict = Depends(require_superadmin)) -> dict:
    rows = query(
        "SELECT id, label, vendor, model, role, enabled, api_key_last4, "
        "last_ok_at, last_error FROM llm_providers ORDER BY label"
    )
    return {
        "implemented": True,
        "providers": [
            {
                "id": str(r["id"]),
                "label": r["label"],
                "vendor": r["vendor"],
                "model": r["model"],
                "role": r["role"],
                "enabled": r["enabled"],
                "api_key_last4": r["api_key_last4"],
                "last_ok_at": r["last_ok_at"].isoformat() if r["last_ok_at"] else None,
                "last_error": r["last_error"],
            }
            for r in rows
        ],
    }
