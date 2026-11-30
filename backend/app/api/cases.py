"""
Cases: one investigation over many hosts.

An incident is per-host by schema and by design. A case is the object that
says nine of them are the same thing, carries the working notes, and holds
the values the investigation is about -- including ones no incident has
picked up yet, which is where the next affected host usually shows up first.

VISIBILITY

A case is visible only to a caller who can see EVERY server it touches.

That is stricter than the rest of this API, where a list is filtered to the
caller's fleet, and the reason is that a case is mostly free text written by
somebody looking at the whole estate. A title like "web shell across the
student-portal tier" names hosts in prose; a summary explains which ones
were rebuilt. There is no way to filter that down to a subset, so a case
that spans a host you cannot see is a case you cannot see.

A case with no incidents yet touches no servers and is visible to anyone who
may read incidents. That is deliberate -- an empty case is a title and
nothing else -- and it stops the object being unusable in the minutes
between creating it and attaching the first incident.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from .. import audit
from ..db import conn, one, query
from .deps import current_user, require, visible_servers
from .entities import ENTITY_TYPES
from .timeline import parse_timestamp

router = APIRouter(prefix="/api/v1", tags=["cases"])

SEVERITIES = ("info", "low", "medium", "high", "critical")
STATUSES = ("open", "contained", "closed")


class CaseCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    summary: str | None = Field(default=None, max_length=20000)
    severity: str = "info"


class CasePatch(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    summary: str | None = Field(default=None, max_length=20000)
    severity: str | None = None
    status: str | None = None
    resolution_note: str | None = Field(default=None, max_length=20000)


class AttachIncident(BaseModel):
    incident_id: str
    rationale: str | None = Field(default=None, max_length=2000)


class PinEntity(BaseModel):
    entity_type: str
    value: str = Field(min_length=1, max_length=4096)
    note: str | None = Field(default=None, max_length=2000)


class NoteCreate(BaseModel):
    body: str = Field(min_length=1, max_length=20000)
    occurred_at: str | None = None


def _author_label(user: dict) -> str:
    return user.get("email") or "unknown"


def readable_case(case_id: str, user: dict) -> dict:
    """
    Load a case, or 404 if the caller cannot see all of it.

    One query decides both questions, so there is no window in which the
    case is fetched and then checked: the NOT EXISTS says "no incident of
    this case sits on a server outside your fleet".
    """
    ids = visible_servers(user, "incidents", "read")
    row = one(
        "SELECT c.* FROM cases c WHERE c.id = %s"
        " AND NOT EXISTS ("
        "   SELECT 1 FROM case_incidents ci"
        "   JOIN incidents i ON i.id = ci.incident_id"
        "   WHERE ci.case_id = c.id AND NOT (i.server_id = ANY(%s))"
        " )",
        (case_id, ids),
    )
    if not row:
        # 404 and not 403: a 403 would confirm that a case exists which
        # spans hosts the caller is not allowed to know about, which is the
        # thing the rule is for.
        raise HTTPException(status_code=404, detail="not found")
    return row


def _case_json(row: dict) -> dict:
    return {
        "id": str(row["id"]),
        "title": row["title"],
        "summary": row["summary"],
        "status": row["status"],
        "severity": row["severity"],
        "opened_at": row["opened_at"].isoformat(),
        "closed_at": row["closed_at"].isoformat() if row["closed_at"] else None,
        "resolution_note": row["resolution_note"],
    }


# ---------------------------------------------------------------------------
# the case itself
# ---------------------------------------------------------------------------


@router.post("/cases", status_code=201)
def create_case(
    body: CaseCreate, user: dict = Depends(require("incidents", "create"))
) -> dict:
    if body.severity not in SEVERITIES:
        raise HTTPException(
            status_code=400,
            detail=f"severity must be one of {', '.join(SEVERITIES)}",
        )
    with conn() as c:
        row = c.execute(
            "INSERT INTO cases(title, summary, severity, opened_by)"
            " VALUES(%s,%s,%s,%s) RETURNING *",
            (body.title, body.summary, body.severity, user["id"]),
        ).fetchone()
    audit.record(
        "user", "case.create", actor_id=str(user["id"]),
        target_type="case", target_id=str(row["id"]),
        detail={"title": body.title, "severity": body.severity},
    )
    return _case_json(row)


@router.get("/cases")
def list_cases(
    user: dict = Depends(require("incidents", "read")),
    status: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
) -> dict:
    """
    Cases the caller can see in full, with the counts that make the list
    readable without opening each one.
    """
    ids = visible_servers(user, "incidents", "read")
    if status and status not in STATUSES:
        raise HTTPException(
            status_code=400, detail=f"status must be one of {', '.join(STATUSES)}"
        )

    sql = [
        "SELECT c.*,"
        " (SELECT count(*) FROM case_incidents ci WHERE ci.case_id = c.id)"
        "   AS incident_count,"
        " (SELECT count(DISTINCT i.server_id) FROM case_incidents ci"
        "   JOIN incidents i ON i.id = ci.incident_id"
        "   WHERE ci.case_id = c.id) AS server_count,"
        " (SELECT count(*) FROM case_notes n WHERE n.case_id = c.id)"
        "   AS note_count,"
        " (SELECT count(*) FROM case_entities e WHERE e.case_id = c.id)"
        "   AS entity_count,"
        # The worst incident in it, next to the severity a person set. When
        # they disagree that is worth seeing, in either direction.
        " (SELECT max(i.severity) FROM case_incidents ci"
        "   JOIN incidents i ON i.id = ci.incident_id"
        "   WHERE ci.case_id = c.id)::text AS max_incident_severity"
        " FROM cases c WHERE NOT EXISTS ("
        "   SELECT 1 FROM case_incidents ci"
        "   JOIN incidents i ON i.id = ci.incident_id"
        "   WHERE ci.case_id = c.id AND NOT (i.server_id = ANY(%s)))"
    ]
    params: list = [ids]
    if status:
        sql.append("AND c.status = %s")
        params.append(status)
    sql.append("ORDER BY c.opened_at DESC LIMIT %s")
    params.append(limit)

    return {
        "cases": [
            {
                **_case_json(r),
                "incident_count": r["incident_count"],
                "server_count": r["server_count"],
                "note_count": r["note_count"],
                "entity_count": r["entity_count"],
                "max_incident_severity": r["max_incident_severity"],
            }
            for r in query(" ".join(sql), tuple(params))
        ]
    }


@router.get("/cases/{case_id}")
def get_case(case_id: str, user: dict = Depends(require("incidents", "read"))) -> dict:
    row = readable_case(case_id, user)

    incidents = query(
        "SELECT i.id, i.title, i.status, i.severity, i.opened_at, i.closed_at,"
        " i.examined_at, i.server_id, s.hostname, s.display_name,"
        " ci.rationale, ci.added_at"
        " FROM case_incidents ci"
        " JOIN incidents i ON i.id = ci.incident_id"
        " JOIN servers s ON s.id = i.server_id"
        " WHERE ci.case_id = %s"
        " ORDER BY i.opened_at",
        (case_id,),
    )
    entities = query(
        "SELECT e.entity_type, e.value, e.note, e.added_at,"
        # Whether it has actually been seen, and where. A pinned value that
        # has never appeared is a watch item; one appearing on a host that is
        # not in the case yet is the next thing to look at.
        " (SELECT count(*) FROM event_entities ee"
        "   WHERE ee.entity_type = e.entity_type AND ee.value = e.value)"
        "   AS event_count,"
        " (SELECT count(DISTINCT ee.server_id) FROM event_entities ee"
        "   WHERE ee.entity_type = e.entity_type AND ee.value = e.value)"
        "   AS server_count"
        " FROM case_entities e WHERE e.case_id = %s"
        " ORDER BY e.added_at",
        (case_id,),
    )
    notes = query(
        "SELECT n.id, n.body, n.author_label, n.occurred_at, n.created_at"
        " FROM case_notes n WHERE n.case_id = %s ORDER BY n.created_at DESC",
        (case_id,),
    )

    span = one(
        "SELECT min(i.opened_at) AS first, max(coalesce(i.closed_at,"
        " i.opened_at)) AS last FROM case_incidents ci"
        " JOIN incidents i ON i.id = ci.incident_id WHERE ci.case_id = %s",
        (case_id,),
    )

    return {
        **_case_json(row),
        "span": {
            "first_incident_at": span["first"].isoformat() if span["first"] else None,
            "last_activity_at": span["last"].isoformat() if span["last"] else None,
        },
        "servers": sorted({str(i["server_id"]) for i in incidents}),
        "incidents": [
            {
                "id": str(i["id"]),
                "title": i["title"],
                "status": i["status"],
                "severity": i["severity"],
                "server_id": str(i["server_id"]),
                "hostname": i["hostname"],
                "display_name": i["display_name"],
                "opened_at": i["opened_at"].isoformat(),
                "closed_at": i["closed_at"].isoformat() if i["closed_at"] else None,
                "examined_at": (
                    i["examined_at"].isoformat() if i["examined_at"] else None
                ),
                "rationale": i["rationale"],
                "added_at": i["added_at"].isoformat(),
            }
            for i in incidents
        ],
        "entities": [
            {
                "entity_type": e["entity_type"],
                "value": e["value"],
                "note": e["note"],
                "added_at": e["added_at"].isoformat(),
                "event_count": e["event_count"],
                "server_count": e["server_count"],
            }
            for e in entities
        ],
        "notes": [
            {
                "id": str(n["id"]),
                "body": n["body"],
                "author_label": n["author_label"],
                "occurred_at": (
                    n["occurred_at"].isoformat() if n["occurred_at"] else None
                ),
                "created_at": n["created_at"].isoformat(),
            }
            for n in notes
        ],
    }


@router.patch("/cases/{case_id}")
def update_case(
    case_id: str,
    body: CasePatch,
    user: dict = Depends(require("incidents", "update")),
) -> dict:
    readable_case(case_id, user)

    if body.severity is not None and body.severity not in SEVERITIES:
        raise HTTPException(status_code=400, detail="unknown severity")
    if body.status is not None and body.status not in STATUSES:
        raise HTTPException(status_code=400, detail="unknown status")

    sets: list[str] = []
    params: list = []
    for column, value in (
        ("title", body.title),
        ("summary", body.summary),
        ("severity", body.severity),
        ("resolution_note", body.resolution_note),
    ):
        if value is not None:
            sets.append(f"{column} = %s")
            params.append(value)

    if body.status is not None:
        sets.append("status = %s")
        params.append(body.status)
        # closed_at is not set by the caller. The CHECK constraint in 017
        # requires status='closed' and closed_at to agree, and letting a
        # client supply the timestamp is how they come apart.
        if body.status == "closed":
            sets += ["closed_at = now()", "closed_by = %s"]
            params.append(user["id"])
        else:
            sets += ["closed_at = NULL", "closed_by = NULL"]

    if not sets:
        raise HTTPException(status_code=400, detail="nothing to update")

    params.append(case_id)
    with conn() as c:
        row = c.execute(
            f"UPDATE cases SET {', '.join(sets)} WHERE id = %s RETURNING *",
            tuple(params),
        ).fetchone()

    audit.record(
        "user", "case.update", actor_id=str(user["id"]),
        target_type="case", target_id=case_id,
        # Which fields changed, not what they changed to: summary and
        # resolution_note are prose, sometimes pages of it, and the audit log
        # is read far more widely than a case is.
        detail={
            "changed": sorted(
                k for k, v in body.model_dump().items() if v is not None
            ),
            "status": body.status,
            "severity": body.severity,
        },
    )
    return _case_json(row)


# ---------------------------------------------------------------------------
# membership
# ---------------------------------------------------------------------------


@router.post("/cases/{case_id}/incidents", status_code=201)
def attach_incident(
    case_id: str,
    body: AttachIncident,
    user: dict = Depends(require("incidents", "update")),
) -> dict:
    """
    Attach an incident, if the caller can see both it and the whole case.

    The incident check is separate and necessary: a caller could otherwise
    attach an incident from a host they cannot see, which would both act on
    something invisible to them and -- because visibility is all-or-nothing
    -- hide the case from themselves.
    """
    readable_case(case_id, user)
    ids = visible_servers(user, "incidents", "read")
    inc = one(
        "SELECT id, server_id, title FROM incidents"
        " WHERE id = %s AND server_id = ANY(%s)",
        (body.incident_id, ids),
    )
    if not inc:
        raise HTTPException(status_code=404, detail="incident not found")

    with conn() as c:
        c.execute(
            "INSERT INTO case_incidents(case_id, incident_id, added_by, rationale)"
            " VALUES(%s,%s,%s,%s)"
            # Re-attaching is not an error -- it is a double click, or two
            # people reaching the same conclusion. The rationale is updated
            # because the second one was typed more recently.
            " ON CONFLICT (case_id, incident_id) DO UPDATE"
            " SET rationale = coalesce(EXCLUDED.rationale, case_incidents.rationale)",
            (case_id, body.incident_id, user["id"], body.rationale),
        )
    audit.record(
        "user", "case.attach_incident", actor_id=str(user["id"]),
        target_type="case", target_id=case_id,
        detail={"incident_id": body.incident_id, "rationale": body.rationale},
    )
    return {"ok": True}


@router.delete("/cases/{case_id}/incidents/{incident_id}", status_code=204)
def detach_incident(
    case_id: str,
    incident_id: str,
    user: dict = Depends(require("incidents", "update")),
):
    readable_case(case_id, user)
    with conn() as c:
        c.execute(
            "DELETE FROM case_incidents WHERE case_id = %s AND incident_id = %s",
            (case_id, incident_id),
        )
    audit.record(
        "user", "case.detach_incident", actor_id=str(user["id"]),
        target_type="case", target_id=case_id,
        detail={"incident_id": incident_id},
    )


# ---------------------------------------------------------------------------
# the values the case is about
# ---------------------------------------------------------------------------


@router.post("/cases/{case_id}/entities", status_code=201)
def pin_entity(
    case_id: str,
    body: PinEntity,
    user: dict = Depends(require("incidents", "update")),
) -> dict:
    """
    Pin a value to the case.

    No check that the value has ever been seen. A value worth watching for
    is worth pinning before it appears -- an address from somebody else's
    advisory, a hash from a vendor bulletin -- and refusing those would make
    the case a record of what has already happened rather than of what is
    being looked for.
    """
    readable_case(case_id, user)
    if body.entity_type not in ENTITY_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"unknown entity type; expected one of {', '.join(ENTITY_TYPES)}",
        )
    with conn() as c:
        c.execute(
            "INSERT INTO case_entities(case_id, entity_type, value, note, added_by)"
            " VALUES(%s,%s,%s,%s,%s)"
            " ON CONFLICT (case_id, entity_type, value) DO UPDATE"
            " SET note = coalesce(EXCLUDED.note, case_entities.note)",
            (case_id, body.entity_type, body.value, body.note, user["id"]),
        )
    audit.record(
        "user", "case.pin_entity", actor_id=str(user["id"]),
        target_type="case", target_id=case_id,
        detail={"entity_type": body.entity_type, "value": body.value},
    )
    return {"ok": True}


@router.delete("/cases/{case_id}/entities", status_code=204)
def unpin_entity(
    case_id: str,
    entity_type: str = Query(...),
    value: str = Query(..., max_length=4096),
    user: dict = Depends(require("incidents", "update")),
):
    """
    Query parameters, not path segments: the value is often a path, and
    /cases/x/entities/path//var/www/.x is not a URL worth debugging.
    """
    readable_case(case_id, user)
    with conn() as c:
        c.execute(
            "DELETE FROM case_entities WHERE case_id = %s"
            " AND entity_type = %s AND value = %s",
            (case_id, entity_type, value),
        )
    audit.record(
        "user", "case.unpin_entity", actor_id=str(user["id"]),
        target_type="case", target_id=case_id,
        detail={"entity_type": entity_type, "value": value},
    )


# ---------------------------------------------------------------------------
# notes
# ---------------------------------------------------------------------------


@router.post("/cases/{case_id}/notes", status_code=201)
def add_note(
    case_id: str,
    body: NoteCreate,
    user: dict = Depends(require("incidents", "create")),
) -> dict:
    readable_case(case_id, user)
    occurred = parse_timestamp("occurred_at", body.occurred_at)
    with conn() as c:
        row = c.execute(
            "INSERT INTO case_notes(case_id, body, author_id, author_label,"
            " occurred_at) VALUES(%s,%s,%s,%s,%s) RETURNING *",
            (case_id, body.body, user["id"], _author_label(user), occurred),
        ).fetchone()
    audit.record(
        "user", "case.note", actor_id=str(user["id"]),
        target_type="case", target_id=case_id,
        # The note body is not copied into the audit log. It is already
        # stored, attributed and immutable enough, and audit detail is read
        # far more widely than case notes are.
        detail={"note_id": str(row["id"])},
    )
    return {
        "id": str(row["id"]),
        "body": row["body"],
        "author_label": row["author_label"],
        "occurred_at": (
            row["occurred_at"].isoformat() if row["occurred_at"] else None
        ),
        "created_at": row["created_at"].isoformat(),
    }


# ---------------------------------------------------------------------------
# the other direction
# ---------------------------------------------------------------------------


@router.get("/incidents/{incident_id}/cases")
def cases_for_incident(
    incident_id: str,
    user: dict = Depends(require("incidents", "read")),
) -> dict:
    """
    Which investigations this incident is part of.

    Needed on the incident page: the thing that makes a case worth keeping is
    that somebody opening one of its nine incidents a month later is told it
    was never a lone event.

    Only cases the caller can see in full, by the same rule as everywhere
    else here -- so an incident can belong to a case that is not listed, and
    that is the intended answer rather than a gap.
    """
    ids = visible_servers(user, "incidents", "read")
    if not one("SELECT id FROM incidents WHERE id = %s AND server_id = ANY(%s)",
               (incident_id, ids)):
        raise HTTPException(status_code=404, detail="not found")

    rows = query(
        "SELECT c.id, c.title, c.status, c.severity, c.opened_at,"
        " ci.rationale,"
        " (SELECT count(*) FROM case_incidents x WHERE x.case_id = c.id)"
        "   AS incident_count"
        " FROM case_incidents ci JOIN cases c ON c.id = ci.case_id"
        " WHERE ci.incident_id = %s"
        " AND NOT EXISTS ("
        "   SELECT 1 FROM case_incidents ci2"
        "   JOIN incidents i2 ON i2.id = ci2.incident_id"
        "   WHERE ci2.case_id = c.id AND NOT (i2.server_id = ANY(%s)))"
        " ORDER BY c.opened_at DESC",
        (incident_id, ids),
    )
    return {
        "cases": [
            {
                "id": str(r["id"]),
                "title": r["title"],
                "status": r["status"],
                "severity": r["severity"],
                "opened_at": r["opened_at"].isoformat(),
                "rationale": r["rationale"],
                "incident_count": r["incident_count"],
            }
            for r in rows
        ]
    }
