"""
Entities: the fleet read sideways.

Every other read endpoint starts from a server or from an incident. That is
the right shape for "what is wrong with web-03" and the wrong shape for the
question an investigation actually turns on, which is "where else?" -- this
address, this hash, this path, across every host, over all time.

Without it the procedure is manual: open a server, filter its events, note
what you found, open the next server, repeat. Forty times. That is the work
this system exists to remove, and it was the one part still being done by
hand.

SCOPING

Entities are the easiest place in this codebase to leak a fleet. A count is
information: "this address appears 400 times" tells you it reached a host
even if you cannot name the host. So every query here filters
event_entities.server_id through visible_servers(), including the ones that
only aggregate -- the numbers are computed over what the caller can see,
never filtered after the fact.

WHAT IS NOT HERE

No subnet or wildcard matching, and no "filename appears at the end of a
path". Both need a different index than the one 016 builds, and guessing at
them now would mean guessing wrong twice.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query

from ..db import one, query
from .deps import require, visible_servers

router = APIRouter(prefix="/api/v1", tags=["entities"])

ENTITY_TYPES = ("ip", "user", "sha256", "path", "port")

# Which recorded indicator types correspond to which extracted entity type.
#
# incident_findings.ioc_type is what an analyst typed while writing up a case;
# entity_type is what the extractor produces. They are deliberately not the
# same vocabulary -- 'ipv4' and 'ipv6' are both 'ip' here, and 'domain',
# 'url' and 'filename' have no entity at all, because nothing in the event
# payloads is a domain or a bare filename. Claiming to match those would
# return silence that reads as "never seen".
IOC_TO_ENTITY = {
    "sha256": "sha256",
    "ipv4": "ip",
    "ipv6": "ip",
    "path": "path",
}


def _scope(user: dict) -> list[str]:
    return visible_servers(user, "incidents", "read")


def _check_type(entity_type: str) -> str:
    if entity_type not in ENTITY_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"unknown entity type; expected one of {', '.join(ENTITY_TYPES)}",
        )
    return entity_type


# ---------------------------------------------------------------------------
# search
# ---------------------------------------------------------------------------


@router.get("/entities")
def search_entities(
    user: dict = Depends(require("incidents", "read")),
    q: str = Query(min_length=2, max_length=256),
    entity_type: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
) -> dict:
    """
    Find values by fragment. The input to a pivot, not a pivot itself.

    Ordered by when each value was last seen rather than by how often it has
    been seen: a path that appeared once an hour ago is a more useful search
    result than one that has appeared ten thousand times since March.
    """
    ids = _scope(user)
    if not ids:
        return {"matches": []}
    if entity_type:
        _check_type(entity_type)

    sql = [
        "SELECT entity_type, value, count(*) AS n,"
        " count(DISTINCT server_id) AS servers,"
        " min(observed_at) AS first_seen, max(observed_at) AS last_seen"
        " FROM event_entities WHERE server_id = ANY(%s) AND value ILIKE %s"
    ]
    params: list = [ids, f"%{q}%"]
    if entity_type:
        sql.append("AND entity_type = %s")
        params.append(entity_type)
    sql.append("GROUP BY 1, 2 ORDER BY max(observed_at) DESC LIMIT %s")
    params.append(limit)

    return {
        "matches": [
            {
                "entity_type": r["entity_type"],
                "value": r["value"],
                "event_count": r["n"],
                "server_count": r["servers"],
                "first_seen": r["first_seen"].isoformat(),
                "last_seen": r["last_seen"].isoformat(),
            }
            for r in query(" ".join(sql), tuple(params))
        ]
    }


# ---------------------------------------------------------------------------
# the pivot
# ---------------------------------------------------------------------------


@router.get("/entity")
def entity_detail(
    user: dict = Depends(require("incidents", "read")),
    entity_type: str = Query(...),
    value: str = Query(min_length=1, max_length=4096),
    event_limit: int = Query(default=100, ge=1, le=500),
) -> dict:
    """
    One value, everywhere the caller can see.

    A query parameter and not a path segment because paths are entities:
    /entity/path//var/www/html/.x is not a URL anyone wants to build or
    debug, and double percent-encoding a path is how that goes wrong quietly.
    """
    _check_type(entity_type)
    ids = _scope(user)
    if not ids:
        raise HTTPException(status_code=404, detail="not found")

    key = (entity_type, value, ids)

    summary = one(
        "SELECT count(*) AS n, count(DISTINCT server_id) AS servers,"
        " min(observed_at) AS first_seen, max(observed_at) AS last_seen"
        " FROM event_entities"
        " WHERE entity_type = %s AND value = %s AND server_id = ANY(%s)",
        key,
    )
    if not summary or not summary["n"]:
        # 404 rather than an empty shell. "Never seen anywhere you can see"
        # and "seen, but nothing to say about it" are different answers, and
        # an investigator must not have to guess which one a blank page is.
        raise HTTPException(status_code=404, detail="not seen on any visible server")

    per_server = query(
        "SELECT ee.server_id, s.hostname, s.display_name, s.status, s.trust,"
        " count(*) AS n, min(ee.observed_at) AS first_seen,"
        " max(ee.observed_at) AS last_seen"
        " FROM event_entities ee JOIN servers s ON s.id = ee.server_id"
        " WHERE ee.entity_type = %s AND ee.value = %s AND ee.server_id = ANY(%s)"
        " GROUP BY 1, 2, 3, 4, 5 ORDER BY max(ee.observed_at) DESC",
        key,
    )

    # The roles are the interesting half of a path or a user. '/tmp/x' seen as
    # exe_path ran; seen as path was written to; seen as cwd was sat in. Three
    # different findings out of one string, and the reason this table keeps
    # the payload key rather than flattening everything to "a path".
    roles = query(
        "SELECT ee.role, e.event_type, count(*) AS n"
        " FROM event_entities ee JOIN events e ON e.id = ee.event_id"
        " WHERE ee.entity_type = %s AND ee.value = %s AND ee.server_id = ANY(%s)"
        " GROUP BY 1, 2 ORDER BY 3 DESC",
        key,
    )

    events = query(
        "SELECT e.id, e.server_id, s.hostname, e.event_type, e.observed_at,"
        " e.subject, e.payload, ee.role"
        " FROM event_entities ee"
        " JOIN events e ON e.id = ee.event_id"
        " JOIN servers s ON s.id = e.server_id"
        " WHERE ee.entity_type = %s AND ee.value = %s AND ee.server_id = ANY(%s)"
        " ORDER BY e.observed_at DESC, e.id DESC LIMIT %s",
        (entity_type, value, ids, event_limit),
    )

    incidents = query(
        "SELECT DISTINCT i.id, i.title, i.status, i.severity, i.opened_at,"
        " i.closed_at, i.examined_at, i.server_id, s.hostname"
        " FROM event_entities ee"
        " JOIN incident_events ie ON ie.event_id = ee.event_id"
        " JOIN incidents i ON i.id = ie.incident_id"
        " JOIN servers s ON s.id = i.server_id"
        " WHERE ee.entity_type = %s AND ee.value = %s AND ee.server_id = ANY(%s)"
        " ORDER BY i.opened_at DESC LIMIT 100",
        key,
    )

    # Has anybody already written this down? An indicator recorded by hand in
    # an earlier investigation is the strongest context a value can have, and
    # until now it was invisible outside the one incident it was typed into.
    #
    # Matched on the value alone, not on the type: 'ipv4' and 'ip' are the
    # same address, and refusing a match because the two vocabularies differ
    # would hide exactly what this is for. The recorded ioc_type comes back
    # so the caller can see what it was filed as.
    indicators = query(
        "SELECT f.id, f.incident_id, f.ioc_type, f.title, f.detail,"
        " f.author_label, f.created_at, i.title AS incident_title,"
        " i.status AS incident_status, s.hostname"
        " FROM incident_findings f"
        " JOIN incidents i ON i.id = f.incident_id"
        " JOIN servers s ON s.id = i.server_id"
        " WHERE f.kind = 'indicator' AND f.ioc_value = %s"
        " AND i.server_id = ANY(%s)"
        " ORDER BY f.created_at DESC",
        (value, ids),
    )

    return {
        "entity_type": entity_type,
        "value": value,
        "event_count": summary["n"],
        "server_count": summary["servers"],
        "first_seen": summary["first_seen"].isoformat(),
        "last_seen": summary["last_seen"].isoformat(),
        "servers": [
            {
                "server_id": str(r["server_id"]),
                "hostname": r["hostname"],
                "display_name": r["display_name"],
                "status": r["status"],
                "trust": r["trust"],
                "event_count": r["n"],
                "first_seen": r["first_seen"].isoformat(),
                "last_seen": r["last_seen"].isoformat(),
            }
            for r in per_server
        ],
        "roles": [
            {"role": r["role"], "event_type": r["event_type"], "count": r["n"]}
            for r in roles
        ],
        "events": [
            {
                "id": r["id"],
                "server_id": str(r["server_id"]),
                "hostname": r["hostname"],
                "event_type": r["event_type"],
                "observed_at": r["observed_at"].isoformat(),
                "subject": r["subject"],
                "payload": r["payload"],
                "role": r["role"],
            }
            for r in events
        ],
        "incidents": [
            {
                "id": str(r["id"]),
                "title": r["title"],
                "status": r["status"],
                "severity": r["severity"],
                "server_id": str(r["server_id"]),
                "hostname": r["hostname"],
                "opened_at": r["opened_at"].isoformat(),
                "closed_at": r["closed_at"].isoformat() if r["closed_at"] else None,
                "examined_at": (
                    r["examined_at"].isoformat() if r["examined_at"] else None
                ),
            }
            for r in incidents
        ],
        "recorded_indicators": [
            {
                "id": str(r["id"]),
                "incident_id": str(r["incident_id"]),
                "incident_title": r["incident_title"],
                "incident_status": r["incident_status"],
                "hostname": r["hostname"],
                "ioc_type": r["ioc_type"],
                "title": r["title"],
                "detail": r["detail"],
                "author_label": r["author_label"],
                "created_at": r["created_at"].isoformat(),
            }
            for r in indicators
        ],
    }


# ---------------------------------------------------------------------------
# indicators seen again
# ---------------------------------------------------------------------------

_SIGHTINGS_SQL = (
    "WITH ind AS ("
    "  SELECT f.id, f.incident_id, f.ioc_type, f.ioc_value, m.etype,"
    "         f.title, f.author_label, i.title AS incident_title,"
    "         i.status AS incident_status, i.opened_at"
    "  FROM incident_findings f"
    "  JOIN incidents i ON i.id = f.incident_id"
    # The ioc_type -> entity_type mapping arrives as two parallel arrays
    # rather than being formatted into the SQL text. Nothing here is
    # user-supplied, but a query that interpolates anything at all has to be
    # re-read every time to establish that, and this costs nothing.
    "  JOIN unnest(%s::text[], %s::text[]) AS m(ioc, etype)"
    "    ON m.ioc = f.ioc_type"
    "  WHERE f.kind = 'indicator' AND i.server_id = ANY(%s)"
    ")"
    " SELECT ind.id, ind.incident_id, ind.ioc_type, ind.ioc_value,"
    "        ind.title, ind.author_label, ind.incident_title,"
    "        ind.incident_status, ind.opened_at,"
    "        count(*) AS sightings,"
    "        count(DISTINCT ee.server_id) AS server_count,"
    "        min(ee.observed_at) AS first_seen,"
    "        max(ee.observed_at) AS last_seen,"
    "        array_agg(DISTINCT s.hostname) AS hostnames"
    " FROM ind"
    " JOIN event_entities ee"
    "   ON ee.entity_type = ind.etype::entity_type AND ee.value = ind.ioc_value"
    " JOIN servers s ON s.id = ee.server_id"
    " WHERE ee.server_id = ANY(%s)"
    # Events already attached to the incident the indicator came from are not
    # sightings. Without this every indicator sights itself and the list is
    # entirely noise.
    "   AND NOT EXISTS ("
    "     SELECT 1 FROM incident_events ie"
    "     WHERE ie.incident_id = ind.incident_id AND ie.event_id = ee.event_id"
    "   )"
    " GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9"
    " ORDER BY max(ee.observed_at) DESC LIMIT %s"
)


@router.get("/indicator-sightings")
def indicator_sightings(
    user: dict = Depends(require("incidents", "read")),
    limit: int = Query(default=100, ge=1, le=500),
) -> dict:
    """
    Indicators from past investigations, found in events that are not part of
    the investigation they came from.

    This is the question migration 012 left a note about and nothing could
    ask. An IoC written down by hand was a line in a report and nothing more;
    now that values are indexed, "the hash from August is on two more hosts"
    is one query. It is the highest-value thing in an IR tool, because the
    second appearance of a known indicator is never a false positive.
    """
    ids = _scope(user)
    if not ids:
        return {"sightings": []}

    rows = query(
        _SIGHTINGS_SQL,
        (
            list(IOC_TO_ENTITY.keys()),
            list(IOC_TO_ENTITY.values()),
            ids,
            ids,
            limit,
        ),
    )

    return {
        "sightings": [
            {
                "finding_id": str(r["id"]),
                "incident_id": str(r["incident_id"]),
                "incident_title": r["incident_title"],
                "incident_status": r["incident_status"],
                "incident_opened_at": r["opened_at"].isoformat(),
                "ioc_type": r["ioc_type"],
                "value": r["ioc_value"],
                "entity_type": IOC_TO_ENTITY[r["ioc_type"]],
                "title": r["title"],
                "author_label": r["author_label"],
                "event_count": r["sightings"],
                "server_count": r["server_count"],
                "hostnames": r["hostnames"],
                "first_seen": r["first_seen"].isoformat(),
                "last_seen": r["last_seen"].isoformat(),
            }
            for r in rows
        ]
    }
