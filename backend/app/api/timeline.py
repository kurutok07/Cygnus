"""
One timeline for the whole fleet.

WHAT WAS WRONG

An intrusion does not happen on a server, it happens on an estate. The
address that failed to log in to web-01 at 02:14 succeeded on web-04 at
02:16; the file that appeared in a webroot was executed eleven minutes later
somewhere else. Reconstructing that from this system meant opening each
server's event list in its own tab and reading timestamps across them by
eye, which is both the slowest and the least reliable way a person can
merge sorted lists.

Worse, events were the only thing on any timeline. When an incident opened,
when somebody examined it, when a containment action was dispatched and what
it returned, when an analyst recorded "killed the process at 14:02" -- all
of that lived in separate views with no shared ordering, so the one question
you ask during an incident review, "what happened, in order, including what
we did about it", could not be answered at all.

This merges seven sources into one ordered stream: agent observations,
incidents opening, being examined and closing, action jobs going out and
coming back, analyst-recorded actions, and hosts joining the fleet.

WHY A UNION AND NOT A TABLE

The obvious alternative is an append-only `timeline` table everything writes
to. It would be faster to read and it would be wrong: it would be a second
copy of facts that already exist, free to disagree with them, and a row
whose source was corrected or deleted would survive as a timeline entry
nobody could trace. Here the stream is derived, so it cannot drift, and
deleting a server removes its history from it by cascade.

The cost is a sort across however many branches are enabled, which is why
there is always a time window.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query

from ..db import query
from .deps import require, visible_servers
from .entities import ENTITY_TYPES

router = APIRouter(prefix="/api/v1", tags=["timeline"])

KINDS = (
    "event",
    "incident_opened",
    "incident_examined",
    "incident_closed",
    "action_dispatched",
    "action_finished",
    "analyst_action",
    "server_enrolled",
    # Only reachable with case_id: a case note belongs to a case and to no
    # server, so there is nothing for it to appear beside in a fleet stream.
    "case_note",
)

# Without a window this becomes a sort over every event ever collected. A day
# is the window somebody opening the page during an incident wants; everything
# longer is a deliberate act with dates in the URL.
DEFAULT_WINDOW = timedelta(hours=24)

# Long enough for "the whole of last quarter", short enough that a typo in a
# date cannot ask for a sort over the entire history of the fleet.
MAX_SPAN = timedelta(days=92)


def parse_timestamp(name: str, raw: str | None) -> datetime | None:
    """Shared with cases.py, which records when a note's subject happened."""
    if raw is None:
        return None
    try:
        at = datetime.fromisoformat(raw)
    except ValueError:
        raise HTTPException(
            status_code=400, detail=f"{name} is not an ISO-8601 timestamp"
        )
    # A naive timestamp compared against timestamptz silently means "in the
    # server's timezone", which is how a timeline ends up off by hours
    # without anything looking broken.
    return at if at.tzinfo else at.replace(tzinfo=timezone.utc)


@router.get("/timeline")
def fleet_timeline(
    user: dict = Depends(require("incidents", "read")),
    server_id: list[str] | None = Query(default=None),
    kinds: list[str] | None = Query(default=None),
    event_type: str | None = None,
    entity_type: str | None = None,
    value: str | None = Query(default=None, max_length=4096),
    case_id: str | None = None,
    since: str | None = None,
    until: str | None = None,
    before_at: str | None = None,
    before_kind: str | None = None,
    before_id: str | None = None,
    limit: int = Query(default=200, ge=1, le=500),
) -> dict:
    """
    The stream, newest first.

    An entity filter (entity_type + value) narrows every branch to the
    things that mention that value, which makes "this address, across the
    fleet, in order, with what we did about it" a single request. When one
    is given the default window becomes unbounded: the point of asking about
    a value is its whole history, and the entity index bounds the scan
    instead of the clock.

    case_id does the same for an investigation: the case's incidents, the
    events attached to them, the events matching any value the case has
    pinned -- including ones no incident has picked up yet, which is where
    the next affected host turns up first -- plus the jobs, the recorded
    actions and the case's own notes. One request, one ordered account of an
    intrusion across however many hosts it touched.
    """
    ids = visible_servers(user, "incidents", "read")
    if not ids:
        return {"entries": [], "next": None, "window": None}

    if server_id:
        chosen = [s for s in server_id if s in ids]
        if not chosen:
            raise HTTPException(status_code=404, detail="not found")
        ids = chosen

    if entity_type and not value:
        raise HTTPException(status_code=400, detail="value is required with entity_type")
    if value and not entity_type:
        raise HTTPException(status_code=400, detail="entity_type is required with value")
    if entity_type and entity_type not in ENTITY_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"unknown entity type; expected one of {', '.join(ENTITY_TYPES)}",
        )

    want = set(kinds or KINDS)
    unknown = want - set(KINDS)
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"unknown kinds: {', '.join(sorted(unknown))}",
        )
    # Asking for case notes without a case is an error; getting them in the
    # default set without one is not. `kinds`, not `want`: want defaults to
    # every kind, so checking it there rejected every unfiltered request --
    # which is what eight tests caught.
    if kinds and "case_note" in kinds and not case_id:
        raise HTTPException(
            status_code=400,
            detail="the case_note kind needs a case_id",
        )
    if not case_id:
        want.discard("case_note")

    if case_id:
        # Imported here, not at module scope: cases.py imports
        # parse_timestamp from this module, so a top-level import would be a
        # cycle. The rule it enforces -- a case is visible only to someone
        # who can see every server it touches, because its title and summary
        # are prose naming hosts -- belongs to cases.py and is not restated
        # here.
        from .cases import readable_case

        readable_case(case_id, user)

    # A case restricts a branch to the things that belong to it. Events are
    # the interesting one: an event counts if an incident of the case owns
    # it, OR if it matches a value the case pinned. The second half is the
    # point -- it is how a case shows you the host nobody has filed an
    # incident for yet.
    EVENT_IN_CASE = (
        " AND (EXISTS (SELECT 1 FROM case_incidents ci"
        "   JOIN incident_events ie ON ie.incident_id = ci.incident_id"
        "   WHERE ci.case_id = %s AND ie.event_id = e.id)"
        " OR EXISTS (SELECT 1 FROM case_entities ce"
        "   JOIN event_entities ce_ee ON ce_ee.entity_type = ce.entity_type"
        "     AND ce_ee.value = ce.value"
        "   WHERE ce.case_id = %s AND ce_ee.event_id = e.id))"
    )
    IN_CASE = (
        " AND EXISTS (SELECT 1 FROM case_incidents ci"
        "   WHERE ci.case_id = %s AND ci.incident_id = %s)"
    )

    now = datetime.now(timezone.utc)
    frm = parse_timestamp("since", since)
    to = parse_timestamp("until", until) or now
    if frm is None:
        # Unbounded only when an entity pins the scan down.
        frm = None if entity_type else to - DEFAULT_WINDOW
    if frm is not None:
        if frm >= to:
            raise HTTPException(status_code=400, detail="since must be before until")
        if to - frm > MAX_SPAN:
            raise HTTPException(
                status_code=400,
                detail=f"window is longer than {MAX_SPAN.days} days",
            )

    # -infinity rather than a branch per nullability: every comparison below
    # stays the same shape and the planner treats it as the open range it is.
    lower = frm if frm is not None else datetime(1970, 1, 1, tzinfo=timezone.utc)

    # since is reported as null when it was never bounded, rather than as the
    # epoch: "everything" and "since 1970" are the same query and different
    # statements, and a UI that printed the second would be lying about what
    # it searched.
    window = {
        "since": lower.isoformat() if frm is not None else None,
        "until": to.isoformat(),
    }

    # Below, some branch SQL is built with f-strings. Everything interpolated
    # -- the column name, the kind label, the detail expression -- comes from
    # the module-level tuples above and never from the request. `kinds` is
    # checked against KINDS and then used only for membership; event_type,
    # the entity and the cursor are all bound parameters. If a branch is ever
    # added whose shape depends on user input, it has to be parameterised, not
    # formatted.
    branches: list[tuple[str, list]] = []

    def add(sql: str, params: list) -> None:
        branches.append((sql, params))

    # -----------------------------------------------------------------------
    # agent observations
    # -----------------------------------------------------------------------
    if "event" in want:
        if entity_type:
            # Driven from event_entities, not from events.
            #
            # The same rows could be had with an EXISTS against
            # event_entities, and the planner would then almost certainly
            # walk the events time index backwards instead -- correct, and
            # unboundedly slow for a value that appeared once a year ago.
            # Starting from the entity index makes the cost proportional to
            # how often the value occurs, which is what was asked about.
            sql = (
                "SELECT e.observed_at AS at, 'event' AS kind, e.id::text AS id,"
                " e.server_id, NULL::uuid AS incident_id, e.subject AS title,"
                " ee.role AS detail, NULL::text AS severity,"
                " NULL::text AS subkind,"
                " e.event_type::text AS event_type, e.payload AS payload"
                " FROM event_entities ee JOIN events e ON e.id = ee.event_id"
                " WHERE ee.entity_type = %s AND ee.value = %s"
                " AND ee.server_id = ANY(%s)"
                " AND ee.observed_at >= %s AND ee.observed_at <= %s"
            )
            params = [entity_type, value, ids, lower, to]
        else:
            sql = (
                "SELECT e.observed_at AS at, 'event' AS kind, e.id::text AS id,"
                " e.server_id, NULL::uuid AS incident_id, e.subject AS title,"
                " NULL::text AS detail, NULL::text AS severity,"
                " NULL::text AS subkind,"
                " e.event_type::text AS event_type, e.payload AS payload"
                " FROM events e WHERE e.server_id = ANY(%s)"
                " AND e.observed_at >= %s AND e.observed_at <= %s"
            )
            params = [ids, lower, to]
        if event_type:
            sql += " AND e.event_type = %s"
            params.append(event_type)
        if case_id:
            sql += EVENT_IN_CASE
            params += [case_id, case_id]
        add(sql, params)

    # -----------------------------------------------------------------------
    # incidents: three moments, not one row
    # -----------------------------------------------------------------------
    #
    # Opened, examined and closed are three things that happened at three
    # times. Collapsing an incident to a single timeline entry at opened_at
    # would hide the review entirely -- and "when did somebody actually look
    # at this" is the question an incident review turns on.
    # detail is NULL for opened and examined on purpose. The only text to
    # hand would be i.status, which is the incident's status NOW -- putting it
    # against a moment three weeks ago would read as "it was resolved when it
    # opened". It travels in subkind instead, where it is plainly the current
    # state of the thing rather than a property of the moment.
    incident_moments = (
        ("incident_opened", "i.opened_at", "NULL::text"),
        ("incident_examined", "i.examined_at", "NULL::text"),
        ("incident_closed", "i.closed_at", "i.resolution_note"),
    )
    for kind, column, detail in incident_moments:
        if kind not in want:
            continue
        sql = (
            f"SELECT {column} AS at, '{kind}' AS kind, i.id::text AS id,"
            " i.server_id, i.id AS incident_id, i.title,"
            f" {detail} AS detail, i.severity::text AS severity,"
            " i.status::text AS subkind,"
            " NULL::text AS event_type, NULL::jsonb AS payload"
            " FROM incidents i WHERE i.server_id = ANY(%s)"
            f" AND {column} IS NOT NULL"
            f" AND {column} >= %s AND {column} <= %s"
        )
        params = [ids, lower, to]
        if entity_type:
            sql += (
                " AND EXISTS (SELECT 1 FROM incident_events ie"
                " JOIN event_entities ee ON ee.event_id = ie.event_id"
                " WHERE ie.incident_id = i.id"
                " AND ee.entity_type = %s AND ee.value = %s)"
            )
            params += [entity_type, value]
        if case_id:
            sql += IN_CASE.replace("ci.incident_id = %s", "ci.incident_id = i.id")
            params.append(case_id)
        add(sql, params)

    # -----------------------------------------------------------------------
    # what we did about it
    # -----------------------------------------------------------------------
    #
    # The reason this belongs on the same timeline as the events: during a
    # review, "the process reappeared" means one thing if it was before the
    # kill job and something else entirely if it was after.
    job_moments = (
        ("action_dispatched", "j.dispatched_at", "j.rationale"),
        ("action_finished", "j.completed_at",
         "coalesce(j.error, 'exit ' || j.exit_code::text)"),
    )
    for kind, column, detail in job_moments:
        if kind not in want:
            continue
        sql = (
            f"SELECT {column} AS at, '{kind}' AS kind, j.id::text AS id,"
            " j.server_id, j.incident_id, j.action_id AS title,"
            f" {detail} AS detail, NULL::text AS severity,"
            " j.kind::text AS subkind,"
            " NULL::text AS event_type, j.params AS payload"
            " FROM action_jobs j WHERE j.server_id = ANY(%s)"
            f" AND {column} IS NOT NULL"
            f" AND {column} >= %s AND {column} <= %s"
        )
        params = [ids, lower, to]
        if entity_type:
            # A job is relevant to a value if its incident is. A job with no
            # incident has no link to a value and drops out, which is right:
            # an ad-hoc investigative command is not part of this address's
            # story unless somebody filed it against the case.
            sql += (
                " AND EXISTS (SELECT 1 FROM incident_events ie"
                " JOIN event_entities ee ON ee.event_id = ie.event_id"
                " WHERE ie.incident_id = j.incident_id"
                " AND ee.entity_type = %s AND ee.value = %s)"
            )
            params += [entity_type, value]
        if case_id:
            sql += IN_CASE.replace(
                "ci.incident_id = %s", "ci.incident_id = j.incident_id")
            params.append(case_id)
        add(sql, params)

    # -----------------------------------------------------------------------
    # what a person says they did
    # -----------------------------------------------------------------------
    if "analyst_action" in want:
        # incident_findings.occurred_at exists precisely so a recorded action
        # can go on a timeline -- the 012 migration says so -- and nothing
        # has ever put it on one.
        sql = (
            "SELECT f.occurred_at AS at, 'analyst_action' AS kind,"
            " f.id::text AS id, i.server_id, f.incident_id, f.title,"
            " coalesce(f.detail, '') || CASE WHEN f.author_label IS NOT NULL"
            "   THEN ' — ' || f.author_label ELSE '' END AS detail,"
            " NULL::text AS severity, f.kind::text AS subkind,"
            " NULL::text AS event_type, NULL::jsonb AS payload"
            " FROM incident_findings f JOIN incidents i ON i.id = f.incident_id"
            " WHERE i.server_id = ANY(%s) AND f.occurred_at IS NOT NULL"
            " AND f.occurred_at >= %s AND f.occurred_at <= %s"
        )
        params = [ids, lower, to]
        if entity_type:
            sql += (
                " AND EXISTS (SELECT 1 FROM incident_events ie"
                " JOIN event_entities ee ON ee.event_id = ie.event_id"
                " WHERE ie.incident_id = f.incident_id"
                " AND ee.entity_type = %s AND ee.value = %s)"
            )
            params += [entity_type, value]
        if case_id:
            sql += IN_CASE.replace(
                "ci.incident_id = %s", "ci.incident_id = f.incident_id")
            params.append(case_id)
        add(sql, params)

    # -----------------------------------------------------------------------
    # the case's own notes
    # -----------------------------------------------------------------------
    #
    # A note with no occurred_at makes no claim about when its subject
    # happened, so it has no place on a timeline; it is on the case page
    # instead. Defaulting it to created_at would put "rang the network team"
    # at the moment somebody typed it up, which is usually hours out and
    # always a fabrication.
    if "case_note" in want:
        add(
            "SELECT n.occurred_at AS at, 'case_note' AS kind, n.id::text AS id,"
            " NULL::uuid AS server_id, NULL::uuid AS incident_id,"
            " n.body AS title, n.author_label AS detail,"
            " NULL::text AS severity, NULL::text AS subkind,"
            " NULL::text AS event_type, NULL::jsonb AS payload"
            " FROM case_notes n WHERE n.case_id = %s"
            " AND n.occurred_at IS NOT NULL"
            " AND n.occurred_at >= %s AND n.occurred_at <= %s",
            [case_id, lower, to],
        )

    # -----------------------------------------------------------------------
    # hosts joining
    # -----------------------------------------------------------------------
    #
    # Dropped entirely under an entity filter: a host joining the fleet is
    # not part of any value's story, and including it would put an unrelated
    # row in the middle of a narrow answer.
    if "server_enrolled" in want and not entity_type and not case_id:
        add(
            "SELECT s.created_at AS at, 'server_enrolled' AS kind,"
            " s.id::text AS id, s.id AS server_id, NULL::uuid AS incident_id,"
            " s.hostname AS title, s.owner_note AS detail,"
            " NULL::text AS severity, s.trust::text AS subkind,"
            " NULL::text AS event_type, NULL::jsonb AS payload"
            " FROM servers s WHERE s.id = ANY(%s)"
            " AND s.created_at >= %s AND s.created_at <= %s",
            [ids, lower, to],
        )

    if not branches:
        return {"entries": [], "next": None, "window": window}

    # -----------------------------------------------------------------------
    # merge
    # -----------------------------------------------------------------------
    #
    # Keyset pagination on the whole sort key, not an OFFSET. Two entries can
    # share a timestamp to the microsecond -- a collection lands eighty
    # events with one observed_at all the time -- and OFFSET over a stream
    # that is still growing repeats and skips rows at the page boundary.
    params: list = []
    for sql, p in branches:
        params += p

    merged = " UNION ALL ".join(sql for sql, _ in branches)
    # LEFT JOIN, because a case note belongs to no server. Every other
    # branch has one, and the field-placement test checks each branch's
    # hostname, so a branch that lost its server_id would still be caught --
    # it would come back with a null hostname instead of silently vanishing,
    # which is the better of the two failures.
    outer = (
        "SELECT t.*, s.hostname, s.display_name FROM (" + merged + ") t"
        " LEFT JOIN servers s ON s.id = t.server_id"
    )
    if before_at:
        if not (before_kind and before_id):
            raise HTTPException(
                status_code=400,
                detail="before_at, before_kind and before_id must be given together",
            )
        outer += " WHERE (t.at, t.kind, t.id) < (%s, %s, %s)"
        params += [parse_timestamp("before_at", before_at), before_kind, before_id]
    outer += " ORDER BY t.at DESC, t.kind DESC, t.id DESC LIMIT %s"
    params.append(limit)

    rows = query(outer, tuple(params))

    entries = [
        {
            "at": r["at"].isoformat(),
            "kind": r["kind"],
            "id": r["id"],
            "server_id": str(r["server_id"]) if r["server_id"] else None,
            "hostname": r["hostname"],
            "display_name": r["display_name"],
            "incident_id": str(r["incident_id"]) if r["incident_id"] else None,
            "title": r["title"],
            "detail": r["detail"],
            "severity": r["severity"],
            "subkind": r["subkind"],
            "event_type": r["event_type"],
            "payload": r["payload"],
        }
        for r in rows
    ]

    last = rows[-1] if len(rows) == limit else None
    return {
        "entries": entries,
        "next": (
            {
                "before_at": last["at"].isoformat(),
                "before_kind": last["kind"],
                "before_id": last["id"],
            }
            if last
            else None
        ),
        "window": window,
    }
