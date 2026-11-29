"""
Report endpoints.

Two audiences, one analysis. The engineer report carries the raw evidence and
the arithmetic; the client report carries the same facts without the jargon.
Neither can display a severity the rules did not assign, and neither depends
on a language model being reachable.

THE HTML VIEW IS THE SHARP EDGE HERE
------------------------------------
GET /reports/{id}/view returns a full HTML document containing strings an
attacker wrote on a monitored server. Three separate things keep that safe,
and all three are deliberate:

  1. render.py escapes every interpolated value.
  2. This endpoint serves it with a Content-Security-Policy of its own that
     permits no script at all — stricter than the app-wide policy, because
     this response needs nothing but inline CSS.
  3. Content-Disposition is inline with a fixed filename and nosniff is set
     app-wide, so the browser cannot be talked into treating it as anything
     other than the document it is.
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import HTMLResponse

from .. import audit, reports as report_builder
from ..reports import attack_map
from ..db import conn, one, query
from .deps import require, visible_servers

router = APIRouter(prefix="/api/v1", tags=["reports"])

AUDIENCES = ("engineer", "client")

# The report page needs inline CSS and nothing else. No script, no network,
# no framing, no plugins.
REPORT_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
    "form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
)


def _incident_for(user: dict, incident_id: str, verb: str = "read") -> dict:
    ids = visible_servers(user, "incidents", verb)
    inc = one(
        "SELECT i.*, s.hostname, s.trust, s.os_family, s.os_version "
        "FROM incidents i JOIN servers s ON s.id = i.server_id "
        "WHERE i.id = %s AND i.server_id = ANY(%s)",
        (incident_id, ids),
    )
    if not inc:
        # 404 rather than 403: a 403 would confirm the incident exists, which
        # for a console holding several clients' fleets is the leak scoping
        # exists to prevent.
        raise HTTPException(status_code=404, detail="not found")
    return inc


def _analysis_for(incident_id: str) -> dict | None:
    row = one(
        "SELECT * FROM analyses WHERE incident_id = %s ORDER BY created_at DESC LIMIT 1",
        (incident_id,),
    )
    if not row:
        return None
    resp = row["response_raw"] or {}
    return {
        "id": str(row["id"]),
        "model": row["model"],
        "prompt_version": row["prompt_version"],
        "error": row["error"],
        "error_kind": row.get("error_kind"),
        "attempts": row.get("attempts") or 1,
        "verdict": resp.get("verdict"),
        "confidence": float(row["confidence"]) if row["confidence"] is not None else None,
        "malware_family": resp.get("malware_family"),
        "summary": row["summary"],
        "reasoning": row["reasoning"],
        "indicators": row["indicators"] or [],
        "likely_persistence": resp.get("likely_persistence") or [],
        "recommended_actions": row["recommended_actions"] or [],
        "needs_human_review": row["needs_human_review"],
        "kb_matches": row["kb_matches"] or [],
        "tokens": [row["input_tokens"], row["output_tokens"]],
    }


def _events_for(incident_id: str, limit: int = 80) -> list[dict]:
    return [
        {
            "id": e["id"],
            "event_type": e["event_type"],
            "observed_at": e["observed_at"],
            "subject": e["subject"],
            "payload": e["payload"],
        }
        for e in query(
            "SELECT e.* FROM events e JOIN incident_events ie ON ie.event_id = e.id "
            "WHERE ie.incident_id = %s ORDER BY e.observed_at DESC LIMIT %s",
            (incident_id, limit),
        )
    ]


@router.get("/incidents/{incident_id}/attack-map")
def incident_attack_map(
    incident_id: str,
    user: dict = Depends(require("incidents", "read")),
) -> dict:
    """
    The sequence of what happened, reconstructed from the incident's own
    events. No model runs; see app/reports/attack_map.py for why.

    Every link is labelled observed or circumstantial, and the response
    carries a plain-language note about how much of the picture was watched
    rather than inferred. The UI must show that note — a map that does not
    distinguish the two is a tool for inventing intrusions.
    """
    incident = _incident_for(user, incident_id)
    events = _events_for(incident_id, limit=200)
    return attack_map.build(dict(incident), events)


def _investigation_for(incident_id: str) -> list[dict]:
    """
    What a person recorded against this incident.

    Ordered by kind then time so the renderer gets attribution, observations,
    indicators and actions in a stable sequence — a report regenerated from
    the same evidence has to come out the same, and that includes the order
    of its sections.
    """
    return [
        {
            "kind": f["kind"],
            "title": f["title"],
            "detail": f["detail"],
            "ioc_type": f["ioc_type"],
            "ioc_value": f["ioc_value"],
            "occurred_at": f["occurred_at"],
            "author": f["author_label"] or f["author_email"],
            "created_at": f["created_at"],
        }
        for f in query(
            "SELECT f.*, u.email AS author_email FROM incident_findings f "
            "LEFT JOIN users u ON u.id = f.author_id "
            "WHERE f.incident_id = %s ORDER BY f.kind, f.created_at, f.id",
            (incident_id,),
        )
    ]


def _compose(incident: dict, audience: str) -> tuple[dict, str, str]:
    analysis = _analysis_for(str(incident["id"]))
    events = _events_for(str(incident["id"]))
    investigation = _investigation_for(str(incident["id"]))
    data = report_builder.build(dict(incident), events, analysis, audience,
                                investigation=investigation)
    return (
        data,
        report_builder.render_html(data),
        report_builder.render_markdown(data),
    )


# ---------------------------------------------------------------------------
# generate
# ---------------------------------------------------------------------------


@router.post("/incidents/{incident_id}/reports", status_code=201)
def create_report(
    incident_id: str,
    audience: str = Query("engineer"),
    user: dict = Depends(require("reports", "create")),
) -> dict:
    """
    Render and store a report for one audience.

    Deliberately a snapshot. An incident keeps changing as the miner respawns,
    and a report someone forwarded last Tuesday must still say what it said
    last Tuesday. Regenerating produces a new row rather than rewriting the
    old one.
    """
    if audience not in AUDIENCES:
        raise HTTPException(status_code=400,
                            detail=f"audience must be one of {AUDIENCES}")

    inc = _incident_for(user, incident_id)
    data, html_body, markdown = _compose(inc, audience)

    title = (
        f"{inc['title']} — {inc['hostname']}"
        if audience == "engineer"
        else f"Security report — {inc['hostname']}"
    )

    with conn() as c:
        row = c.execute(
            "INSERT INTO reports(incident_id, analysis_id, audience, title,"
            " content_md, content_html) VALUES(%s,%s,%s,%s,%s,%s) RETURNING id",
            (
                incident_id,
                (data["analysis"] or {}).get("id"),
                audience, title[:300], markdown, html_body,
            ),
        ).fetchone()

    audit.record(
        "user", "report.create", actor_id=str(user["id"]),
        target_type="report", target_id=str(row["id"]),
        detail={"incident_id": incident_id, "audience": audience,
                "severity": inc["severity"]},
    )
    return {"id": str(row["id"]), "audience": audience, "title": title}


@router.get("/incidents/{incident_id}/reports/preview")
def preview_report(
    incident_id: str,
    audience: str = Query("engineer"),
    user: dict = Depends(require("reports", "read")),
) -> dict:
    """
    Render without storing.

    Lets the dashboard show what a report would say before a permanent,
    forwardable copy exists — which matters because generating one is the
    point at which a client-facing document starts existing.
    """
    if audience not in AUDIENCES:
        raise HTTPException(status_code=400,
                            detail=f"audience must be one of {AUDIENCES}")
    inc = _incident_for(user, incident_id)
    data, html_body, markdown = _compose(inc, audience)
    return {
        "audience": audience,
        "html": html_body,
        "markdown": markdown,
        "has_analysis": data["analysis"] is not None,
        "disagreement": data["disagreement"],
    }


# ---------------------------------------------------------------------------
# read
# ---------------------------------------------------------------------------


@router.get("/reports")
def list_reports(
    incident_id: str | None = None,
    user: dict = Depends(require("reports", "read")),
) -> dict:
    ids = visible_servers(user, "reports", "read")
    sql = (
        "SELECT r.id, r.incident_id, r.audience, r.title, r.created_at,"
        "       r.published_at, i.severity, i.title AS incident_title,"
        "       s.hostname "
        "FROM reports r JOIN incidents i ON i.id = r.incident_id "
        "JOIN servers s ON s.id = i.server_id "
        "WHERE r.server_id = ANY(%s)"
    )
    params: list = [ids]
    if incident_id:
        sql += " AND r.incident_id = %s"
        params.append(incident_id)
    sql += " ORDER BY r.created_at DESC LIMIT 200"

    return {
        "implemented": True,
        "reports": [
            {
                "id": str(r["id"]),
                "incident_id": str(r["incident_id"]),
                "incident_title": r["incident_title"],
                "hostname": r["hostname"],
                "severity": r["severity"],
                "audience": r["audience"],
                "title": r["title"],
                "created_at": r["created_at"].isoformat(),
                "published_at": (
                    r["published_at"].isoformat() if r["published_at"] else None
                ),
            }
            for r in query(sql, tuple(params))
        ],
    }


MAX_MERGED = 40


def _now_label() -> str:
    return datetime.now(timezone.utc).strftime("%d %b %Y %H:%M UTC")


def _merge_selection(
    user: dict,
    ids: list[str] | None,
    server_id: str | None,
    status: str | None,
    severity: list[str] | None,
) -> list[dict]:
    """
    Which incidents go into a bundle, scoped to what the caller may see.

    Selection happens HERE and not from a list the browser sends, even when
    the browser sends one. `visible_servers` is re-applied to every id, so a
    tampered request cannot pull an incident belonging to a fleet the caller
    has no grant for into a document they are about to email someone. That is
    the same reason _incident_for returns 404 rather than 403.

    Ordering is fixed — severity, then score, then time — so the same
    selection always produces the same document. A bundle whose contents
    shuffle between renders cannot be cited.
    """
    visible = visible_servers(user, "incidents", "read")
    if not visible:
        return []

    sql = [
        "SELECT i.*, s.hostname, s.trust, s.os_family, s.os_version "
        "FROM incidents i JOIN servers s ON s.id = i.server_id "
        "WHERE i.server_id = ANY(%s)"
    ]
    params: list = [visible]

    if ids:
        sql.append("AND i.id = ANY(%s)")
        params.append(ids)
    if server_id:
        sql.append("AND i.server_id = %s")
        params.append(server_id)
    if status == "open":
        sql.append("AND i.closed_at IS NULL")
    elif status:
        sql.append("AND i.status = %s")
        params.append(status)
    if severity:
        sql.append("AND i.severity::text = ANY(%s)")
        params.append(severity)

    sql.append(
        "ORDER BY CASE i.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4"
        " WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC,"
        " i.triage_score DESC, i.opened_at DESC LIMIT %s"
    )
    params.append(MAX_MERGED)
    return query(" ".join(sql), tuple(params))


@router.get("/reports/merged", response_class=HTMLResponse)
def merged_report(
    ids: str | None = Query(default=None, description="comma-separated incident ids"),
    server_id: str | None = Query(default=None),
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None, description="comma-separated"),
    audience: str = Query("engineer"),
    user: dict = Depends(require("reports", "read")),
) -> HTMLResponse:
    """
    Several incidents as one printable document.

    Two ways to choose: an explicit list of incident ids, or a filter —
    usually one server, optionally narrowed by status and severity. Both end
    up in the same composer, because "these four" and "everything open on
    this host" are the same request with a different way of naming the set.

    Rendered on demand and never stored. A stored report is a snapshot
    somebody forwarded and must keep saying what it said; a bundle is a view
    over incidents that are still moving, and freezing dozens of copies of
    the same evidence every time someone changes a filter would fill the
    reports table with things nobody asked to keep. Generating an individual
    report still stores it, and that is the one that gets cited.

    Same CSP as the single-incident view: this document is full of strings an
    attacker wrote, and it is the one people print, email and open on a
    laptop that is not expecting it to be hostile.
    """
    if audience not in AUDIENCES:
        raise HTTPException(status_code=400,
                            detail=f"audience must be one of {AUDIENCES}")

    id_list = [s.strip() for s in (ids or "").split(",") if s.strip()]
    sev_list = [s.strip() for s in (severity or "").split(",") if s.strip()]
    if not id_list and not server_id:
        raise HTTPException(
            status_code=400,
            detail="give either ids= or server_id=; a bundle of everything "
                   "on every server is not a report anyone reads",
        )

    incidents = _merge_selection(user, id_list or None, server_id, status,
                                 sev_list or None)
    if not incidents:
        raise HTTPException(status_code=404, detail="nothing to report on")

    built = [_compose(dict(inc), audience)[0] for inc in incidents]

    hosts = sorted({str(i["hostname"]) for i in incidents})
    heading = (
        f"{hosts[0]} — {len(built)} incident{'s' if len(built) != 1 else ''}"
        if len(hosts) == 1
        else f"{len(built)} incidents across {len(hosts)} servers"
    )

    # What the reader is holding, and — the part that matters — what they are
    # not. A bundle gets quoted back later as "the report said there were
    # four problems"; it has to say on its face how those four were chosen.
    bits = [f"{len(built)} incident{'s' if len(built) != 1 else ''}"]
    bits.append("selected individually" if id_list else "matching a filter")
    if status == "open":
        bits.append("open only")
    elif status:
        bits.append(f"status {status}")
    if sev_list:
        bits.append("severity " + ", ".join(sev_list))
    if len(incidents) == MAX_MERGED:
        bits.append(f"truncated at the {MAX_MERGED}-incident limit")
    scope = (
        "This document covers " + "; ".join(bits) + ". "
        "It is not a complete account of every incident on "
        + (hosts[0] if len(hosts) == 1 else "these servers")
        + ", and incidents closed as false positives are included only if "
        "the selection asked for them."
    )

    audit.record(
        "user", "report.merged", actor_id=str(user["id"]),
        target_type="server", target_id=server_id,
        detail={"incidents": len(built), "audience": audience,
                "explicit_ids": bool(id_list), "status": status,
                "severity": sev_list},
    )

    return HTMLResponse(
        content=report_builder.render_merged(
            built,
            heading=heading,
            subtitle=", ".join(hosts) + " · generated " + _now_label(),
            scope_note=scope,
        ),
        headers={
            "Content-Security-Policy": REPORT_CSP,
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": 'inline; filename="cygnus-combined-report.html"',
            "Referrer-Policy": "no-referrer",
        },
    )


def _owned_report(user: dict, report_id: str, verb: str = "read") -> dict:
    ids = visible_servers(user, "reports", verb)
    row = one(
        "SELECT * FROM reports WHERE id = %s AND server_id = ANY(%s)",
        (report_id, ids),
    )
    if not row:
        raise HTTPException(status_code=404, detail="not found")
    return row


@router.get("/reports/{report_id}")
def get_report(
    report_id: str, user: dict = Depends(require("reports", "read"))
) -> dict:
    row = _owned_report(user, report_id)
    return {
        "id": str(row["id"]),
        "incident_id": str(row["incident_id"]),
        "audience": row["audience"],
        "title": row["title"],
        "markdown": row["content_md"],
        "created_at": row["created_at"].isoformat(),
        "published_at": row["published_at"].isoformat() if row["published_at"] else None,
    }


@router.get("/reports/{report_id}/view", response_class=HTMLResponse)
def view_report(
    report_id: str, user: dict = Depends(require("reports", "read"))
) -> HTMLResponse:
    """
    The stored HTML, as a standalone printable document.

    Served with its own CSP that permits no script whatsoever. The document
    contains attacker-authored strings; render.py escapes them, and this
    header is the second lock on the same door.
    """
    row = _owned_report(user, report_id)
    return HTMLResponse(
        content=row["content_html"] or "<p>This report has no rendered copy.</p>",
        headers={
            "Content-Security-Policy": REPORT_CSP,
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": 'inline; filename="cygnus-report.html"',
            "Referrer-Policy": "no-referrer",
        },
    )


@router.post("/reports/{report_id}/publish")
def publish_report(
    report_id: str, user: dict = Depends(require("reports", "update"))
) -> dict:
    """
    Mark a report as the copy that was sent to a client.

    Records the moment rather than doing any sending: what leaves the building
    and by what route is the operator's decision, and the audit log should say
    when a client-facing document was considered final.
    """
    row = _owned_report(user, report_id, "update")
    with conn() as c:
        c.execute(
            "UPDATE reports SET published_at = COALESCE(published_at, now()) "
            "WHERE id = %s",
            (report_id,),
        )
    audit.record(
        "user", "report.publish", actor_id=str(user["id"]),
        target_type="report", target_id=report_id,
        detail={"audience": row["audience"]},
    )
    return {"ok": True}


@router.delete("/reports/{report_id}")
def delete_report(
    report_id: str, user: dict = Depends(require("reports", "delete"))
) -> dict:
    row = _owned_report(user, report_id, "delete")
    with conn() as c:
        c.execute("DELETE FROM reports WHERE id = %s", (report_id,))
    audit.record(
        "user", "report.delete", actor_id=str(user["id"]),
        target_type="report", target_id=report_id,
        detail={"audience": row["audience"], "published": bool(row["published_at"])},
    )
    return {"ok": True}
