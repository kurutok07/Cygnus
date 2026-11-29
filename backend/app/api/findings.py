"""
What the human found.

Every other input to a Siaga report is machine output — triage signals, the
attack map, the model's prose. This is the one place a person records what
they discovered by investigating, and it is usually the larger half of an
incident report.

PROVENANCE, AGAIN

The reports already separate what the rules concluded from what the model
said. A human conclusion is a third kind, and it gets the same treatment:
every row carries its author and the renderer attributes it in the document.
An analyst who identifies a binary as a known backdoor is making a judgement
call — often a very good one — and the reader is entitled to see whose.

WHY IoCs ARE STRUCTURED AND OBSERVATIONS ARE NOT

An indicator has a type and a value, and the point of recording one is that
something else can match against it later. Prose cannot be matched. An
observation is prose because its value is explanation, and structuring it
would mean inventing a schema for "here is what I think happened".
"""
from __future__ import annotations

import ipaddress
import re

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from .. import audit
from ..db import conn, one, query
from .deps import current_user, require, visible_servers

router = APIRouter(prefix="/api/v1", tags=["findings"])

KINDS = ("observation", "indicator", "action_taken", "attribution")

# Indicator types worth keeping apart. Deliberately short: a list nobody can
# remember becomes a free-text field with extra steps.
IOC_TYPES = ("sha256", "sha1", "md5", "ipv4", "ipv6", "domain", "url", "path", "filename")

_HEX = {"sha256": 64, "sha1": 40, "md5": 32}
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$", re.I)

MAX_FINDINGS = 500          # per incident; a report nobody reads helps nobody


class FindingIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: str
    title: str = Field(min_length=1, max_length=300)
    detail: str | None = Field(default=None, max_length=8000)
    ioc_type: str | None = None
    ioc_value: str | None = Field(default=None, max_length=2048)
    occurred_at: str | None = None


def _validate(f: FindingIn) -> None:
    if f.kind not in KINDS:
        raise HTTPException(400, f"kind must be one of {KINDS}")

    if f.kind != "indicator":
        if f.ioc_type or f.ioc_value:
            raise HTTPException(400, "ioc_type and ioc_value belong to an indicator")
        return

    if not f.ioc_type or not f.ioc_value:
        raise HTTPException(400, "an indicator needs ioc_type and ioc_value")
    if f.ioc_type not in IOC_TYPES:
        raise HTTPException(400, f"ioc_type must be one of {IOC_TYPES}")

    value = f.ioc_value.strip()

    # Validate what can be validated. A malformed hash in an IoC list is
    # worse than a missing one: somebody will search for it, find nothing,
    # and conclude the host is clean.
    if f.ioc_type in _HEX:
        want = _HEX[f.ioc_type]
        if len(value) != want or not re.fullmatch(r"[0-9a-fA-F]+", value):
            raise HTTPException(400, f"{f.ioc_type} must be {want} hex characters")
    elif f.ioc_type in ("ipv4", "ipv6"):
        try:
            addr = ipaddress.ip_address(value)
        except ValueError:
            raise HTTPException(400, f"{value!r} is not a valid IP address")
        if (f.ioc_type == "ipv4") != (addr.version == 4):
            raise HTTPException(400, f"{value} is not {f.ioc_type}")
    elif f.ioc_type == "domain":
        if not _DOMAIN.match(value):
            raise HTTPException(400, f"{value!r} is not a valid domain")
    elif f.ioc_type == "url":
        if not value.lower().startswith(("http://", "https://")):
            raise HTTPException(400, "a url indicator must start with http:// or https://")
    # path and filename are attacker-chosen and deliberately unvalidated:
    # the whole point of recording one is that it is strange.


def _incident_for(user: dict, incident_id: str, verb: str = "read") -> dict:
    ids = visible_servers(user, "incidents", verb)
    inc = one(
        "SELECT i.*, s.hostname FROM incidents i JOIN servers s ON s.id = i.server_id "
        "WHERE i.id = %s AND i.server_id = ANY(%s)",
        (incident_id, ids),
    )
    if not inc:
        # 404 not 403, same as everywhere else: confirming an incident exists
        # is a leak on a console holding several clients' fleets.
        raise HTTPException(404, "not found")
    return inc


def _rows(incident_id: str) -> list[dict]:
    return query(
        "SELECT f.*, u.email AS author_email FROM incident_findings f "
        "LEFT JOIN users u ON u.id = f.author_id "
        "WHERE f.incident_id = %s ORDER BY f.kind, f.created_at",
        (incident_id,),
    )


@router.get("/incidents/{incident_id}/findings")
def list_findings(
    incident_id: str,
    user: dict = Depends(require("incidents", "read")),
) -> dict:
    _incident_for(user, incident_id)
    rows = _rows(incident_id)
    return {
        "findings": [
            {
                "id": str(r["id"]),
                "kind": r["kind"],
                "title": r["title"],
                "detail": r["detail"],
                "ioc_type": r["ioc_type"],
                "ioc_value": r["ioc_value"],
                "occurred_at": r["occurred_at"],
                "author": r["author_label"] or r["author_email"],
                "source": r["source"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]
    }


@router.post("/incidents/{incident_id}/findings", status_code=201)
def add_finding(
    incident_id: str,
    body: FindingIn,
    user: dict = Depends(require("incidents", "update")),
) -> dict:
    inc = _incident_for(user, incident_id, "update")
    _validate(body)

    n = one("SELECT count(*) AS c FROM incident_findings WHERE incident_id = %s",
            (incident_id,))["c"]
    if n >= MAX_FINDINGS:
        raise HTTPException(400, f"this incident already has {MAX_FINDINGS} findings")

    with conn() as c:
        try:
            row = c.execute(
                "INSERT INTO incident_findings(incident_id, kind, title, detail,"
                " ioc_type, ioc_value, occurred_at, author_id, author_label, source)"
                " VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,'analyst') RETURNING id",
                (
                    incident_id, body.kind, body.title.strip(),
                    (body.detail or "").strip() or None,
                    body.ioc_type,
                    body.ioc_value.strip() if body.ioc_value else None,
                    body.occurred_at, user["id"], user.get("email"),
                ),
            ).fetchone()
        except Exception as exc:
            if "incident_findings_ioc_uniq" in str(exc):
                raise HTTPException(409, "that indicator is already recorded here")
            raise

    audit.record(
        "user", "incident.finding.add", actor_id=str(user["id"]),
        target_type="incident", target_id=incident_id,
        detail={"kind": body.kind, "title": body.title[:200],
                "hostname": inc["hostname"]},
    )
    return {"id": str(row["id"])}


class BulkIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    findings: list[FindingIn] = Field(max_length=200)

    # A handover file written by a person usually explains itself at the top,
    # and that header is worth keeping in the file rather than making whoever
    # imports it strip the thing first. Accepted and ignored; `extra=forbid`
    # still rejects anything else, so this is one named exception rather than
    # a hole.
    readme: list[str] | str | None = Field(default=None, alias="_README")


@router.post("/incidents/{incident_id}/findings/bulk", status_code=201)
def add_findings_bulk(
    incident_id: str,
    body: BulkIn,
    user: dict = Depends(require("incidents", "update")),
) -> dict:
    """
    Load a whole investigation at once.

    An investigation produces its notes in a terminal, not in a web form.
    Retyping thirty indicators into one is how they end up not being
    recorded at all — so they can be handed over as a file.

    Duplicates are skipped rather than failing the batch: re-importing a
    file you have extended is the normal way this gets used.
    """
    inc = _incident_for(user, incident_id, "update")
    for f in body.findings:
        _validate(f)

    added = skipped = 0
    with conn() as c:
        for f in body.findings:
            row = c.execute(
                "INSERT INTO incident_findings(incident_id, kind, title, detail,"
                " ioc_type, ioc_value, occurred_at, author_id, author_label, source)"
                " VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,'imported') "
                "ON CONFLICT DO NOTHING RETURNING id",
                (
                    incident_id, f.kind, f.title.strip(),
                    (f.detail or "").strip() or None,
                    f.ioc_type, f.ioc_value.strip() if f.ioc_value else None,
                    f.occurred_at, user["id"], user.get("email"),
                ),
            ).fetchone()
            if row:
                added += 1
            else:
                skipped += 1

    audit.record(
        "user", "incident.finding.import", actor_id=str(user["id"]),
        target_type="incident", target_id=incident_id,
        detail={"added": added, "skipped": skipped, "hostname": inc["hostname"]},
    )
    return {"added": added, "skipped_as_duplicate": skipped}


@router.delete("/incidents/{incident_id}/findings/{finding_id}", status_code=204)
def delete_finding(
    incident_id: str,
    finding_id: str,
    user: dict = Depends(require("incidents", "delete")),
):
    _incident_for(user, incident_id, "delete")
    with conn() as c:
        row = c.execute(
            "DELETE FROM incident_findings WHERE id = %s AND incident_id = %s "
            "RETURNING kind, title",
            (finding_id, incident_id),
        ).fetchone()
    if not row:
        raise HTTPException(404, "not found")

    # Deleting evidence from an incident record is exactly the kind of thing
    # somebody should be able to ask about afterwards.
    audit.record(
        "user", "incident.finding.delete", actor_id=str(user["id"]),
        target_type="incident", target_id=incident_id,
        detail={"kind": row["kind"], "title": row["title"][:200]},
    )
