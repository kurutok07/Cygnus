"""
Analyzer and knowledge-base endpoints, plus LLM provider management.

Provider keys are write-only from the API's point of view: they go in
encrypted and never come back out. The UI sees the last four characters and
nothing else.
"""
from __future__ import annotations

import json
import re
from datetime import date

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .. import audit
from ..analyzer import providers as prov
from ..analyzer.engine import analyse_incident
from ..crypto import encrypt
from ..db import conn, one, query
from .deps import current_user, require, require_superadmin, visible_servers

router = APIRouter(prefix="/api/v1", tags=["analysis"])


# ---------------------------------------------------------------------------
# providers
# ---------------------------------------------------------------------------


class ProviderIn(BaseModel):
    model_config = {"extra": "forbid"}

    label: str = Field(max_length=80)
    vendor: str = Field(max_length=32)
    model: str = Field(max_length=120)
    api_key: str = Field(min_length=8, max_length=400)
    base_url: str | None = Field(default=None, max_length=300)
    role: str = Field(default="standard", pattern="^(standard|escalation)$")

    # Vendor list price per million tokens. Optional, and unset means cost
    # reporting says "unknown" rather than "nothing".
    input_cost_per_mtok: float | None = Field(default=None, ge=0, le=10_000)
    output_cost_per_mtok: float | None = Field(default=None, ge=0, le=10_000)


@router.post("/llm-providers")
def create_provider(body: ProviderIn, user: dict = Depends(require_superadmin)) -> dict:
    if body.vendor not in prov.REGISTRY:
        raise HTTPException(status_code=400, detail=f"unknown vendor: {body.vendor}")

    with conn() as c:
        # One enabled provider per role, so routing is never ambiguous.
        c.execute("UPDATE llm_providers SET enabled = false WHERE role = %s", (body.role,))
        row = c.execute(
            "INSERT INTO llm_providers(label, vendor, model, base_url,"
            " api_key_encrypted, api_key_last4, role, created_by,"
            " input_cost_per_mtok, output_cost_per_mtok) "
            "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
            (
                body.label, body.vendor, body.model, body.base_url,
                encrypt(body.api_key), body.api_key[-4:], body.role, user["id"],
                body.input_cost_per_mtok, body.output_cost_per_mtok,
            ),
        ).fetchone()

    # The key itself never reaches the audit log.
    audit.record(
        "user", "llm_provider.create", actor_id=str(user["id"]),
        target_type="llm_provider", target_id=str(row["id"]),
        detail={"vendor": body.vendor, "model": body.model, "role": body.role},
    )
    return {"id": str(row["id"]), "ok": True}


@router.post("/llm-providers/{provider_id}/test")
def test_provider(provider_id: str, user: dict = Depends(require_superadmin)) -> dict:
    row = one("SELECT * FROM llm_providers WHERE id = %s", (provider_id,))
    if not row:
        raise HTTPException(status_code=404, detail="not found")

    from ..crypto import decrypt

    client = prov.build(
        row["vendor"], row["model"], decrypt(bytes(row["api_key_encrypted"])),
        row["base_url"],
    )
    schema = {
        "type": "object",
        "required": ["ok"],
        "properties": {"ok": {"type": "boolean"}},
        "additionalProperties": False,
    }
    try:
        completion = client.complete(
            "You are a connectivity check.", "Reply with {\"ok\": true}", schema
        )
        prov.parse_json(completion.text)
    except prov.ProviderError as exc:
        with conn() as c:
            c.execute("UPDATE llm_providers SET last_error = %s WHERE id = %s",
                      (str(exc)[:500], provider_id))
        return {"ok": False, "error": str(exc)[:400]}

    with conn() as c:
        c.execute(
            "UPDATE llm_providers SET last_ok_at = now(), last_error = NULL WHERE id = %s",
            (provider_id,),
        )
    return {"ok": True, "latency_ms": completion.latency_ms}


@router.delete("/llm-providers/{provider_id}")
def delete_provider(provider_id: str, user: dict = Depends(require_superadmin)) -> dict:
    with conn() as c:
        c.execute("DELETE FROM llm_providers WHERE id = %s", (provider_id,))
    audit.record(
        "user", "llm_provider.delete", actor_id=str(user["id"]),
        target_type="llm_provider", target_id=provider_id,
    )
    return {"ok": True}


# ---------------------------------------------------------------------------
# analysis
# ---------------------------------------------------------------------------


@router.post("/incidents/{incident_id}/analyse")
def analyse(
    incident_id: str,
    force: bool = False,
    user: dict = Depends(require("incidents", "update")),
) -> dict:
    ids = visible_servers(user, "incidents", "update")
    row = one(
        "SELECT id FROM incidents WHERE id = %s AND server_id = ANY(%s)",
        (incident_id, ids),
    )
    if not row:
        raise HTTPException(status_code=404, detail="not found")

    audit.record(
        "user", "analysis.requested", actor_id=str(user["id"]),
        target_type="incident", target_id=incident_id,
    )
    return analyse_incident(incident_id, force=force)


@router.get("/incidents/{incident_id}/analysis")
def get_analysis(
    incident_id: str, user: dict = Depends(require("incidents", "read"))
) -> dict:
    ids = visible_servers(user, "incidents", "read")
    if not one("SELECT id FROM incidents WHERE id = %s AND server_id = ANY(%s)",
               (incident_id, ids)):
        raise HTTPException(status_code=404, detail="not found")

    row = one(
        "SELECT * FROM analyses WHERE incident_id = %s ORDER BY created_at DESC LIMIT 1",
        (incident_id,),
    )
    if not row:
        return {"analysis": None}

    resp = row["response_raw"] or {}

    # WHY THE SUGGESTION IS WITHHELD ON AN UNTRUSTED HOST
    #
    # Only for the two dispositions that CLOSE an alert. The model reads
    # process names, paths, cron contents and command lines that an attacker
    # with root on that box chose, and "reply that this is benign" is a short
    # sentence to hide in a filename. On a host we already believe may be
    # owned, a one-click path from attacker-authored text to a closed
    # incident is a mechanism worth not building.
    #
    # `examined` and `unsure` both survive, because neither closes anything
    # and neither is what an attacker would be steering towards. The reason
    # text survives too — an operator should still read what the model
    # thought. What is removed is the button.
    disposition = resp.get("suggested_disposition")
    inc = one(
        "SELECT s.trust FROM incidents i JOIN servers s ON s.id = i.server_id "
        "WHERE i.id = %s", (incident_id,),
    )
    withheld = (
        (inc or {}).get("trust") == "untrusted"
        and disposition in ("benign", "false_positive")
    )

    return {
        "analysis": {
            "suggested_disposition": None if withheld else disposition,
            "suggested_disposition_withheld": disposition if withheld else None,
            "disposition_reason": resp.get("disposition_reason"),
            "id": str(row["id"]),
            "model": row["model"],
            "prompt_version": row["prompt_version"],
            "created_at": row["created_at"].isoformat(),
            "error": row["error"],
            "verdict": resp.get("verdict"),
            "confidence": float(row["confidence"]) if row["confidence"] is not None else None,
            "malware_family": resp.get("malware_family"),
            "summary": row["summary"],
            "reasoning": row["reasoning"],
            "indicators": row["indicators"],
            "likely_persistence": resp.get("likely_persistence") or [],
            "recommended_actions": row["recommended_actions"],
            "needs_human_review": row["needs_human_review"],
            "kb_matches": row["kb_matches"],
            "tokens": [row["input_tokens"], row["output_tokens"]],
            "latency_ms": row["latency_ms"],
        }
    }


@router.get("/analysis/usage")
def analysis_usage(days: int = 30, user: dict = Depends(require_superadmin)) -> dict:
    """
    What the analyzer has spent and how often it failed.

    Cost is null when the provider has no pricing configured, rather than
    zero. A dashboard quietly reporting $0.00 for a paid API is worse than one
    admitting it does not know the rate.
    """
    days = max(1, min(days, 365))

    by_model = query(
        "SELECT a.model,"
        "       count(*) FILTER (WHERE a.error IS NULL)  AS ok,"
        "       count(*) FILTER (WHERE a.error IS NOT NULL) AS failed,"
        "       coalesce(sum(a.input_tokens), 0)  AS input_tokens,"
        "       coalesce(sum(a.output_tokens), 0) AS output_tokens,"
        "       coalesce(sum(a.attempts), 0)      AS attempts,"
        "       max(p.input_cost_per_mtok)  AS in_rate,"
        "       max(p.output_cost_per_mtok) AS out_rate "
        "FROM analyses a LEFT JOIN llm_providers p ON p.model = a.model "
        "WHERE a.created_at > now() - make_interval(days => %s) "
        "GROUP BY a.model ORDER BY input_tokens DESC",
        (days,),
    )

    models, total_cost, priced = [], 0.0, False
    for r in by_model:
        cost = None
        if r["in_rate"] is not None and r["out_rate"] is not None:
            cost = round(
                float(r["input_tokens"]) / 1e6 * float(r["in_rate"])
                + float(r["output_tokens"]) / 1e6 * float(r["out_rate"]),
                4,
            )
            total_cost += cost
            priced = True
        models.append({
            "model": r["model"],
            "ok": r["ok"],
            "failed": r["failed"],
            "input_tokens": int(r["input_tokens"]),
            "output_tokens": int(r["output_tokens"]),
            "attempts": int(r["attempts"]),
            "estimated_cost": cost,
        })

    failures = [
        {"kind": r["error_kind"] or "unknown", "count": r["n"]}
        for r in query(
            "SELECT error_kind, count(*) AS n FROM analyses "
            "WHERE error IS NOT NULL AND created_at > now() - make_interval(days => %s) "
            "GROUP BY error_kind ORDER BY n DESC",
            (days,),
        )
    ]

    return {
        "implemented": True,
        "days": days,
        "models": models,
        "failures": failures,
        "estimated_cost": round(total_cost, 4) if priced else None,
        "cost_note": (
            None if priced else
            "No provider has pricing configured, so cost cannot be estimated."
        ),
    }


@router.get("/analyses/{analysis_id}/request")
def get_request(analysis_id: str, user: dict = Depends(require_superadmin)) -> dict:
    """
    Exactly what was sent to the provider, post-redaction.

    Design constraint 4.7 asks for redaction before the API call. This is what
    makes that auditable instead of aspirational, and it is the fastest way to
    see whether the redactor is doing its job.
    """
    row = one("SELECT request_redacted, model FROM analyses WHERE id = %s", (analysis_id,))
    if not row:
        raise HTTPException(status_code=404, detail="not found")
    return {"model": row["model"], "request": row["request_redacted"]}


# ---------------------------------------------------------------------------
# knowledge base
# ---------------------------------------------------------------------------
# WHAT THIS DOES AND DOES NOT AFFECT
#
# Nothing here changes what gets detected. Triage never reads the knowledge
# base; only the analyzer retrieves entries into the prompt. A larger KB
# produces better prose and better "check these too" suggestions, and leaves
# the catch rate exactly where it was. The name invites the opposite
# assumption, so it is worth stating where the write path lives.


def _kb_row(r: dict) -> dict:
    return {
        "id": str(r["id"]),
        "slug": r["slug"],
        "name": r["name"],
        "family": r["family"],
        "summary": r["summary"],
        "components": r["components"],
        "detection_signature": r["detection_signature"],
        "relationships": r["relationships"],
        "recommended_response": r["recommended_response"],
        "confidence": r["confidence"],
        "source": r["source"],
        "origin_incident_id": (
            str(r["origin_incident_id"]) if r.get("origin_incident_id") else None
        ),
        "first_seen": r["first_seen"].isoformat() if r["first_seen"] else None,
        "updated_at": r["updated_at"].isoformat() if r.get("updated_at") else None,
    }


_SLUG = r"^[a-z0-9][a-z0-9-]{1,78}[a-z0-9]$"


class KnowledgeIn(BaseModel):
    model_config = {"extra": "forbid"}

    slug: str = Field(pattern=_SLUG)
    name: str = Field(max_length=160)
    summary: str = Field(max_length=4000)
    family: str | None = Field(default=None, max_length=120)
    components: list[dict] = Field(default_factory=list, max_length=40)
    detection_signature: dict = Field(default_factory=dict)
    relationships: str | None = Field(default=None, max_length=4000)
    recommended_response: list[str] = Field(default_factory=list, max_length=40)
    confidence: str = Field(default="suspected", pattern="^(confirmed|suspected)$")
    first_seen: date | None = None
    origin_incident_id: str | None = None


class KnowledgePatch(BaseModel):
    model_config = {"extra": "forbid"}

    name: str | None = Field(default=None, max_length=160)
    summary: str | None = Field(default=None, max_length=4000)
    family: str | None = Field(default=None, max_length=120)
    components: list[dict] | None = Field(default=None, max_length=40)
    detection_signature: dict | None = None
    relationships: str | None = Field(default=None, max_length=4000)
    recommended_response: list[str] | None = Field(default=None, max_length=40)
    confidence: str | None = Field(default=None, pattern="^(confirmed|suspected)$")
    first_seen: date | None = None


def _reject_untrusted_origin(incident_id: str | None) -> None:
    """
    Refuse before the database has to.

    Migration 004's trigger is the real enforcement and stays the real
    enforcement — this only turns a 500 from a raised exception into a 400
    with a sentence explaining why. Promoting an incident from a host an
    attacker may own turns one compromised client into poisoned detection
    knowledge for every other client on the same control plane.
    """
    if not incident_id:
        return
    row = one(
        "SELECT s.trust, s.hostname FROM incidents i JOIN servers s ON s.id = i.server_id "
        "WHERE i.id = %s",
        (incident_id,),
    )
    if not row:
        raise HTTPException(status_code=404, detail="unknown incident")
    if row["trust"] == "untrusted":
        raise HTTPException(
            status_code=400,
            detail={
                "code": "untrusted_origin",
                "message": (
                    f"{row['hostname']} is marked untrusted, so an incident on it "
                    "cannot become knowledge-base content. Everything it reports "
                    "may have been written by the attacker."
                ),
            },
        )


@router.get("/knowledge")
def list_knowledge(user: dict = Depends(require("knowledge_base", "read"))) -> dict:
    return {
        "implemented": True,
        "entries": [
            _kb_row(r)
            for r in query(
                "SELECT * FROM malware_kb ORDER BY updated_at DESC NULLS LAST"
            )
        ],
    }


@router.post("/knowledge", status_code=201)
def create_knowledge(
    body: KnowledgeIn, user: dict = Depends(require("knowledge_base", "create"))
) -> dict:
    if one("SELECT id FROM malware_kb WHERE slug = %s", (body.slug,)):
        raise HTTPException(status_code=409, detail=f"slug already exists: {body.slug}")
    _reject_untrusted_origin(body.origin_incident_id)

    with conn() as c:
        row = c.execute(
            "INSERT INTO malware_kb(slug, name, family, summary, components,"
            " detection_signature, relationships, recommended_response, confidence,"
            " source, origin_incident_id, first_seen, created_by, updated_by) "
            "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
            (
                body.slug, body.name, body.family, body.summary,
                json.dumps(body.components), json.dumps(body.detection_signature),
                body.relationships, json.dumps(body.recommended_response),
                body.confidence,
                "learned_from_incident" if body.origin_incident_id else "manual",
                body.origin_incident_id, body.first_seen, user["id"], user["id"],
            ),
        ).fetchone()

    audit.record(
        "user", "knowledge.create", actor_id=str(user["id"]),
        target_type="malware_kb", target_id=str(row["id"]),
        detail={"slug": body.slug, "origin_incident_id": body.origin_incident_id},
    )
    return {"id": str(row["id"]), "slug": body.slug}


@router.patch("/knowledge/{entry_id}")
def update_knowledge(
    entry_id: str,
    body: KnowledgePatch,
    user: dict = Depends(require("knowledge_base", "update")),
) -> dict:
    if not one("SELECT id FROM malware_kb WHERE id = %s", (entry_id,)):
        raise HTTPException(status_code=404, detail="not found")

    fields = body.model_dump(exclude_unset=True)
    if not fields:
        raise HTTPException(status_code=400, detail="nothing to update")

    # Column names come from the model's own field list, never from the
    # request body, so a key in the payload can never become SQL.
    jsonish = {"components", "detection_signature", "recommended_response"}
    sets, params = [], []
    for key, value in fields.items():
        sets.append(f"{key} = %s")
        params.append(json.dumps(value) if key in jsonish else value)
    sets.append("updated_by = %s")
    params.extend([user["id"], entry_id])

    with conn() as c:
        c.execute(f"UPDATE malware_kb SET {', '.join(sets)} WHERE id = %s", tuple(params))

    audit.record(
        "user", "knowledge.update", actor_id=str(user["id"]),
        target_type="malware_kb", target_id=entry_id,
        detail={"fields": sorted(fields)},
    )
    return {"ok": True, "updated": sorted(fields)}


@router.delete("/knowledge/{entry_id}")
def delete_knowledge(
    entry_id: str, user: dict = Depends(require("knowledge_base", "delete"))
) -> dict:
    row = one("SELECT slug FROM malware_kb WHERE id = %s", (entry_id,))
    if not row:
        raise HTTPException(status_code=404, detail="not found")
    with conn() as c:
        c.execute("DELETE FROM malware_kb WHERE id = %s", (entry_id,))
    audit.record(
        "user", "knowledge.delete", actor_id=str(user["id"]),
        target_type="malware_kb", target_id=entry_id, detail={"slug": row["slug"]},
    )
    return {"ok": True}


@router.post("/incidents/{incident_id}/knowledge", status_code=201)
def promote_incident_to_knowledge(
    incident_id: str,
    user: dict = Depends(require("knowledge_base", "create")),
) -> dict:
    """
    One button: this investigation becomes a knowledge-base entry.

    The draft endpoint below already builds the content; this writes it
    without making somebody retype it. Everything that endpoint refuses, this
    refuses too — the untrusted-origin check above all, because promoting an
    incident from a host an attacker may own turns one compromised client
    into poisoned detection knowledge for every other client on this control
    plane. Migration 004's trigger is still the real enforcement.

    ONLY FROM AN EXAMINED OR RESOLVED INCIDENT

    A knowledge base filled from unexamined incidents is a knowledge base of
    guesses, and `benign` and `false_positive` must never reach it at all:
    the first would file authorised activity as malware, and the second would
    enshrine a rule's mistake as a fact about the world. The gate is the
    whole reason `examined` exists as a state.

    WRITTEN ONCE

    Promoting twice produces two entries that both match a future incident
    and neither supersedes the other, which is worse than no entry. The
    incident records which entry came from it and this refuses a second —
    saying which one already exists, rather than failing silently or
    quietly making a duplicate.
    """
    ids = visible_servers(user, "incidents", "read")
    inc = one(
        "SELECT i.*, s.hostname FROM incidents i JOIN servers s ON s.id = i.server_id "
        "WHERE i.id = %s AND i.server_id = ANY(%s)",
        (incident_id, ids),
    )
    if not inc:
        raise HTTPException(status_code=404, detail="not found")

    if inc["kb_entry_id"]:
        existing = one("SELECT slug, name FROM malware_kb WHERE id = %s",
                       (inc["kb_entry_id"],))
        raise HTTPException(
            status_code=409,
            detail={
                "code": "already_promoted",
                "message": "This incident has already been written up.",
                "entry_id": str(inc["kb_entry_id"]),
                "slug": (existing or {}).get("slug"),
            },
        )

    if inc["status"] not in ("examined", "resolved"):
        raise HTTPException(
            status_code=400,
            detail={
                "code": "not_examined",
                "message": (
                    "Mark this examined first. The knowledge base is what "
                    "future incidents are matched against, so it takes "
                    "findings somebody has confirmed — not open questions, "
                    "and never something filed benign or as a false positive."
                ),
            },
        )

    _reject_untrusted_origin(incident_id)

    draft = knowledge_draft(incident_id, user)["draft"]

    # A slug is unique and a title is not. Two incidents with the same title
    # on different hosts are the normal case here, so the first promotion
    # takes the clean slug and later ones are numbered rather than refused —
    # a 409 at this point would send somebody to the editor to invent a slug
    # by hand, which is the retyping this endpoint exists to avoid.
    base = draft["slug"]
    slug = base
    for n in range(2, 60):
        if not one("SELECT id FROM malware_kb WHERE slug = %s", (slug,)):
            break
        slug = f"{base.rsplit('-v', 1)[0]}-v{n}"
    else:
        raise HTTPException(status_code=409, detail="too many entries with this name")

    with conn() as c:
        row = c.execute(
            "INSERT INTO malware_kb(slug, name, family, summary, components,"
            " detection_signature, relationships, recommended_response, confidence,"
            " source, origin_incident_id, created_by, updated_by) "
            "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
            (
                slug, draft["name"], draft["family"],
                # summary is NOT NULL and the draft's copy comes from an LLM
                # analysis that may never have run. A row that cannot be
                # written is a button that fails on exactly the incidents
                # nobody bothered to analyse — which are most of them.
                draft["summary"]
                or f"Written up from an incident on {inc['hostname']}. "
                   f"Signals: {', '.join(draft['detection_signature'].get('triage_signals') or []) or 'none recorded'}.",
                json.dumps(draft["components"]),
                json.dumps(draft["detection_signature"]),
                draft["relationships"],
                json.dumps(draft["recommended_response"]),
                draft["confidence"], "learned_from_incident",
                incident_id, user["id"], user["id"],
            ),
        ).fetchone()
        c.execute("UPDATE incidents SET kb_entry_id = %s WHERE id = %s",
                  (row["id"], incident_id))

    audit.record(
        "user", "knowledge.promote", actor_id=str(user["id"]),
        target_type="malware_kb", target_id=str(row["id"]),
        detail={"incident_id": incident_id, "slug": slug,
                "hostname": inc["hostname"],
                "signals": draft["detection_signature"].get("triage_signals", [])},
    )
    return {
        "id": str(row["id"]),
        "slug": slug,
        "name": draft["name"],
        "signals": draft["detection_signature"].get("triage_signals", []),
    }


@router.get("/incidents/{incident_id}/knowledge-draft")
def knowledge_draft(
    incident_id: str, user: dict = Depends(require("knowledge_base", "create"))
) -> dict:
    """
    Pre-fill a knowledge-base entry from an incident.

    A draft, explicitly: it is returned for a human to edit and POST back, not
    written anywhere. The fields that matter for retrieval — the triage signal
    codes — are the ones a person is least likely to remember to type, and the
    ones that make a future incident match this entry at all.
    """
    ids = visible_servers(user, "incidents", "read")
    inc = one(
        "SELECT i.*, s.hostname, s.trust FROM incidents i JOIN servers s ON s.id = i.server_id "
        "WHERE i.id = %s AND i.server_id = ANY(%s)",
        (incident_id, ids),
    )
    if not inc:
        raise HTTPException(status_code=404, detail="not found")
    _reject_untrusted_origin(incident_id)

    analysis = one(
        "SELECT * FROM analyses WHERE incident_id = %s AND error IS NULL "
        "ORDER BY created_at DESC LIMIT 1",
        (incident_id,),
    )
    resp = (analysis or {}).get("response_raw") or {}
    signals = [r.get("code") for r in (inc["triage_reasons"] or []) if r.get("code")]

    subjects = [
        r["subject"]
        for r in query(
            "SELECT DISTINCT e.subject FROM events e "
            "JOIN incident_events ie ON ie.event_id = e.id "
            "WHERE ie.incident_id = %s LIMIT 12",
            (incident_id,),
        )
    ]

    base = re.sub(r"[^a-z0-9]+", "-", (inc["title"] or "incident").lower()).strip("-")
    return {
        "draft": {
            "slug": f"{base[:60] or 'incident'}-v1",
            "name": inc["title"],
            "family": resp.get("malware_family"),
            "summary": (analysis or {}).get("summary") or "",
            "components": [{"role": "observed", "filename": s} for s in subjects],
            "detection_signature": {
                # The load-bearing field: kb.retrieve() matches on these.
                "triage_signals": signals,
                "observed_on": inc["os_family"] if "os_family" in inc else None,
            },
            "relationships": (analysis or {}).get("reasoning") or "",
            "recommended_response": resp.get("likely_persistence") or [],
            "confidence": "suspected",
            "origin_incident_id": incident_id,
        },
        "note": (
            "Nothing has been saved. Edit this and POST it to /knowledge. The "
            "knowledge base does not affect detection — triage never reads it — "
            "so this improves how future incidents are explained, not whether "
            "they are caught."
        ),
    }
