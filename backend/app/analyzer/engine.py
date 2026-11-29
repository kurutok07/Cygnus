"""
Analyzer engine: incident -> knowledge base -> model -> stored analysis.

Runs after triage, never instead of it. The rule score is computed first and
the model cannot change it: a hijacked analyzer alters the prose, not the
severity.
"""
from __future__ import annotations

import json
import os

from .. import audit
from ..actions.registry import REGISTRY, validate
from ..config import settings
from ..crypto import decrypt
from ..db import conn, one, query
from . import providers
from .kb import retrieve
from .prompt import (
    ANALYSIS_SCHEMA,
    PROMPT_VERSION,
    SYSTEM_PROMPT,
    Redactor,
    build_user_prompt,
)

# Only analyse what is worth the money. Rules already decided what matters.
MIN_SEVERITY = ("medium", "high", "critical")
ESCALATE_AT = ("high", "critical")


def _provider_for(severity: str) -> dict | None:
    """Escalation model for serious incidents, standard for the rest."""
    role = "escalation" if severity in ESCALATE_AT else "standard"
    row = one(
        "SELECT * FROM llm_providers WHERE role = %s AND enabled ORDER BY created_at LIMIT 1",
        (role,),
    )
    if row is None and role == "escalation":
        row = one(
            "SELECT * FROM llm_providers WHERE role = 'standard' AND enabled "
            "ORDER BY created_at LIMIT 1"
        )
    return row


def _sanitise_actions(raw: list) -> list[dict]:
    """
    Every proposed action re-validated against the registry.

    The schema constrains the model to known ids, but the schema is enforced by
    the vendor, and a vendor is not a security boundary. This is.
    """
    clean: list[dict] = []
    for item in raw or []:
        if not isinstance(item, dict):
            continue
        action_id = item.get("action_id")
        action = REGISTRY.get(action_id)
        if action is None or action.kind != "investigative":
            continue
        try:
            params = validate(action_id, item.get("params") or {})
        except ValueError:
            # A plausible-looking action with wrong parameters is dropped
            # rather than repaired. Guessing what it meant is how you end up
            # running something nobody asked for.
            continue
        clean.append({
            "action_id": action_id,
            "params": params,
            "rationale": str(item.get("rationale") or "")[:300],
        })
    return clean


def analyse_incident(incident_id: str, force: bool = False) -> dict:
    inc = one(
        "SELECT i.*, s.hostname, s.trust, s.os_family, s.os_version "
        "FROM incidents i JOIN servers s ON s.id = i.server_id WHERE i.id = %s",
        (incident_id,),
    )
    if not inc:
        return {"error": "unknown incident"}
    if inc["severity"] not in MIN_SEVERITY and not force:
        return {"skipped": "below analysis threshold", "severity": inc["severity"]}

    if not force:
        existing = one(
            "SELECT id FROM analyses WHERE incident_id = %s AND error IS NULL "
            "AND created_at > COALESCE((SELECT last_seen_at FROM incidents WHERE id = %s), 'epoch')",
            (incident_id, incident_id),
        )
        if existing:
            return {"skipped": "already analysed since last change"}

    provider_row = _provider_for(inc["severity"])
    if not provider_row:
        return {"error": "no LLM provider configured"}

    events = [
        {
            "id": e["id"],
            "event_type": e["event_type"],
            "observed_at": e["observed_at"].isoformat(),
            "subject": e["subject"],
            "payload": e["payload"],
        }
        for e in query(
            "SELECT e.* FROM events e JOIN incident_events ie ON ie.event_id = e.id "
            "WHERE ie.incident_id = %s ORDER BY e.observed_at DESC LIMIT 60",
            (incident_id,),
        )
    ]

    kb_matches = retrieve(dict(inc), events)

    redactor = Redactor(salt=settings().secret_key_hex[:16], enabled=True)
    user_prompt = build_user_prompt(dict(inc), events, kb_matches, redactor)

    provider = providers.build(
        provider_row["vendor"], provider_row["model"],
        decrypt(bytes(provider_row["api_key_encrypted"])), provider_row["base_url"],
    )

    # Stored before the call, so a crash still leaves a record of what was sent.
    request_record = {
        "prompt_version": PROMPT_VERSION,
        "system": SYSTEM_PROMPT,
        "user": user_prompt,
        "schema": ANALYSIS_SCHEMA,
        "redaction": "enabled",
    }

    try:
        completion = provider.complete(SYSTEM_PROMPT, user_prompt, ANALYSIS_SCHEMA)
        parsed = providers.parse_json(completion.text)
    except providers.ProviderError as exc:
        # Recorded, not swallowed. An analysis that failed leaves a row saying
        # what was sent, what came back and which kind of failure it was, so
        # an incident is never silently left with nothing attached to it.
        with conn() as c:
            c.execute(
                "INSERT INTO analyses(incident_id, server_id, model, prompt_version,"
                " kb_matches, request_redacted, response_raw, error, error_kind) "
                "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    incident_id, inc["server_id"], provider_row["model"], PROMPT_VERSION,
                    json.dumps([{"id": k["id"], "score": k["score"]} for k in kb_matches]),
                    json.dumps(request_record), json.dumps({}), str(exc)[:1000],
                    getattr(exc, "kind", "unknown"),
                ),
            )
            c.execute(
                "UPDATE llm_providers SET last_error = %s WHERE id = %s",
                (str(exc)[:500], provider_row["id"]),
            )
        audit.record(
            "system", "analysis.failed",
            target_type="incident", target_id=incident_id,
            detail={"model": provider_row["model"], "kind": getattr(exc, "kind", "unknown")},
        )
        return {"error": str(exc), "error_kind": getattr(exc, "kind", "unknown")}

    actions = _sanitise_actions(parsed.get("recommended_actions"))
    dropped = len(parsed.get("recommended_actions") or []) - len(actions)

    with conn() as c:
        row = c.execute(
            "INSERT INTO analyses(incident_id, server_id, model, prompt_version,"
            " kb_matches, request_redacted, response_raw, severity, confidence,"
            " summary, reasoning, indicators, recommended_actions,"
            " needs_human_review, input_tokens, output_tokens, latency_ms,"
            " attempts) "
            "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
            (
                incident_id, inc["server_id"], provider_row["model"], PROMPT_VERSION,
                json.dumps([{"id": k["id"], "score": k["score"], "name": k["name"]}
                            for k in kb_matches]),
                json.dumps(request_record), json.dumps(parsed),
                # The model does not set severity. Rules do.
                inc["severity"],
                parsed.get("confidence"),
                str(parsed.get("summary") or "")[:400],
                str(parsed.get("reasoning") or "")[:2000],
                json.dumps(parsed.get("indicators") or []),
                json.dumps(actions),
                bool(parsed.get("needs_human_review", True)),
                completion.input_tokens, completion.output_tokens, completion.latency_ms,
                completion.attempts,
            ),
        ).fetchone()
        c.execute(
            "UPDATE llm_providers SET last_ok_at = now(), last_error = NULL WHERE id = %s",
            (provider_row["id"],),
        )
        c.execute(
            "UPDATE incidents SET status = 'awaiting_review' WHERE id = %s "
            "AND status = 'open'",
            (incident_id,),
        )

    audit.record(
        "system", "analysis.completed",
        target_type="incident", target_id=incident_id,
        detail={
            "model": provider_row["model"],
            "verdict": parsed.get("verdict"),
            "confidence": parsed.get("confidence"),
            "actions_dropped": dropped,
            "tokens": [completion.input_tokens, completion.output_tokens],
            "attempts": completion.attempts,
        },
    )

    return {
        "analysis_id": str(row["id"]),
        "verdict": parsed.get("verdict"),
        "confidence": parsed.get("confidence"),
        "actions": len(actions),
        "actions_dropped": dropped,
        "kb_matches": len(kb_matches),
        "latency_ms": completion.latency_ms,
        "attempts": completion.attempts,
    }


# Failures that will not fix themselves. A wrong key is wrong on the four
# hundredth attempt too, and a malformed request stays malformed.
PERMANENT_FAILURES = ("auth", "refused")

# How long to wait before retrying a transient failure. The worker loop is
# 60 seconds, so without this a persistently failing incident is retried every
# minute forever — and with up to `limit` incidents per pass and three HTTP
# attempts inside each call, a misconfigured provider means several hundred
# rejected requests an hour against a metered account.
RETRY_AFTER_MINUTES = int(os.environ.get("SIAGA_ANALYSIS_RETRY_MINUTES", "10"))


def analyse_pending(limit: int = 5) -> list[dict]:
    """
    Incidents worth spending a model call on.

    Excludes anything already analysed successfully, and anything whose most
    recent attempt failed in a way that retrying will not help. A permanent
    failure needs an operator — fix the provider, or press Analyse by hand,
    which bypasses all of this with force=true.
    """
    rows = query(
        "SELECT i.id FROM incidents i WHERE i.closed_at IS NULL "
        "AND i.severity IN ('medium','high','critical') "
        "AND NOT EXISTS (SELECT 1 FROM analyses a WHERE a.incident_id = i.id "
        "                AND a.error IS NULL) "
        # Skip incidents whose latest attempt failed permanently, or failed
        # recently enough that the cooldown has not elapsed.
        "AND NOT EXISTS ("
        "  SELECT 1 FROM analyses f WHERE f.incident_id = i.id"
        "    AND f.error IS NOT NULL"
        "    AND f.created_at = (SELECT max(created_at) FROM analyses g"
        "                        WHERE g.incident_id = i.id)"
        "    AND (COALESCE(f.error_kind,'unknown') = ANY(%s)"
        "         OR f.created_at > now() - make_interval(mins => %s))"
        ") "
        "ORDER BY i.triage_score DESC LIMIT %s",
        (list(PERMANENT_FAILURES), RETRY_AFTER_MINUTES, limit),
    )
    return [analyse_incident(str(r["id"])) for r in rows]
