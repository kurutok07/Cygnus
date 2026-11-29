"""
Malware knowledge base retrieval.

Structural matching, not vectors. The signals a rule engine produces are a
small closed vocabulary, so overlap on that vocabulary is a better similarity
measure here than an embedding would be, and it needs no second service and no
embedding API key. pgvector stays a P7 option if this proves too blunt.
"""
from __future__ import annotations

import re

from ..db import query

TOKEN = re.compile(r"[a-z0-9_]{3,}")


def _tokens(*parts: str | None) -> set[str]:
    out: set[str] = set()
    for p in parts:
        if p:
            out |= set(TOKEN.findall(p.lower()))
    return out


def retrieve(incident: dict, events: list[dict], limit: int = 3) -> list[dict]:
    """
    Find past cases resembling this incident.

    Two usage modes from the original design. A partial component match
    surfaces the whole known case, so an operator sees what else to check
    rather than starting from scratch. Anything less certain becomes few-shot
    context for reasoning about something new.
    """
    rows = query("SELECT * FROM malware_kb")
    if not rows:
        return []

    fired = {r.get("code") for r in (incident.get("triage_reasons") or [])}
    subject_tokens = _tokens(incident.get("title"))
    for ev in events[:40]:
        p = ev.get("payload") or {}
        subject_tokens |= _tokens(
            p.get("comm"), p.get("cmdline"), p.get("path"), p.get("content")
        )

    scored: list[tuple[float, dict]] = []
    for row in rows:
        sig = row.get("detection_signature") or {}
        kb_signals = set(sig.get("triage_signals") or [])
        kb_tokens = _tokens(
            row.get("name"), row.get("family"), row.get("summary"),
            str(row.get("components")), str(sig.get("name_patterns")),
        )

        signal_overlap = len(fired & kb_signals) / max(len(kb_signals) or 1, 1)
        token_overlap = len(subject_tokens & kb_tokens) / max(len(kb_tokens) or 1, 1)

        # Signals weigh more than words: a shared filename may be coincidence,
        # a shared behavioural fingerprint rarely is.
        score = 0.7 * signal_overlap + 0.3 * min(token_overlap * 3, 1.0)
        if score > 0.15:
            scored.append((score, row))

    scored.sort(key=lambda x: -x[0])
    return [
        {
            "id": str(r["id"]),
            "slug": r["slug"],
            "name": r["name"],
            "family": r["family"],
            "summary": r["summary"],
            "components": r["components"],
            "relationships": r["relationships"],
            "recommended_response": r["recommended_response"],
            "confidence": r["confidence"],
            "score": round(s, 3),
        }
        for s, r in scored[:limit]
    ]
