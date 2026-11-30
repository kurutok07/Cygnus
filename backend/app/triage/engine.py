"""
Triage engine. Reads new events, maintains the baseline, writes incidents.

The baseline is the product. Rules only score what survives it, and the field
data is unambiguous about why: what separates four nginx workers from ten zsvc
processes is not any property of a process. It is that nginx has been there
since boot and zsvc appeared once.

Ordering inside a run matters and is deliberate:
    1. read events after the server's cursor
    2. SCORE against the baseline as it stands
    3. THEN fold those events into the baseline
Doing it the other way round means every event teaches the baseline that it is
normal a moment before we ask whether it is normal. Nothing would ever fire.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

from .. import audit
from ..db import conn, one, query
from . import detector_fault, rules
from .config_diff import notable_config_changes
from .rules import Finding, cluster_key_for, normalize_cmdline, triage

BATCH = 2000

# How many separate sightings before an identity counts as normal. One is too
# few: a dropper seen once during a collection would immediately baseline
# itself. Three collections is roughly half an hour at the default interval.
BENIGN_AFTER = 3


def _baseline_identity(event_type: str, payload: dict) -> tuple[str, str] | None:
    """(dimension, key) for the baselines table, or None if not tracked."""
    if event_type == "process_started":
        return "process", normalize_cmdline(payload.get("cmdline") or "")
    if event_type in ("cron_added", "cron_modified"):
        return "cron", str(payload.get("entry_id") or "")
    if event_type == "port_opened":
        return "port", f"{payload.get('proto')}:{payload.get('local_port')}"
    if event_type in ("file_created", "file_changed"):
        return "file", str(payload.get("path") or "")
    return None


def _load_baseline(server_id: str) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
    """
    (known, suppressed).

    'benign' is what the baseline learned by seeing something repeatedly.
    'suppressed' is what an operator decided. Most rules treat them the same,
    but the ungated rules — the ones written so that surviving an observation
    window does not confer permanent invisibility — honour only the second.
    Collapsing them into one boolean would mean an ungated rule could never
    be turned off.
    """
    known: set[tuple[str, str]] = set()
    suppressed: set[tuple[str, str]] = set()
    for r in query(
        "SELECT dimension, key, state FROM baselines WHERE server_id = %s "
        "AND state IN ('benign','suppressed')",
        (server_id,),
    ):
        ident = (r["dimension"], r["key"])
        known.add(ident)
        if r["state"] == "suppressed":
            suppressed.add(ident)
    return known, suppressed


def _fold_into_baseline(server_id: str, events: list[dict]) -> None:
    """
    Record what we saw. Repeated sightings promote an identity to benign.

    Never called for an untrusted server: letting a compromised host teach the
    baseline is how an attacker makes their own processes permanently normal.
    """
    rows: dict[tuple[str, str], dict] = {}
    for ev in events:
        ident = _baseline_identity(ev["event_type"], ev.get("payload") or {})
        if not ident:
            continue
        rows[ident] = {
            "sample": {
                k: v
                for k, v in (ev.get("payload") or {}).items()
                if k in ("comm", "cmdline", "exe_path", "username", "scope", "owner",
                         "proto", "local_port", "path")
            },
            "observed_at": ev["observed_at"],
        }

    if not rows:
        return

    with conn() as c:
        for (dim, key), meta in rows.items():
            c.execute(
                "INSERT INTO baselines(server_id, dimension, key, sample, state,"
                " first_seen, last_seen, occurrence_count) "
                "VALUES(%s,%s,%s,%s,'observing',%s,%s,1) "
                "ON CONFLICT (server_id, dimension, key) DO UPDATE SET "
                "  last_seen = EXCLUDED.last_seen,"
                "  occurrence_count = baselines.occurrence_count + 1,"
                # Promote to benign after enough sightings, but never touch a
                # row an operator has explicitly suppressed or flagged.
                "  state = CASE"
                "    WHEN baselines.state IN ('suppressed','watch') THEN baselines.state"
                "    WHEN baselines.occurrence_count + 1 >= %s THEN 'benign'"
                "    ELSE baselines.state END",
                (
                    server_id, dim, key, json.dumps(meta["sample"]),
                    meta["observed_at"], meta["observed_at"], BENIGN_AFTER,
                ),
            )


def _merge_reasons(old: list[dict], new: list[dict]) -> list[dict]:
    """
    Union two sets of triage reasons by signal code, keeping the strongest.

    THE BUG THIS FIXES

    An open incident is matched by cluster key and updated. For a finding
    merged by actor that key is `actor:<server>:<user>` — stable for the
    life of the account — so every later batch containing any two findings
    under that user lands on the same row. The update replaced score,
    severity and reasons wholesale, which meant a *quieter* batch silently
    overwrote a louder one.

    On the reference deployment that turned a real compromise into a
    footnote: `zsvc` was scored at 85 (critical) on the strength of
    `exe_deleted` — a binary unlinked from disk while still running, the
    single most conclusive signal in the ruleset — and a later batch of
    ordinary activity under the same account rewrote the incident to 20,
    `low`. The evidence rows survived, because incident_events inserts with
    ON CONFLICT DO NOTHING; only the score that justified them was thrown
    away. The incident sat in the dashboard describing itself as minor.

    Accumulating is also what the docstring below has always promised. The
    code did the opposite.

    Bounded by construction: signals dedupe by code, so the union can never
    grow past the number of distinct signals in the ruleset.
    """
    by_code: dict[str, dict] = {}
    for reason in list(old or []) + list(new or []):
        code = reason.get("code")
        if not code:
            continue
        prev = by_code.get(code)
        # Highest weight wins, and the newest detail for that weight — the
        # detail names the process or path, and the recent one is the one an
        # operator can still go and look at.
        if prev is None or (reason.get("weight") or 0) >= (prev.get("weight") or 0):
            by_code[code] = reason
    return sorted(by_code.values(), key=lambda r: -(r.get("weight") or 0))


def _severity_for(score: int) -> str:
    if score >= rules.CRITICAL:
        return "critical"
    if score >= rules.HIGH:
        return "high"
    if score >= rules.MEDIUM:
        return "medium"
    if score >= rules.LOW:
        return "low"
    return "info"


def _persist(server_id: str, findings: list[Finding]) -> int:
    """
    Write findings as incidents.

    An open incident with the same cluster key is updated rather than
    duplicated, so a miner that respawns every ten minutes produces one
    incident that keeps growing, not one per collection.
    """
    created = 0
    with conn() as c:
        for f in findings:
            existing = c.execute(
                "SELECT id, triage_score, triage_reasons FROM incidents "
                "WHERE server_id = %s AND cluster_key = %s AND closed_at IS NULL",
                (server_id, f.cluster_key),
            ).fetchone()

            if existing:
                # Accumulate. An incident is the record of everything seen
                # under this cluster while it has been open, not a snapshot
                # of the most recent sixty seconds.
                reasons = _merge_reasons(existing["triage_reasons"], f.as_reasons())
                score = sum(r.get("weight") or 0 for r in reasons)
                c.execute(
                    "UPDATE incidents SET triage_score = %s, severity = %s,"
                    " triage_reasons = %s, last_seen_at = now() WHERE id = %s",
                    (score, _severity_for(score), json.dumps(reasons), existing["id"]),
                )
                incident_id = existing["id"]
            else:
                row = c.execute(
                    "INSERT INTO incidents(server_id, title, status, severity,"
                    " triage_score, triage_reasons, origin, cluster_key, last_seen_at)"
                    " VALUES(%s,%s,'open',%s,%s,%s,'triage',%s, now()) RETURNING id",
                    (
                        server_id, f.title, f.severity, f.score,
                        json.dumps(f.as_reasons()), f.cluster_key,
                    ),
                ).fetchone()
                incident_id = row["id"]
                created += 1

            for eid in f.event_ids:
                c.execute(
                    "INSERT INTO incident_events(incident_id, event_id) VALUES(%s,%s) "
                    "ON CONFLICT DO NOTHING",
                    (incident_id, eid),
                )
    return created


def _attach_config_changes(server_id: str, rows: list[dict]) -> None:
    """
    For each file_changed event on a captured path, work out which
    directives moved and hang the answer on the event.

    This is the only place the control plane adds to what the agent said,
    and it is added beside the payload rather than inside it: a payload is
    an immutable fact from the host, this is an interpretation made here.

    Two captures are needed and often only one exists -- the file is not
    captured, or this is its first capture since the feature was switched
    on. Nothing is attached then, and score_file falls back to the flat
    "a critical file changed" score, which is the honest answer when a hash
    really is all that is known.
    """
    paths = sorted({
        (r["payload"] or {}).get("path")
        for r in rows
        if r["event_type"] == "file_changed" and (r["payload"] or {}).get("path")
    })
    if not paths:
        return

    versions: dict[str, list[str]] = {}
    for row in query(
        "SELECT path, content FROM ("
        "  SELECT s.path, b.content,"
        "         row_number() OVER (PARTITION BY s.path"
        "                            ORDER BY s.captured_at DESC) AS rank"
        "  FROM config_snapshots s JOIN config_blobs b ON b.sha256 = s.sha256"
        "  WHERE s.server_id = %s AND s.path = ANY(%s)"
        ") t WHERE rank <= 2 ORDER BY path, rank",
        (server_id, paths),
    ):
        versions.setdefault(row["path"], []).append(row["content"])

    for r in rows:
        if r["event_type"] != "file_changed":
            continue
        path = (r["payload"] or {}).get("path")
        pair = versions.get(path or "")
        if not pair or len(pair) < 2:
            continue
        after, before = pair[0], pair[1]
        r["config_changes"] = notable_config_changes(before, after, path)


def run_for_server(server_id: str) -> dict:
    server = one("SELECT * FROM servers WHERE id = %s", (server_id,))
    if not server:
        return {"error": "unknown server"}

    cursor = server.get("triage_cursor") or 0
    observing = bool(
        server["observation_until"]
        and server["observation_until"] > datetime.now(timezone.utc)
    )

    # Checked before the events query and before the empty-batch early return.
    # A quiet server still has to come out of observation, and on a host that
    # has gone silent that is exactly when it matters most.
    #
    # The window has just closed. Rewind before scoring anything.
    #
    # Nothing was scored while it was open, but the cursor advanced anyway, so
    # every event recorded during the blackout now sits behind it — and events
    # behind the cursor are never re-examined. On the first live deployment
    # that meant a host enrolled while already compromised reported clean
    # indefinitely: five hostile processes with unlinked binaries went in
    # during the window and were never offered to the scorer.
    #
    # Enrolling a box you already suspect is the normal case for this tool, so
    # the blackout has to end by looking back, not by looking forward. We
    # return immediately and let the next pass do the scoring from the rewound
    # position.
    if server["status"] == "observing" and not observing:
        rewind_to = server.get("observation_cursor") or 0
        with conn() as c:
            c.execute(
                "UPDATE servers SET triage_cursor = %s, status = 'active' "
                "WHERE id = %s",
                (rewind_to, server_id),
            )
        audit.record(
            "system", "triage.observation_closed",
            target_type="server", target_id=server_id,
            detail={"rewound_from": cursor, "rewound_to": rewind_to},
        )
        return {
            "server": server["hostname"],
            "observation_closed": True,
            "rewound_from": cursor,
            "rewound_to": rewind_to,
            "events": 0,
            "findings": 0,
            "created": 0,
        }

    events = query(
        "SELECT id, server_id, event_type, observed_at, subject, payload FROM events "
        "WHERE server_id = %s AND id > %s ORDER BY id ASC LIMIT %s",
        (server_id, cursor, BATCH),
    )
    if not events:
        return {"server": server["hostname"], "events": 0, "findings": 0, "created": 0}

    rows = [
        {
            "id": e["id"],
            "server_id": str(e["server_id"]),
            "event_type": e["event_type"],
            "observed_at": e["observed_at"].isoformat(),
            "subject": e["subject"],
            "payload": e["payload"],
        }
        for e in events
    ]

    _attach_config_changes(server_id, rows)

    baseline, suppressed = _load_baseline(server_id)
    tally: dict[str, int] = {}
    findings = triage(
        rows,
        lambda dim, key: (dim, key) in baseline,
        is_suppressed=lambda dim, key: (dim, key) in suppressed,
        observing=observing,
        tally=tally,
    )

    # Before anything is persisted. A rule that has accused most of a host is
    # withdrawn from the whole batch rather than opening an incident per
    # victim — see detector_fault.py, including what this cannot catch.
    findings, faults = detector_fault.apply(findings, tally)
    if faults:
        audit.record(
            "system", "triage.detector_fault",
            target_type="server", target_id=server_id,
            detail={"faults": list(faults.values()), "scanned": len(rows)},
        )

    created = _persist(server_id, findings) if findings else 0

    # An untrusted host does not get to teach us what normal looks like.
    if server["trust"] != "untrusted":
        _fold_into_baseline(server_id, rows)

    with conn() as c:
        c.execute(
            # The observing -> active transition is handled above, where the
            # rewind happens, so this only moves the cursor. Flipping it here
            # too would race the rewind: this statement runs after a batch was
            # scored, and would mark the server active on the same pass that
            # still had the blackout's events behind the cursor.
            "UPDATE servers SET triage_cursor = %s WHERE id = %s",
            (rows[-1]["id"], server_id),
        )

    if created:
        audit.record(
            "system", "triage.incidents_opened",
            target_type="server", target_id=server_id,
            detail={"created": created, "scanned": len(rows)},
        )

    return {
        "server": server["hostname"],
        "events": len(rows),
        "observing": observing,
        "findings": len(findings),
        "created": created,
        "baseline_size": len(baseline),
        # Present and non-empty means a rule was withdrawn on this host. It
        # needs to reach a human either way: a broken check and a host with
        # six accused daemons both end in somebody going to look.
        "detector_faults": list(faults.values()),
    }


def run_all() -> list[dict]:
    return [
        run_for_server(str(r["id"]))
        for r in query("SELECT id FROM servers WHERE status <> 'disabled'")
    ]
