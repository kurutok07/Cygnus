#!/usr/bin/env python3
"""
Recompute open incidents from the evidence already attached to them.

WHY THIS IS NEEDED

Until P7.1, updating an open incident replaced its score, severity and
reasons with whatever the newest triage batch produced. For a finding merged
by actor the cluster key is `actor:<server>:<user>` — stable for the life of
the account — so every later batch with two findings under that user landed
on the same row, and a quieter batch silently overwrote a louder one.

The evidence links were never lost: incident_events inserts with ON CONFLICT
DO NOTHING, so every event that ever justified the incident is still attached
to it. Only the arithmetic was thrown away. That means the damage is
repairable from the database as it stands, without re-reading a single
collection.

WHY NOT JUST REWIND THE CURSOR

Because that re-scores every event since, which on the reference deployment
is about eighteen thousand of them, and produces a fresh wave of incidents
for activity that was already reviewed. This touches only rows that already
exist.

WHAT IT DOES NOT DO

It does not create incidents, close them, or change their status — an
incident somebody has already marked `awaiting_review` keeps that status and
keeps its notes. It only recomputes score, severity and reasons from the
events on record.

    python scripts/rescore_incidents.py            # show what would change
    python scripts/rescore_incidents.py --apply    # write it
"""
from __future__ import annotations

import argparse
import json
import os
import sys

# Run as `python scripts/rescore_incidents.py` from the backend directory,
# the same way migrate.py and audit_verify.py are run.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app import audit
from app.db import conn, query
from app.triage import rules
from app.triage.engine import _load_baseline, _merge_reasons, _severity_for
from app.triage.rules import normalize_cmdline, triage


def _events_for(incident_id: str) -> list[dict]:
    return [
        {
            "id": e["id"],
            "server_id": str(e["server_id"]),
            "event_type": e["event_type"],
            "observed_at": e["observed_at"],
            "subject": e["subject"],
            "payload": e["payload"],
        }
        for e in query(
            "SELECT e.* FROM events e JOIN incident_events ie ON ie.event_id = e.id "
            "WHERE ie.incident_id = %s ORDER BY e.id",
            (incident_id,),
        )
    ]


def rescore(apply: bool) -> int:
    incidents = query(
        "SELECT i.id, i.server_id, i.title, i.severity, i.triage_score,"
        " i.triage_reasons, s.hostname "
        "FROM incidents i JOIN servers s ON s.id = i.server_id "
        "WHERE i.closed_at IS NULL ORDER BY i.opened_at"
    )
    if not incidents:
        print("no open incidents")
        return 0

    baselines: dict[str, tuple] = {}
    changed = 0

    for inc in incidents:
        server_id = str(inc["server_id"])
        if server_id not in baselines:
            baselines[server_id] = _load_baseline(server_id)
        known, suppressed = baselines[server_id]

        events = _events_for(str(inc["id"]))
        if not events:
            continue

        findings = triage(
            events,
            lambda dim, key: (dim, key) in known,
            is_suppressed=lambda dim, key: (dim, key) in suppressed,
        )

        # Union every finding derived from this incident's own events. The
        # clustering may split them differently than it did originally — the
        # incident is the container, and everything scored from its evidence
        # belongs to it.
        reasons: list[dict] = []
        for f in findings:
            reasons = _merge_reasons(reasons, f.as_reasons())

        # Never below what is already recorded. This repairs a loss; it must
        # not become a second way to lose the same thing.
        reasons = _merge_reasons(inc["triage_reasons"] or [], reasons)
        score = sum(r.get("weight") or 0 for r in reasons)
        severity = _severity_for(score)

        if score == float(inc["triage_score"]) and severity == inc["severity"]:
            continue

        changed += 1
        codes_before = {r.get("code") for r in (inc["triage_reasons"] or [])}
        recovered = sorted({r["code"] for r in reasons} - codes_before)
        print(
            f"{inc['hostname']:16} {inc['severity']:9} {float(inc['triage_score']):6.0f}"
            f"  ->  {severity:9} {score:6.0f}   {inc['title'][:44]}"
        )
        if recovered:
            print(f"{'':16} recovered: {', '.join(recovered)}")

        if apply:
            with conn() as c:
                c.execute(
                    "UPDATE incidents SET triage_score = %s, severity = %s,"
                    " triage_reasons = %s WHERE id = %s",
                    (score, severity, json.dumps(reasons), inc["id"]),
                )
            audit.record(
                "system", "incident.rescored",
                target_type="incident", target_id=str(inc["id"]),
                detail={
                    "from": {"score": float(inc["triage_score"]),
                             "severity": inc["severity"]},
                    "to": {"score": score, "severity": severity},
                    "recovered_signals": recovered,
                },
            )

    print()
    if not changed:
        print("nothing to change — every open incident already matches its evidence")
    elif apply:
        print(f"{changed} incident(s) updated, each recorded in the audit log")
    else:
        print(f"{changed} incident(s) would change. Re-run with --apply to write.")
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--apply", action="store_true",
                    help="write the changes (default is a dry run)")
    sys.exit(rescore(ap.parse_args().apply))
