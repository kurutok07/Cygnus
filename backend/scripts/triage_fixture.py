#!/usr/bin/env python3
"""
Run the triage rules against a recorded snapshot, with no database.

    python3 scripts/triage_fixture.py tests/fixtures/compromised-almalinux.json

Use it to tune rules against real data, and to check a change has not started
firing on things your own servers do all day.

--baseline treats a second snapshot as known-normal, which is what the live
system does with the baselines table.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app.triage.rules import normalize_cmdline, triage  # noqa: E402


def identities(path: str) -> set:
    out = set()
    for ev in json.load(open(path))["events"]:
        d = ev["data"]
        t = d["event_type"]
        if t == "process_started":
            out.add(("process", normalize_cmdline(d.get("cmdline") or "")))
        elif t in ("cron_added", "cron_modified"):
            out.add(("cron", str(d.get("entry_id") or "")))
        elif t == "port_opened":
            out.add(("port", f"{d.get('proto')}:{d.get('local_port')}"))
        elif t in ("file_created", "file_changed"):
            # The engine baselines files too. Without this the tool reports
            # every watched path as new on every run.
            out.add(("file", str(d.get("path") or "")))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("snapshot")
    ap.add_argument("--baseline", action="append", default=[],
                    help="snapshot(s) to treat as known-normal")
    ap.add_argument("--self-baseline", action="store_true",
                    help="treat this snapshot's own identities as known — the "
                         "false-positive test: a steady-state server must "
                         "produce nothing")
    args = ap.parse_args()

    known = set()
    for b in args.baseline:
        known |= identities(b)
    if args.self_baseline:
        known |= identities(args.snapshot)

    raw = json.load(open(args.snapshot))
    events = [
        {
            "id": i,
            "server_id": raw.get("server_id") or "fixture",
            "event_type": ev["data"]["event_type"],
            "observed_at": ev["observed_at"],
            "subject": ev["subject"],
            "payload": ev["data"],
        }
        for i, ev in enumerate(raw["events"])
    ]

    findings = triage(events, lambda d, k: (d, k) in known)

    print(f"{len(events)} events, {len(known)} baselined identities")
    print(f"{len(findings)} findings\n")

    for f in findings:
        print(f"[{f.severity.upper():<8}] score {f.score:<4} {f.title}")
        if f.username:
            print(f"           account: {f.username}")
        print(f"           events:  {len(f.event_ids)}")
        for s in f.signals:
            print(f"             +{s.weight:<3} {s.code:<30} {s.detail[:70]}")
        print()

    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    print("summary:", counts or "clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
