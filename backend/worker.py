#!/usr/bin/env python3
"""
Background worker.

Runs triage on a loop. Separate process from the API so a slow scan cannot
block ingest, and so a crash here does not take the dashboard down.
"""
from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from app.analyzer.engine import analyse_pending  # noqa: E402
from app.audit_export import seal_pending  # noqa: E402
from app.triage.engine import run_all  # noqa: E402
from app.config import env  # noqa: E402

INTERVAL = int(env("TRIAGE_INTERVAL", "60"))


def main() -> None:
    print(f"[worker] triage every {INTERVAL}s", flush=True)
    while True:
        try:
            for r in run_all():
                if r.get("events"):
                    print(f"[worker] triage {r}", flush=True)
            # Analysis runs after triage, never instead of it. With no provider
            # configured this returns an error per incident and the rest of the
            # system carries on working.
            for a in analyse_pending():
                print(f"[worker] analysis {a}", flush=True)

            # Seal whatever the audit log has recorded since last pass, and
            # write it somewhere the database cannot reach. Last in the loop
            # so it captures this pass's own entries.
            sealed = seal_pending()
            if sealed.get("sealed"):
                print(f"[worker] audit {sealed}", flush=True)
        except Exception as exc:
            # A broken rule must not stop the loop. Ingest keeps working and
            # the next pass retries from the same cursor.
            print(f"[worker] error: {exc!r}", file=sys.stderr, flush=True)
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
