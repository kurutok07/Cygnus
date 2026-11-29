#!/usr/bin/env python3
"""
Check the audit log against what was sealed off-box.

    docker-compose exec api python scripts/audit_verify.py
    docker-compose exec api python scripts/audit_verify.py --deep

Exit code 0 means everything the seals committed to is still present and
unaltered. Anything else is worth stopping to read.

Run it from cron and alert on a non-zero exit. A tamper-evident log nobody
checks is a log that is not tamper-evident, only tamper-annoying.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.audit_export import seal_pending, verify  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--deep", action="store_true",
                    help="also re-read the exported files and re-derive their digests")
    ap.add_argument("--seal-first", action="store_true",
                    help="seal anything outstanding before checking")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args()

    if args.seal_first:
        print(json.dumps(seal_pending(force=True)))

    result = verify(deep=args.deep)

    if args.json:
        print(json.dumps(result, indent=2, default=str))
        return 0 if result["ok"] else 1

    print(f"seals:          {result['seals']}")
    if result.get("sealed_through") is not None:
        print(f"sealed through: audit_log id {result['sealed_through']}")
        print(f"log head:       audit_log id {result['log_head']}")

    if result.get("note"):
        print(f"\n{result['note']}")

    if result["ok"]:
        print("\nOK — every sealed entry is still present and unaltered.")
        return 0

    print(f"\n{len(result['problems'])} PROBLEM(S):\n")
    for p in result["problems"]:
        print(f"  [{p['kind']}] {p['detail']}")
        if p.get("recoverable_from"):
            print(f"      the entries are still in: {p['recoverable_from']}")
    print(
        "\nIf the database was restored or truncated, the exported segments "
        "under the audit export directory hold the entries themselves. They "
        "are JSON Lines and need no special tooling to read."
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
