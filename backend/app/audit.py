"""
Append-only, hash-chained audit log.

Every entry commits to the one before it, so removing or altering a row breaks
the chain and `verify_chain` reports where. The database also refuses UPDATE
and DELETE on this table (see migration 001), which is the real enforcement.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from .db import conn


def _entry_hash(prev: bytes | None, payload: dict[str, Any]) -> bytes:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256((prev or b"") + canonical.encode()).digest()


def record(
    actor_type: str,
    action: str,
    *,
    actor_id: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    detail: dict | None = None,
    ip: str | None = None,
) -> None:
    payload = {
        "actor_type": actor_type,
        "actor_id": actor_id,
        "action": action,
        "target_type": target_type,
        "target_id": target_id,
        "detail": detail or {},
        "ip": ip,
    }
    with conn() as c:
        row = c.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev = row["entry_hash"] if row else None
        c.execute(
            "INSERT INTO audit_log(actor_type,actor_id,action,target_type,target_id,"
            "detail,ip,prev_hash,entry_hash) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (
                actor_type, actor_id, action, target_type, target_id,
                json.dumps(payload["detail"]), ip, prev, _entry_hash(prev, payload),
            ),
        )


def verify_chain() -> tuple[bool, int | None]:
    """Returns (ok, first_broken_id). Run it from a cron and alert on failure."""
    with conn() as c:
        prev = None
        for row in c.execute(
            "SELECT id,actor_type,actor_id,action,target_type,target_id,detail,ip,"
            "prev_hash,entry_hash FROM audit_log ORDER BY id ASC"
        ):
            payload = {
                "actor_type": row["actor_type"], "actor_id": str(row["actor_id"]) if row["actor_id"] else None,
                "action": row["action"], "target_type": row["target_type"],
                "target_id": row["target_id"], "detail": row["detail"], "ip": row["ip"],
            }
            if row["prev_hash"] != prev or _entry_hash(prev, payload) != bytes(row["entry_hash"]):
                return False, row["id"]
            prev = bytes(row["entry_hash"])
    return True, None
