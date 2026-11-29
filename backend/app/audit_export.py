"""
Getting the audit log off the box it lives on.

THE PROBLEM
-----------
The audit log is hash-chained and the database refuses UPDATE and DELETE on
it, so altering an entry is detectable. It has never been durable. Root on
this control plane can DROP TABLE audit_log, or restore a backup from before
something inconvenient happened — and afterwards the chain verifies perfectly,
because a shorter honest chain is internally consistent and looks exactly like
a complete one.

Since P6 that log records who approved what ran as root on a production
server, which is precisely the record somebody would want gone.

WHAT A SEAL IS
--------------
A periodic commitment: the range of entries covered, a hash of the segment,
and the chain head at that point. Seals chain to each other too, so one
cannot be lifted out of the middle.

The segment — the entries themselves — is written to three places, none of
which is the database:

  1. a file on a volume separate from the database's
  2. the process log, one line per seal, which any log shipper can forward
  3. optionally an HTTP endpoint you control

WHAT THIS IS WORTH, HONESTLY
----------------------------
Restoring an old database becomes detectable: the seals commit to a later
head than the restored data can produce. Truncating or removing entries
becomes detectable the same way, and the exported segments still hold the
entries. That is a real improvement over "provably altered".

It is still not "cannot be destroyed". An attacker with root and time can
delete the database, the segments, and the exporter. What shipping each seal
off the box buys is that they must then also reach wherever it went — and if
that is another machine, they have to compromise that too. Each layer is
cheap; none of them is absolute. Anyone who tells you otherwise about a log
stored on the machine being audited is selling something.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone

from .config import settings
from .db import conn, one, query

# Where segments land. A separate Docker volume from the database, so losing
# or rolling back the database does not take the exported record with it.
EXPORT_DIR = os.environ.get("SIAGA_AUDIT_EXPORT_DIR", "/var/lib/siaga/audit")

# Seal at least this many entries at a time, unless forced. Sealing every
# single entry would produce a file per login.
MIN_SEAL_ENTRIES = int(os.environ.get("SIAGA_AUDIT_SEAL_MIN", "1"))

# Optional: POST each seal somewhere the control plane does not control.
SHIP_URL = os.environ.get("SIAGA_AUDIT_SHIP_URL", "").strip()
SHIP_TIMEOUT = 10.0


def _audit_key() -> bytes:
    """
    Signing key for seals.

    SIAGA_AUDIT_KEY if set, otherwise the main secret. A separate key is worth
    setting: it lets the verifier live somewhere that does not hold the key
    that decrypts agent credentials and provider API keys, so checking the
    audit trail does not require handing someone the keys to the fleet.
    """
    raw = os.environ.get("SIAGA_AUDIT_KEY", "").strip()
    if raw:
        try:
            return bytes.fromhex(raw)
        except ValueError:
            return raw.encode()
    return settings().secret_key


def canonical_entry(row: dict) -> str:
    """
    Exactly the form the chain hashes, so an exported segment can be verified
    without this code — a verifier only needs the format, not the program.
    """
    return json.dumps(
        {
            "id": row["id"],
            "occurred_at": row["occurred_at"].isoformat()
            if hasattr(row["occurred_at"], "isoformat") else str(row["occurred_at"]),
            "actor_type": row["actor_type"],
            "actor_id": str(row["actor_id"]) if row["actor_id"] else None,
            "action": row["action"],
            "target_type": row["target_type"],
            "target_id": row["target_id"],
            "detail": row["detail"],
            "ip": str(row["ip"]) if row["ip"] else None,
            "prev_hash": bytes(row["prev_hash"]).hex() if row["prev_hash"] else None,
            "entry_hash": bytes(row["entry_hash"]).hex(),
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def _ts(dt: datetime) -> str:
    """
    One spelling of a timestamp, used on both sides of the signature.

    This exists because of a bug worth remembering: the seal was signed over
    a timestamp generated in Python while the row stored the column's
    `DEFAULT now()` instead, so the verifier rebuilt the body from a value
    microseconds away from the one that was signed, and every seal failed to
    verify. A signature over a value that is not the value you persisted is
    not a signature over anything.

    Normalising to UTC matters for the same reason: psycopg returns
    `timestamptz` in the session's timezone, so an operator running the
    verifier with a different `TZ` would otherwise get a different string
    from the same instant.
    """
    return dt.astimezone(timezone.utc).isoformat()


def _segment_digest(rows: list[dict]) -> bytes:
    h = hashlib.sha256()
    for row in rows:
        h.update(canonical_entry(row).encode())
        h.update(b"\n")
    return h.digest()


def _seal_hash(prev_seal: bytes | None, body: dict) -> bytes:
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((prev_seal or b"") + canonical.encode()).digest()


# ---------------------------------------------------------------------------
# sealing
# ---------------------------------------------------------------------------


def seal_pending(force: bool = False) -> dict:
    """
    Seal every audit entry recorded since the last seal.

    Idempotent and resumable: it picks up from the last sealed id, so a
    crashed or restarted worker seals the gap on its next pass rather than
    losing it.
    """
    last = one("SELECT * FROM audit_seals ORDER BY to_id DESC LIMIT 1")
    since = last["to_id"] if last else 0

    rows = query(
        "SELECT id, occurred_at, actor_type, actor_id, action, target_type,"
        " target_id, detail, ip, prev_hash, entry_hash "
        "FROM audit_log WHERE id > %s ORDER BY id ASC LIMIT 5000",
        (since,),
    )
    if not rows:
        return {"sealed": 0, "since": since}
    if len(rows) < MIN_SEAL_ENTRIES and not force:
        return {"sealed": 0, "pending": len(rows), "since": since}

    # Generated here and stored explicitly below, never left to the column
    # default: the signature covers this exact instant.
    sealed_at = datetime.now(timezone.utc)
    body = {
        "from_id": rows[0]["id"],
        "to_id": rows[-1]["id"],
        "entry_count": len(rows),
        "segment_sha256": _segment_digest(rows).hex(),
        "head_hash": bytes(rows[-1]["entry_hash"]).hex(),
        "prev_seal_hash": bytes(last["seal_hash"]).hex() if last else None,
        "sealed_at": _ts(sealed_at),
    }
    seal_hash = _seal_hash(bytes(last["seal_hash"]) if last else None, body)
    signature = hmac.new(
        _audit_key(),
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode(),
        hashlib.sha256,
    ).digest()

    # The file is written BEFORE the database row. If the process dies between
    # the two, the next pass reseals the same range and overwrites an
    # identical file — harmless. The other order could leave a sealed range
    # with no exported copy, which is the failure this whole module exists to
    # prevent.
    path, export_error = _write_segment(body, seal_hash, signature, rows)

    with conn() as c:
        c.execute(
            "INSERT INTO audit_seals(from_id, to_id, entry_count, segment_sha256,"
            " head_hash, prev_seal_hash, seal_hash, signature, export_path,"
            " exported_at, sealed_at) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (
                body["from_id"], body["to_id"], body["entry_count"],
                bytes.fromhex(body["segment_sha256"]),
                bytes.fromhex(body["head_hash"]),
                bytes.fromhex(body["prev_seal_hash"]) if body["prev_seal_hash"] else None,
                seal_hash, signature, path,
                datetime.now(timezone.utc) if path else None,
                sealed_at,
            ),
        )

    # One line, on stdout, containing everything needed to detect tampering
    # later. Any log shipper can forward this; nothing here needs to
    # understand Siaga.
    print(
        "[audit-seal] " + json.dumps({
            **body,
            "seal_hash": seal_hash.hex(),
            "signature": signature.hex(),
        }),
        flush=True,
    )

    shipped = _ship(body, seal_hash, signature)

    return {
        "sealed": len(rows),
        "from_id": body["from_id"],
        "to_id": body["to_id"],
        "path": path,
        "export_error": export_error,
        "shipped": shipped,
    }


def _write_segment(body: dict, seal_hash: bytes, signature: bytes,
                   rows: list[dict]) -> tuple[str | None, str | None]:
    """JSON Lines: every entry, then the seal. Readable without this program."""
    try:
        os.makedirs(EXPORT_DIR, exist_ok=True)
        path = os.path.join(
            EXPORT_DIR, f"audit-{body['from_id']:012d}-{body['to_id']:012d}.jsonl"
        )
        tmp = path + ".tmp"
        with open(tmp, "w") as fh:
            for row in rows:
                fh.write(canonical_entry(row) + "\n")
            fh.write(json.dumps({
                "_seal": True, **body,
                "seal_hash": seal_hash.hex(), "signature": signature.hex(),
            }, sort_keys=True) + "\n")
        os.replace(tmp, path)
        os.chmod(path, 0o400)          # written once, never edited
        return path, None
    except OSError as exc:
        # Sealing still proceeds. A seal recorded with no file is worse than
        # no seal only if nobody notices, and the return value says so.
        return None, f"{type(exc).__name__}: {exc}"


def _ship(body: dict, seal_hash: bytes, signature: bytes) -> bool | None:
    """POST the seal somewhere this host does not control. Optional."""
    if not SHIP_URL:
        return None
    import httpx

    try:
        with httpx.Client(timeout=SHIP_TIMEOUT) as client:
            resp = client.post(SHIP_URL, json={
                **body, "seal_hash": seal_hash.hex(), "signature": signature.hex(),
            })
        ok = resp.status_code < 400
        with conn() as c:
            c.execute(
                "UPDATE audit_seals SET shipped_at = %s, ship_error = %s "
                "WHERE seal_hash = %s",
                (datetime.now(timezone.utc) if ok else None,
                 None if ok else f"HTTP {resp.status_code}", seal_hash),
            )
        return ok
    except Exception as exc:
        with conn() as c:
            c.execute(
                "UPDATE audit_seals SET ship_error = %s WHERE seal_hash = %s",
                (str(exc)[:300], seal_hash),
            )
        return False


# ---------------------------------------------------------------------------
# verification
# ---------------------------------------------------------------------------


def verify(deep: bool = False) -> dict:
    """
    Check the database against what was sealed.

    Four things can be wrong, and they fail differently:

      * an entry was altered          — the chain no longer verifies
      * entries were removed          — a seal's range is no longer present
      * the database was rolled back  — the head at a sealed id disagrees, or
                                        the latest seal is ahead of the log
      * a seal was forged or edited   — its signature or its chain to the
                                        previous seal does not verify

    `deep` re-reads the exported files and re-derives every segment digest.
    """
    from . import audit as audit_mod

    problems: list[dict] = []

    chain_ok, broken_at = audit_mod.verify_chain()
    if not chain_ok:
        problems.append({
            "kind": "chain_broken",
            "detail": f"the hash chain fails at audit_log id {broken_at}",
        })

    seals = query("SELECT * FROM audit_seals ORDER BY id ASC")
    if not seals:
        return {
            "ok": chain_ok,
            "seals": 0,
            "problems": problems,
            "note": "nothing has been sealed yet, so nothing can be verified "
                    "against an external copy",
        }

    prev_seal = None
    for seal in seals:
        body = {
            "from_id": seal["from_id"],
            "to_id": seal["to_id"],
            "entry_count": seal["entry_count"],
            "segment_sha256": bytes(seal["segment_sha256"]).hex(),
            "head_hash": bytes(seal["head_hash"]).hex(),
            "prev_seal_hash": bytes(seal["prev_seal_hash"]).hex()
            if seal["prev_seal_hash"] else None,
            "sealed_at": _ts(seal["sealed_at"]),
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()

        if not hmac.compare_digest(
            hmac.new(_audit_key(), canonical, hashlib.sha256).digest(),
            bytes(seal["signature"]),
        ):
            problems.append({"kind": "seal_signature",
                             "detail": f"seal {seal['id']} signature does not verify"})

        expected = _seal_hash(prev_seal, body)
        if expected != bytes(seal["seal_hash"]):
            problems.append({"kind": "seal_chain",
                             "detail": f"seal {seal['id']} does not chain to the one before it"})
        prev_seal = bytes(seal["seal_hash"])

        # Do the entries this seal committed to still exist, unchanged?
        rows = query(
            "SELECT id, occurred_at, actor_type, actor_id, action, target_type,"
            " target_id, detail, ip, prev_hash, entry_hash "
            "FROM audit_log WHERE id BETWEEN %s AND %s ORDER BY id ASC",
            (seal["from_id"], seal["to_id"]),
        )
        if len(rows) != seal["entry_count"]:
            problems.append({
                "kind": "entries_missing",
                "detail": (
                    f"seal {seal['id']} covers {seal['entry_count']} entries "
                    f"({seal['from_id']}-{seal['to_id']}) but the log holds "
                    f"{len(rows)}"
                ),
                "recoverable_from": seal["export_path"],
            })
        elif _segment_digest(rows) != bytes(seal["segment_sha256"]):
            problems.append({
                "kind": "entries_altered",
                "detail": f"the entries under seal {seal['id']} no longer hash to what was sealed",
                "recoverable_from": seal["export_path"],
            })
        elif bytes(rows[-1]["entry_hash"]) != bytes(seal["head_hash"]):
            problems.append({
                "kind": "head_mismatch",
                "detail": f"the chain head at id {seal['to_id']} differs from the sealed head",
            })

        if deep and seal["export_path"]:
            problems.extend(_verify_file(seal))

    # A database rolled back to before the latest seal.
    head = one("SELECT max(id) AS id FROM audit_log")
    latest = seals[-1]
    if (head["id"] or 0) < latest["to_id"]:
        problems.append({
            "kind": "log_truncated",
            "detail": (
                f"the latest seal covers up to id {latest['to_id']} but the log "
                f"ends at {head['id'] or 0}. The database is older than the "
                f"sealed record — a restore or a truncation."
            ),
            "recoverable_from": latest["export_path"],
        })

    return {
        "ok": not problems,
        "seals": len(seals),
        "sealed_through": latest["to_id"],
        "log_head": head["id"] or 0,
        "problems": problems,
    }


def _verify_file(seal: dict) -> list[dict]:
    path = seal["export_path"]
    try:
        with open(path) as fh:
            lines = [ln for ln in fh.read().splitlines() if ln.strip()]
    except OSError as exc:
        return [{"kind": "export_missing",
                 "detail": f"seal {seal['id']}: cannot read {path}: {exc.strerror}"}]

    if not lines:
        return [{"kind": "export_empty", "detail": f"seal {seal['id']}: {path} is empty"}]

    entries, trailer = lines[:-1], lines[-1]
    h = hashlib.sha256()
    for line in entries:
        h.update(line.encode())
        h.update(b"\n")
    if h.digest() != bytes(seal["segment_sha256"]):
        return [{"kind": "export_altered",
                 "detail": f"seal {seal['id']}: {path} no longer matches its sealed digest"}]
    try:
        if not json.loads(trailer).get("_seal"):
            raise ValueError
    except ValueError:
        return [{"kind": "export_malformed",
                 "detail": f"seal {seal['id']}: {path} has no seal trailer"}]
    return []
