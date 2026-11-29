"""
Every event type the schemas accept must exist in the database.

THE BUG THIS EXISTS TO PREVENT

`event_type` is a Postgres enum as well as a Python one. Adding a new event
type to schemas/events.py without a migration produces the worst-shaped
failure in the system: Pydantic validates the collection, ingest returns 200,
and the INSERT fails — so the agent believes it reported, the control plane
believes it received nothing, and the event is gone.

Adding `process_exec` in P7 would have done exactly that. Checking it by
hand would have caught it once; this catches it every time, including for
whoever adds the next one.

It also caught `endpoint_changed`, declared in the schemas since P1 and never
present in the database enum. Nothing emits it yet, so it had never fired —
it was waiting for the day somebody implemented endpoint rotation.
"""
from __future__ import annotations

import os
import secrets

import pytest

from app.schemas.events import EventType

DB_URL = os.environ.get("CYGNUS_TEST_DATABASE_URL") or os.environ.get(
    "SIAGA_TEST_DATABASE_URL"
)
pytestmark = pytest.mark.skipif(not DB_URL, reason="CYGNUS_TEST_DATABASE_URL not set")

if DB_URL:
    os.environ["SIAGA_DATABASE_URL"] = DB_URL
    os.environ.setdefault("SIAGA_SECRET_KEY", secrets.token_hex(32))


def _pg_enum(name: str) -> set[str]:
    from app.db import query

    rows = query(
        "SELECT enumlabel FROM pg_enum e JOIN pg_type t ON t.oid = e.enumtypid "
        "WHERE t.typname = %s",
        (name,),
    )
    return {r["enumlabel"] for r in rows}


def test_every_schema_event_type_exists_in_the_database():
    missing = {e.value for e in EventType} - _pg_enum("event_type")
    assert not missing, (
        f"these event types validate but cannot be stored: {sorted(missing)}. "
        f"Add them with ALTER TYPE event_type ADD VALUE in a migration — "
        f"ingest will return 200 and then lose the event."
    )


def test_a_process_exec_event_can_actually_be_stored():
    """
    The enum check above is the general guard; this is the specific one, and
    it inserts a real row rather than trusting the catalogue.
    """
    import json
    import uuid

    from app.db import conn, one

    server_id = str(uuid.uuid4())
    with conn() as c:
        c.execute(
            "INSERT INTO servers(id, hostname, display_name, os_family, status) "
            "VALUES(%s,%s,%s,'debian','active')",
            (server_id, f"exec-{server_id[:8]}", "exec contract"),
        )
        collection_id = c.execute(
            "INSERT INTO collections(server_id, agent_run_id, collected_at,"
            " agent_version, schema_version, payload_sha256, signature_ok,"
            " event_count, health) "
            "VALUES(%s,%s,now(),'0.3.0',1,%s,true,1,%s) RETURNING id",
            (server_id, str(uuid.uuid4()), b"\x00" * 32,
             json.dumps({"collection_duration_ms": 1, "state_db_bytes": 0,
                         "queued_collections": 0, "uptime_seconds": 1,
                         "exec_monitor": "auditd"})),
        ).fetchone()["id"]
        c.execute(
            "INSERT INTO events(server_id, collection_id, event_type, observed_at,"
            " subject, dedupe_key, payload) "
            "VALUES(%s,%s,'process_exec',now(),'kworker',%s,%s)",
            (server_id, collection_id, b"\x01" * 32,
             json.dumps({"event_type": "process_exec", "comm": "kworker",
                         "argv": "/tmp/.x/kworker", "uid": 0, "username": "root"})),
        )

    stored = one(
        "SELECT event_type::text AS t FROM events WHERE server_id = %s", (server_id,)
    )
    assert stored["t"] == "process_exec"


def test_agent_health_is_kept_and_not_discarded():
    """
    truncated_by_stage was added in P2 so an operator could see which
    collector hit its ceiling, and ingest threw the whole health block away
    on arrival for four phases. The field existed, was populated, and could
    not be read by anyone.
    """
    from app.db import one

    row = one(
        "SELECT health FROM collections WHERE health IS NOT NULL "
        "ORDER BY received_at DESC LIMIT 1"
    )
    assert row is not None, "no collection has stored health"
    assert "exec_monitor" in row["health"]


def test_every_reference_to_servers_permits_deletion():
    """
    A server could not be deleted on any deployment from P1 until 013.

    Every foreign key pointing at servers(id) carries ON DELETE CASCADE
    except enrollment_tokens.used_by_server_id, which carried no clause at
    all — meaning RESTRICT. Every server is enrolled with a token, so every
    server everywhere was undeletable, and decommissioning a host or
    clearing a duplicate left by a double enrolment failed with a foreign
    key error.

    This asserts the general property rather than the one instance, so the
    next table referencing servers cannot reintroduce it.
    """
    from app.db import query

    bad = [
        r for r in query(
            "SELECT c.conname, c.confdeltype, t.relname AS child "
            "FROM pg_constraint c "
            "JOIN pg_class t ON t.oid = c.conrelid "
            "JOIN pg_class p ON p.oid = c.confrelid "
            "WHERE c.contype = 'f' AND p.relname = 'servers'"
        )
        # 'a' is NO ACTION, 'r' is RESTRICT. Either blocks deletion.
        if r["confdeltype"] in ("a", "r")
    ]
    assert not bad, (
        "these foreign keys block deleting a server: "
        + ", ".join(f"{r['child']}.{r['conname']}" for r in bad)
    )


def test_removing_a_server_keeps_the_record_of_its_enrolment():
    """
    SET NULL rather than CASCADE, deliberately. The token row records who
    enrolled what and when; that outlives the host, and cascading would
    erase the enrolment history along with the server — the opposite of
    what an audit trail is for.
    """
    import hashlib
    import uuid

    from app.db import conn, one

    sid = str(uuid.uuid4())
    # Unique per run: token_hash is UNIQUE, so a fixed value makes the test
    # pass once and fail forever after.
    token_hash = hashlib.sha256(sid.encode()).digest()
    with conn() as c:
        c.execute(
            "INSERT INTO servers(id, hostname, display_name, os_family, status) "
            "VALUES(%s,%s,'x','debian','active')", (sid, f"del-{sid[:8]}"))
        c.execute(
            "INSERT INTO enrollment_tokens(token_hash, expires_at, used_at,"
            " used_by_server_id) VALUES(%s, now() + interval '1 hour', now(), %s)",
            (token_hash, sid))
        c.execute("DELETE FROM servers WHERE id = %s", (sid,))

    row = one(
        "SELECT used_by_server_id, used_at FROM enrollment_tokens "
        "WHERE token_hash = %s", (token_hash,))
    assert row is not None, "the enrolment record must survive the server"
    assert row["used_by_server_id"] is None
    assert row["used_at"] is not None
