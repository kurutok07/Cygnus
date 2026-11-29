"""
Can we actually detect the log being destroyed?

The audit log has been tamper-evident since migration 001 and was never
durable. Root on the control plane could DROP TABLE, or restore a backup from
before something inconvenient happened, and the chain would verify perfectly
afterwards — because a shorter honest chain is internally consistent and looks
exactly like a complete one.

Since P6 that log records who approved what ran as root on production, so
these tests do the four things an attacker would actually do and check that
each one is caught.

They need a database: the triggers and the chain are the subject, not an
implementation detail.
"""
from __future__ import annotations

import json
import os
import secrets
import tempfile

import pytest

DB_URL = os.environ.get("CYGNUS_TEST_DATABASE_URL") or os.environ.get(
    "SIAGA_TEST_DATABASE_URL"
)
pytestmark = pytest.mark.skipif(not DB_URL, reason="CYGNUS_TEST_DATABASE_URL not set")

if DB_URL:
    os.environ["SIAGA_DATABASE_URL"] = DB_URL
    os.environ.setdefault("SIAGA_SECRET_KEY", secrets.token_hex(32))
    os.environ.setdefault("SIAGA_AUDIT_EXPORT_DIR",
                          tempfile.mkdtemp(prefix="siaga-audit-"))


@pytest.fixture
def clean():
    """A log with a handful of entries, sealed."""
    from app import audit
    from app.audit_export import seal_pending
    from app.db import conn

    with conn() as c:
        # Both tables refuse UPDATE and DELETE by trigger, so a test that
        # wants a clean slate has to go around them the way an attacker would.
        # That the fixture cannot do its own setup without disabling two
        # triggers is the protection working.
        c.execute("ALTER TABLE audit_log   DISABLE TRIGGER audit_log_no_update")
        c.execute("ALTER TABLE audit_seals DISABLE TRIGGER audit_seals_no_rewrite")
        c.execute("DELETE FROM audit_seals")
        c.execute("DELETE FROM audit_log")
        c.execute("ALTER TABLE audit_seals ENABLE TRIGGER audit_seals_no_rewrite")
        c.execute("ALTER TABLE audit_log   ENABLE TRIGGER audit_log_no_update")

    for n in range(5):
        audit.record("user", f"test.event.{n}", detail={"n": n})
    return seal_pending(force=True)


def _disable_audit_trigger(c):
    c.execute("ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update")


def _enable_audit_trigger(c):
    c.execute("ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_update")


# ---------------------------------------------------------------------------
# the happy path
# ---------------------------------------------------------------------------


def test_sealing_records_the_range_and_writes_it_outside_the_database(clean):
    from app.audit_export import verify

    assert clean["sealed"] == 5
    assert clean["path"] and os.path.isfile(clean["path"])

    # The exported file is JSON Lines and needs no special tooling.
    with open(clean["path"]) as fh:
        lines = [json.loads(ln) for ln in fh if ln.strip()]
    assert len(lines) == 6, "five entries and a seal trailer"
    assert lines[-1]["_seal"] is True
    assert lines[0]["action"] == "test.event.0"

    assert verify()["ok"] is True


def test_sealing_is_resumable_and_does_not_re_seal(clean):
    from app import audit
    from app.audit_export import seal_pending

    again = seal_pending(force=True)
    assert again["sealed"] == 0, "nothing new to seal"

    audit.record("user", "test.event.later", detail={})
    more = seal_pending(force=True)
    assert more["sealed"] == 1
    assert more["from_id"] == clean["to_id"] + 1


def test_the_exported_file_is_written_read_only(clean):
    assert oct(os.stat(clean["path"]).st_mode)[-3:] == "400"


# ---------------------------------------------------------------------------
# the four ways the record gets destroyed
# ---------------------------------------------------------------------------


def test_deleting_entries_is_detected(clean):
    """The trigger refuses DELETE. An attacker with the database disables it."""
    from app.audit_export import verify
    from app.db import conn

    with conn() as c:
        _disable_audit_trigger(c)
        c.execute("DELETE FROM audit_log WHERE id = (SELECT min(id) FROM audit_log)")
        _enable_audit_trigger(c)

    result = verify()
    assert result["ok"] is False
    kinds = {p["kind"] for p in result["problems"]}
    assert "entries_missing" in kinds
    # And the answer to "what did it say" is on disk.
    missing = next(p for p in result["problems"] if p["kind"] == "entries_missing")
    assert missing["recoverable_from"] and os.path.isfile(missing["recoverable_from"])


def test_altering_an_entry_is_detected(clean):
    from app.audit_export import verify
    from app.db import conn

    with conn() as c:
        _disable_audit_trigger(c)
        c.execute(
            "UPDATE audit_log SET action = 'something.innocent' "
            "WHERE id = (SELECT min(id) FROM audit_log)"
        )
        _enable_audit_trigger(c)

    result = verify()
    assert result["ok"] is False
    kinds = {p["kind"] for p in result["problems"]}
    # The chain catches it, and so does the seal digest. Either is enough;
    # both firing means two independent checks agree.
    assert kinds & {"chain_broken", "entries_altered"}


def test_a_restored_or_truncated_database_is_detected(clean):
    """
    The case the hash chain alone cannot catch, and the reason this module
    exists. Roll the log back to before the seal: the remaining chain verifies
    perfectly, because it is honest — just shorter.
    """
    from app import audit as audit_mod
    from app.audit_export import verify
    from app.db import conn

    with conn() as c:
        _disable_audit_trigger(c)
        c.execute("DELETE FROM audit_log WHERE id > (SELECT min(id) FROM audit_log)")
        _enable_audit_trigger(c)

    # The chain itself is perfectly happy. That is the whole problem.
    assert audit_mod.verify_chain()[0] is True

    result = verify()
    assert result["ok"] is False
    kinds = {p["kind"] for p in result["problems"]}

    # Both signals must fire, and the test insists on both deliberately.
    # An earlier version of this assertion accepted either one, and a
    # mutation test showed that deleting the rollback check entirely still
    # passed — because removing entries trips `entries_missing` anyway. An
    # assertion that cannot fail when the code it covers is deleted is not
    # testing that code.
    assert "entries_missing" in kinds, "the sealed range is no longer present"
    assert "log_truncated" in kinds, "the log ends before the latest seal"

    # The diagnosis is the point of the second check: `entries_missing` says
    # rows are gone, `log_truncated` says the database as a whole is older
    # than the sealed record, which is what distinguishes a restore from a
    # targeted deletion. An operator reads this line at 3am.
    rollback = next(p for p in result["problems"] if p["kind"] == "log_truncated")
    assert "older than the sealed record" in rollback["detail"]
    assert rollback["recoverable_from"]

    assert result["sealed_through"] > result["log_head"]


def test_a_forged_seal_is_detected(clean):
    """
    An attacker who removes entries and writes a matching seal. The seal is
    signed, and seals chain to each other, so a fabricated one fails both.
    """
    from app.audit_export import verify
    from app.db import conn

    with conn() as c:
        c.execute("ALTER TABLE audit_seals DISABLE TRIGGER audit_seals_no_rewrite")
        c.execute(
            "UPDATE audit_seals SET entry_count = 1, "
            " segment_sha256 = %s WHERE id = (SELECT max(id) FROM audit_seals)",
            (b"\x00" * 32,),
        )
        c.execute("ALTER TABLE audit_seals ENABLE TRIGGER audit_seals_no_rewrite")

    result = verify()
    assert result["ok"] is False
    assert "seal_signature" in {p["kind"] for p in result["problems"]}


def test_seals_cannot_be_rewritten_through_the_normal_path(clean):
    """The trigger, doing its job when nobody has disabled it."""
    import psycopg
    from app.db import conn

    with pytest.raises(psycopg.errors.RaiseException):
        with conn() as c:
            c.execute("UPDATE audit_seals SET entry_count = 999")

    with pytest.raises(psycopg.errors.RaiseException):
        with conn() as c:
            c.execute("DELETE FROM audit_seals")


def test_shipping_bookkeeping_may_still_be_updated(clean):
    """
    Delivery happens after the seal is computed and may be retried, so those
    columns are the one exception — and only those.
    """
    from app.db import conn, one

    with conn() as c:
        c.execute("UPDATE audit_seals SET ship_error = 'connection refused' "
                  "WHERE id = (SELECT max(id) FROM audit_seals)")
    assert one("SELECT ship_error FROM audit_seals ORDER BY id DESC LIMIT 1"
               )["ship_error"] == "connection refused"


# ---------------------------------------------------------------------------
# recovery
# ---------------------------------------------------------------------------


def test_the_exported_segment_still_holds_the_destroyed_entries(clean):
    """
    The point of all of it: after the database has been emptied, the record of
    what happened is still readable, in a plain format, from a file the
    database never touched.
    """
    from app.db import conn

    path = clean["path"]

    with conn() as c:
        _disable_audit_trigger(c)
        c.execute("DELETE FROM audit_log")
        _enable_audit_trigger(c)

    with open(path) as fh:
        entries = [json.loads(ln) for ln in fh if ln.strip()]
    actions = [e.get("action") for e in entries if not e.get("_seal")]

    assert actions == [f"test.event.{n}" for n in range(5)]
    assert all(e.get("entry_hash") for e in entries if not e.get("_seal"))


def test_deep_verification_detects_an_edited_export(clean):
    """
    The exported file is the recovery copy. If someone edits it, the seal's
    digest no longer matches and the file can no longer be trusted either.
    """
    from app.audit_export import verify

    path = clean["path"]
    os.chmod(path, 0o600)
    with open(path) as fh:
        lines = fh.read().splitlines()
    lines[0] = lines[0].replace("test.event.0", "test.event.X")
    with open(path, "w") as fh:
        fh.write("\n".join(lines) + "\n")

    result = verify(deep=True)
    assert result["ok"] is False
    assert "export_altered" in {p["kind"] for p in result["problems"]}


def test_a_missing_export_file_is_reported(clean):
    from app.audit_export import verify

    os.chmod(clean["path"], 0o600)
    os.unlink(clean["path"])

    result = verify(deep=True)
    assert result["ok"] is False
    assert "export_missing" in {p["kind"] for p in result["problems"]}
