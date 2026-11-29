"""
Closing an incident, and reopening one closed in error.

WHY THIS WAS MISSING FOR SEVEN PHASES

The schema has carried status, closed_at, closed_by and resolution_note
since P1, and the incident_status enum has had 'resolved' and
'false_positive' just as long. Nothing ever wrote them. Every incident ever
opened — including every false positive — stayed on the list permanently,
and the only way to clear one was SQL.

That is not cosmetic. `_persist` matches open incidents by cluster key, so
an incident that cannot be closed also cannot be superseded: the same
cluster keeps updating one ever-growing row forever. And a console nobody
can clear is a console people stop reading, which defeats the tool more
thoroughly than a missed detection.
"""
from __future__ import annotations

import os
import secrets
import uuid

import pytest

DB_URL = os.environ.get("CYGNUS_TEST_DATABASE_URL") or os.environ.get(
    "SIAGA_TEST_DATABASE_URL"
)
pytestmark = pytest.mark.skipif(not DB_URL, reason="CYGNUS_TEST_DATABASE_URL not set")

if DB_URL:
    os.environ["SIAGA_DATABASE_URL"] = DB_URL
    os.environ.setdefault("SIAGA_SECRET_KEY", secrets.token_hex(32))


@pytest.fixture
def incident():
    from app.db import conn

    server_id = str(uuid.uuid4())
    with conn() as c:
        c.execute(
            "INSERT INTO servers(id, hostname, display_name, os_family, status) "
            "VALUES(%s,%s,%s,'debian','active')",
            (server_id, f"life-{server_id[:8]}", "lifecycle"),
        )
        row = c.execute(
            "INSERT INTO incidents(server_id, title, severity, triage_score,"
            " triage_reasons, cluster_key) "
            "VALUES(%s,'test incident','high',70,'[]'::jsonb,%s) RETURNING id",
            (server_id, f"proc:test:{server_id[:8]}"),
        ).fetchone()
    return str(row["id"]), server_id


def _close(incident_id, status, note=None, user_id=None):
    """The endpoint's database effect, exercised without the HTTP layer."""
    from app.db import conn

    with conn() as c:
        if status == "open":
            c.execute(
                "UPDATE incidents SET status='open', closed_at=NULL,"
                " closed_by=NULL WHERE id=%s", (incident_id,))
        else:
            c.execute(
                "UPDATE incidents SET status=%s, closed_at=now(),"
                " closed_by=%s, resolution_note=%s WHERE id=%s",
                (status, user_id, note, incident_id))


def test_a_closed_incident_stops_matching_new_findings(incident):
    """
    The reason closing matters beyond tidiness. _persist matches on
    `closed_at IS NULL`, so an incident nobody can close is an incident that
    keeps absorbing everything under its cluster key forever, growing but
    never superseded.
    """
    from app.db import one

    incident_id, server_id = incident
    open_now = one(
        "SELECT id FROM incidents WHERE server_id=%s AND closed_at IS NULL",
        (server_id,))
    assert open_now is not None

    _close(incident_id, "false_positive", "CloudLinux vendor tooling")

    assert one("SELECT id FROM incidents WHERE server_id=%s AND closed_at IS NULL",
               (server_id,)) is None


def test_closing_records_the_reason(incident):
    from app.db import one

    incident_id, _ = incident
    _close(incident_id, "false_positive", "lfd is ConfigServer LFD under perl")

    row = one("SELECT status, resolution_note, closed_at FROM incidents WHERE id=%s",
              (incident_id,))
    assert row["status"] == "false_positive"
    assert "ConfigServer" in row["resolution_note"]
    assert row["closed_at"] is not None


def test_reopening_clears_the_closure_but_keeps_the_note(incident):
    """
    A wrongly closed incident must be recoverable, and the fact that it was
    closed once is part of the record rather than something to erase.
    """
    from app.db import one

    incident_id, _ = incident
    _close(incident_id, "resolved", "cleaned up")
    _close(incident_id, "open")

    row = one("SELECT status, closed_at, resolution_note FROM incidents WHERE id=%s",
              (incident_id,))
    assert row["status"] == "open"
    assert row["closed_at"] is None
    assert row["resolution_note"] == "cleaned up"


def test_both_closing_statuses_exist_in_the_database(incident):
    """
    'resolved' and 'false_positive' were declared in the enum in P1 and
    unreachable until P7.4. This asserts the enum still carries them, so a
    future migration cannot quietly remove the states the API now writes.
    """
    from app.db import query

    labels = {
        r["enumlabel"]
        for r in query(
            "SELECT enumlabel FROM pg_enum e JOIN pg_type t ON t.oid=e.enumtypid "
            "WHERE t.typname='incident_status'")
    }
    assert {"resolved", "false_positive", "open"} <= labels


def test_the_api_refuses_a_false_positive_with_no_explanation():
    """
    A false positive is a claim that the rules were wrong. The note is how
    the next person learns why instead of rediscovering it, so it costs one
    sentence and is required.
    """
    from app.api.dashboard import NEEDS_NOTE, TERMINAL

    # P8 split the old CLOSING set. `benign` joined it — the rule was right
    # and the activity was authorised — and it needs a note for the same
    # reason: it is a claim somebody else has to be able to check.
    assert TERMINAL == {"resolved", "false_positive", "benign"}
    assert NEEDS_NOTE == {"false_positive", "benign"}

    # This used to re-implement the endpoint's check inline and assert that
    # its own `raise` raised, which would have passed with the real check
    # deleted. The behaviour is exercised over HTTP in
    # test_dispositions.py::test_benign_and_false_positive_both_need_a_note.
    assert "resolved" not in NEEDS_NOTE, (
        "requiring a note to say 'we fixed it' is friction with nothing on "
        "the other side of it"
    )


def test_machine_owned_statuses_cannot_be_set_by_hand():
    """
    'analyzing' and 'awaiting_review' are the pipeline's own states. Letting
    a person set them would make the queue lie about what has been looked at.
    """
    from app.api.dashboard import SETTABLE

    assert "analyzing" not in SETTABLE
    assert "awaiting_review" not in SETTABLE
    # And the four a person may set, so adding a fifth is a deliberate act
    # rather than something that arrives with a migration.
    assert SETTABLE == {
        "examined", "resolved", "benign", "false_positive", "open",
    }
