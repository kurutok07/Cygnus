"""
The merged fleet timeline.

Two things here are worth more than the rest.

The first is the tie test. A collection lands dozens of events sharing one
observed_at, so "order by time, page through it" is exactly the situation
where OFFSET repeats and skips rows at the page boundary and nobody notices,
because every page looks plausible on its own. Paging a run of identical
timestamps and checking that the pages reassemble into the whole set is the
only way that failure shows up.

The second is the field-placement test. The stream is a UNION ALL of seven
branches that must agree on column order; Postgres catches a count mismatch
but will happily union two text columns in the wrong order and return a
timeline where every detail is somebody else's title. So each kind is
fetched alone and checked against values only that branch could have
produced.
"""
from __future__ import annotations

import json
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone

import pytest

DB_URL = os.environ.get("CYGNUS_TEST_DATABASE_URL") or os.environ.get(
    "SIAGA_TEST_DATABASE_URL"
)

if DB_URL:
    os.environ["SIAGA_DATABASE_URL"] = DB_URL
    os.environ.setdefault("SIAGA_SECRET_KEY", secrets.token_hex(32))

pytestmark = pytest.mark.skipif(
    not DB_URL, reason="CYGNUS_TEST_DATABASE_URL not set"
)

TAG = secrets.token_hex(4)
IP = "198.51.100.44"

T0 = datetime(2026, 3, 1, 2, 0, tzinfo=timezone.utc)


class _WithClientIP:
    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http":
            scope = dict(scope, client=("192.0.2.10", 5000))
        await self.inner(scope, receive, send)


@pytest.fixture(scope="module")
def story():
    """
    One intrusion across two hosts, with the response recorded alongside it.

    Times are fixed and minutes apart so an ordering assertion names a
    specific row rather than hoping two now() calls differ.
    """
    import pyotp
    from fastapi.testclient import TestClient

    from app.crypto import encrypt, hash_password
    from app.db import conn
    from app.main import app

    a, b = str(uuid.uuid4()), str(uuid.uuid4())
    out: dict = {"a": a, "b": b}

    with conn() as c:
        for sid, name in ((a, f"tl-a-{TAG}"), (b, f"tl-b-{TAG}")):
            c.execute(
                "INSERT INTO servers(id, hostname, display_name, os_family,"
                " status, created_at) VALUES(%s,%s,%s,'debian','active',%s)",
                (sid, name, name, T0 - timedelta(days=10)),
            )
        coll = {}
        for sid in (a, b):
            coll[sid] = c.execute(
                "INSERT INTO collections(server_id, agent_run_id, collected_at,"
                " schema_version, payload_sha256, signature_ok, event_count)"
                " VALUES(%s,%s,%s,1,'\\x00',true,0) RETURNING id",
                (sid, str(uuid.uuid4()), T0),
            ).fetchone()["id"]

        def event(sid, etype, subject, payload, at, dedupe):
            row = c.execute(
                "INSERT INTO events(server_id, collection_id, event_type,"
                " observed_at, subject, dedupe_key, payload)"
                " VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING id",
                (sid, coll[sid], etype, at, subject,
                 f"{TAG}-{dedupe}", json.dumps(payload)),
            ).fetchone()
            return row["id"]

        # The address fails on A, then succeeds on B two minutes later. This
        # is the pair that was unreadable before: two servers, two tabs.
        e1 = event(a, "auth_failure", "sshd", {
            "event_type": "auth_failure", "service": "sshd",
            "username": "root", "source_ip": IP, "source_port": 1,
            "method": "password", "occurred_at": T0.isoformat(),
            "repeat_count": 9,
        }, T0, "fail-a")
        e2 = event(b, "auth_success", "sshd", {
            "event_type": "auth_success", "service": "sshd",
            "username": "deploy", "source_ip": IP, "source_port": 2,
            "method": "password",
            "occurred_at": (T0 + timedelta(minutes=2)).isoformat(),
        }, T0 + timedelta(minutes=2), "ok-b")

        # Five events sharing one timestamp to the microsecond, which is what
        # a single collection actually looks like.
        tie_at = T0 + timedelta(minutes=5)
        ties = [
            event(a, "file_created", f"/tmp/t{i}", {
                "event_type": "file_created", "path": f"/tmp/t{i}",
                "sha256": None, "size": 1, "mode": 33188, "uid": 0,
                "gid": 0, "mtime": tie_at.isoformat(),
                "watch_label": "tmp",
            }, tie_at, f"tie-{i}")
            for i in range(5)
        ]
        out["ties"] = ties
        out["tie_at"] = tie_at

        inc = c.execute(
            "INSERT INTO incidents(server_id, title, severity, triage_score,"
            " triage_reasons, opened_at, examined_at, closed_at, status,"
            " resolution_note)"
            " VALUES(%s,%s,'critical',90,'[]'::jsonb,%s,%s,%s,'resolved',%s)"
            " RETURNING id",
            (a, f"tl incident {TAG}",
             T0 + timedelta(minutes=10),
             T0 + timedelta(minutes=20),
             T0 + timedelta(minutes=40),
             "rebuilt the host"),
        ).fetchone()["id"]
        out["incident"] = str(inc)
        for eid in (e1, ties[0]):
            c.execute(
                "INSERT INTO incident_events(incident_id, event_id)"
                " VALUES(%s,%s)", (inc, eid))

        job = c.execute(
            "INSERT INTO action_jobs(server_id, incident_id, action_id, kind,"
            " status, proposed_by, nonce, expires_at, dispatched_at,"
            " completed_at, exit_code, rationale, params)"
            " VALUES(%s,%s,'kill_process','investigative','succeeded','user',"
            " %s, %s, %s, %s, 0, %s, '{}'::jsonb) RETURNING id",
            (a, inc, secrets.token_bytes(16), T0 + timedelta(hours=1),
             T0 + timedelta(minutes=25), T0 + timedelta(minutes=26),
             "kill the beacon"),
        ).fetchone()["id"]
        out["job"] = str(job)

        f = c.execute(
            "INSERT INTO incident_findings(incident_id, kind, title, detail,"
            " occurred_at, author_label, source)"
            " VALUES(%s,'action_taken',%s,%s,%s,'bintang','analyst')"
            " RETURNING id",
            (inc, "rotated the deploy key", "new key pushed to all hosts",
             T0 + timedelta(minutes=30)),
        ).fetchone()["id"]
        out["finding"] = str(f)

        # An event on B that no incident owns and no entity filter should
        # reach, so "the filter narrowed it" can be told from "there was
        # nothing else".
        event(b, "port_opened", "9001", {
            "event_type": "port_opened", "proto": "tcp",
            "local_address": "0.0.0.0", "local_port": 9001, "pid": 7,
            "comm": "nc", "exe_path": "/usr/bin/nc", "username": "root",
        }, T0 + timedelta(minutes=50), "port-b")

        # Extraction, as ingest does it.
        c.execute(
            "INSERT INTO event_entities"
            " (event_id, server_id, entity_type, value, role, observed_at)"
            " SELECT * FROM event_entity_rows(%s) ON CONFLICT DO NOTHING",
            ([e1, e2] + ties,),
        )

        email = f"tl-admin-{TAG}@example.com"
        secret = pyotp.random_base32()
        c.execute(
            "INSERT INTO users(email, password_hash, totp_secret_enc, role,"
            " totp_enabled, activated_at)"
            " VALUES(%s,%s,%s,'superadmin',true,now())"
            " ON CONFLICT (email) DO UPDATE SET"
            " password_hash=EXCLUDED.password_hash,"
            " totp_secret_enc=EXCLUDED.totp_secret_enc",
            (email, hash_password("a-very-long-password"), encrypt(secret)),
        )

    client = TestClient(_WithClientIP(app), base_url="https://testserver")
    r = client.post("/api/v1/auth/login", json={
        "email": email, "password": "a-very-long-password",
        "totp_code": pyotp.TOTP(secret).now(),
    })
    assert r.status_code == 200, r.text
    out["client"] = client
    return out


def _get(story, **params):
    # Wide enough to include the host enrolments ten days before T0, well
    # inside the 92-day cap.
    params.setdefault("since", (T0 - timedelta(days=30)).isoformat())
    params.setdefault("until", (T0 + timedelta(days=1)).isoformat())
    params.setdefault("server_id", [story["a"], story["b"]])
    r = story["client"].get("/api/v1/timeline", params=params)
    assert r.status_code == 200, r.text
    return r.json()


# ---------------------------------------------------------------------------
# one stream
# ---------------------------------------------------------------------------


def test_the_stream_is_one_ordered_sequence_across_servers(story):
    """
    The failed login on A and the successful one on B, two minutes apart and
    adjacent in one list. Before this they were in two tabs.
    """
    body = _get(story, kinds=["event"], event_type="auth_failure")
    first = body["entries"][0]
    assert first["hostname"] == f"tl-a-{TAG}"

    both = _get(story, kinds=["event"])
    auth = [e for e in both["entries"] if e["event_type"].startswith("auth_")]
    assert [e["hostname"] for e in auth] == [f"tl-b-{TAG}", f"tl-a-{TAG}"]
    assert auth[0]["at"] > auth[1]["at"]


def test_everything_that_happened_is_on_it(story):
    body = _get(story)
    kinds = {e["kind"] for e in body["entries"]}
    assert kinds == {
        "event", "incident_opened", "incident_examined", "incident_closed",
        "action_dispatched", "action_finished", "analyst_action",
        "server_enrolled",
    }


def test_it_is_sorted_newest_first(story):
    body = _get(story)
    ats = [e["at"] for e in body["entries"]]
    assert ats == sorted(ats, reverse=True)


# ---------------------------------------------------------------------------
# column order
# ---------------------------------------------------------------------------


def _only(story, kind):
    body = _get(story, kinds=[kind])
    rows = [e for e in body["entries"] if e["kind"] == kind]
    assert rows, f"no {kind} rows"
    return rows


def test_each_branch_puts_its_values_in_the_right_fields(story):
    """
    Seven branches, one column list. A swap between two text columns unions
    without complaint and produces a timeline whose every detail belongs to
    another row.
    """
    opened = [r for r in _only(story, "incident_opened")
              if r["incident_id"] == story["incident"]][0]
    assert opened["title"] == f"tl incident {TAG}"
    assert opened["severity"] == "critical"
    assert opened["subkind"] == "resolved"      # current status, not a moment
    assert opened["detail"] is None
    assert opened["hostname"] == f"tl-a-{TAG}"
    assert opened["event_type"] is None

    closed = [r for r in _only(story, "incident_closed")
              if r["incident_id"] == story["incident"]][0]
    assert closed["detail"] == "rebuilt the host"

    disp = [r for r in _only(story, "action_dispatched")
            if r["id"] == story["job"]][0]
    assert disp["title"] == "kill_process"
    assert disp["detail"] == "kill the beacon"
    assert disp["subkind"] == "investigative"
    assert disp["severity"] is None
    assert disp["incident_id"] == story["incident"]

    done = [r for r in _only(story, "action_finished")
            if r["id"] == story["job"]][0]
    assert done["detail"] == "exit 0"

    act = [r for r in _only(story, "analyst_action")
           if r["id"] == story["finding"]][0]
    assert act["title"] == "rotated the deploy key"
    assert act["detail"] == "new key pushed to all hosts — bintang"
    assert act["subkind"] == "action_taken"
    assert act["severity"] is None

    enrolled = [r for r in _only(story, "server_enrolled")
                if r["id"] == story["a"]][0]
    assert enrolled["title"] == f"tl-a-{TAG}"
    assert enrolled["severity"] is None

    ev = [r for r in _only(story, "event")
          if r["event_type"] == "port_opened"][0]
    assert ev["title"] == "9001"
    assert ev["payload"]["local_port"] == 9001
    assert ev["incident_id"] is None


def test_a_recorded_action_lands_between_the_events_it_sits_between(story):
    """
    The point of putting findings on the same stream. "The process came back"
    means one thing before the key rotation and another after it, and until
    now the two lived in different views with no shared ordering.
    """
    body = _get(story)
    seq = [(e["at"], e["kind"]) for e in body["entries"]]
    act = next(i for i, (_, k) in enumerate(seq) if k == "analyst_action")
    disp = next(i for i, (_, k) in enumerate(seq) if k == "action_dispatched")
    closed = next(i for i, (_, k) in enumerate(seq) if k == "incident_closed")
    # newest first: closed (40m) before the finding (30m) before dispatch (25m)
    assert closed < act < disp


# ---------------------------------------------------------------------------
# paging a run of identical timestamps
# ---------------------------------------------------------------------------


def test_paging_through_a_tie_neither_repeats_nor_skips(story):
    """
    Five events share one observed_at, which is what one collection looks
    like. With OFFSET this is where rows double up and go missing, and every
    page still looks right on its own.
    """
    seen: list[str] = []
    params = dict(kinds=["event"], event_type="file_created", limit=2)
    cursor = {}
    for _ in range(10):
        body = _get(story, **params, **cursor)
        ids = [e["id"] for e in body["entries"]]
        seen += ids
        if not body["next"]:
            break
        cursor = body["next"]
    else:
        pytest.fail("pagination did not terminate")

    mine = [i for i in seen if int(i) in story["ties"]]
    assert len(mine) == len(set(mine)), f"a row came back twice: {mine}"
    assert set(mine) == {str(i) for i in story["ties"]}, "a row was skipped"


def test_a_cursor_needs_all_three_parts(story):
    r = story["client"].get("/api/v1/timeline", params={
        "before_at": T0.isoformat()})
    assert r.status_code == 400
    assert "before_kind" in r.json()["detail"]


# ---------------------------------------------------------------------------
# the entity filter
# ---------------------------------------------------------------------------


def test_an_entity_filter_narrows_every_branch(story):
    """
    One address, the whole fleet, in order, with what was done about it.
    This is the request the phase exists to make possible.
    """
    body = _get(story, entity_type="ip", value=IP)
    events = [e for e in body["entries"] if e["kind"] == "event"]
    assert {e["event_type"] for e in events} == {"auth_failure", "auth_success"}
    assert {e["hostname"] for e in events} == {f"tl-a-{TAG}", f"tl-b-{TAG}"}

    # The incident, the job and the recorded action come along, because the
    # incident contains an event carrying the address.
    assert {e["kind"] for e in body["entries"]} >= {
        "incident_opened", "action_dispatched", "analyst_action"}

    # And the port_opened on B, which nothing links to the address, does not.
    assert "port_opened" not in {e["event_type"] for e in events}


def test_an_entity_filter_drops_host_enrolments(story):
    """
    A host joining the fleet is not part of any value's story, and an
    unrelated row in the middle of a narrow answer is worse than a missing
    one.
    """
    body = _get(story, entity_type="ip", value=IP)
    assert "server_enrolled" not in {e["kind"] for e in body["entries"]}


def test_the_role_travels_with_an_entity_filtered_event(story):
    """
    Which field the value appeared in is the difference between "ran it" and
    "wrote it", and it is free here because the filter already went through
    event_entities.
    """
    body = _get(story, entity_type="ip", value=IP, kinds=["event"])
    assert {e["detail"] for e in body["entries"]} == {"source_ip"}


def test_an_entity_filter_defaults_to_the_whole_history(story):
    """
    Without a window the stream is the last day. With a value it is all of
    time, because the point of asking about a value is its history and the
    entity index bounds the scan instead of the clock.
    """
    r = story["client"].get("/api/v1/timeline", params={
        "entity_type": "ip", "value": IP})
    assert r.status_code == 200, r.text
    assert r.json()["window"]["since"] is None

    r = story["client"].get("/api/v1/timeline")
    assert r.status_code == 200, r.text
    assert r.json()["window"]["since"] is not None


def test_entity_type_and_value_are_required_together(story):
    for params in ({"entity_type": "ip"}, {"value": IP}):
        r = story["client"].get("/api/v1/timeline", params=params)
        assert r.status_code == 400, params


# ---------------------------------------------------------------------------
# windows and input
# ---------------------------------------------------------------------------


def test_a_window_longer_than_the_cap_is_refused(story):
    r = story["client"].get("/api/v1/timeline", params={
        "since": "2020-01-01T00:00:00Z", "until": "2026-01-01T00:00:00Z"})
    assert r.status_code == 400
    assert "longer than" in r.json()["detail"]


def test_an_inverted_window_is_refused(story):
    r = story["client"].get("/api/v1/timeline", params={
        "since": T0.isoformat(),
        "until": (T0 - timedelta(hours=1)).isoformat()})
    assert r.status_code == 400


def test_a_naive_timestamp_is_read_as_utc(story):
    """
    A naive timestamp compared against timestamptz silently means "in the
    database's timezone", which is how a timeline ends up hours out with
    nothing looking broken.
    """
    naive = _get(story, since="2026-02-28T00:00:00", until="2026-03-02T00:00:00")
    aware = _get(story, since="2026-02-28T00:00:00+00:00",
                 until="2026-03-02T00:00:00+00:00")
    assert [e["id"] for e in naive["entries"]] == [
        e["id"] for e in aware["entries"]]


def test_an_unknown_kind_is_refused_rather_than_ignored(story):
    r = story["client"].get("/api/v1/timeline", params={"kinds": ["explosion"]})
    assert r.status_code == 400
    assert "explosion" in r.json()["detail"]


def test_a_bad_timestamp_is_refused(story):
    r = story["client"].get("/api/v1/timeline", params={"since": "last tuesday"})
    assert r.status_code == 400


# ---------------------------------------------------------------------------
# scoping
# ---------------------------------------------------------------------------


def test_the_stream_only_carries_visible_servers(story, monkeypatch):
    monkeypatch.setattr(
        "app.api.timeline.visible_servers",
        lambda user, resource, verb="read": [story["a"]],
    )
    body = _get(story, server_id=[story["a"], story["b"]])
    assert {e["hostname"] for e in body["entries"]} == {f"tl-a-{TAG}"}


def test_asking_for_a_server_you_cannot_see_is_a_404(story, monkeypatch):
    monkeypatch.setattr(
        "app.api.timeline.visible_servers",
        lambda user, resource, verb="read": [story["a"]],
    )
    r = story["client"].get("/api/v1/timeline", params={
        "server_id": [story["b"]]})
    assert r.status_code == 404
