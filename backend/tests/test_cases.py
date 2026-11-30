"""
Cases: one investigation over many hosts.

The tests worth reading here are the ones about what a case can see before
anybody has filed an incident for it. A pinned value that has never appeared
is a watch item; a pinned value appearing on a host that is not in the case
yet is the next host to look at, and it shows up on the case's timeline with
no incident attached to it. That is the whole reason case_entities is not a
foreign key into event_entities.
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
T0 = datetime(2026, 4, 1, 3, 0, tzinfo=timezone.utc)

# A hash nobody has seen, and one that is sitting on a third host.
UNSEEN = secrets.token_hex(32)
LOOSE = secrets.token_hex(32)


class _WithClientIP:
    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http":
            scope = dict(scope, client=("192.0.2.10", 5000))
        await self.inner(scope, receive, send)


@pytest.fixture(scope="module")
def world():
    """
    Three hosts. Two have an incident each; the third has only an event
    carrying a hash, and no incident at all -- which is what the host nobody
    has noticed yet looks like.
    """
    import pyotp
    from fastapi.testclient import TestClient

    from app.crypto import encrypt, hash_password
    from app.db import conn
    from app.main import app

    a, b, c3 = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
    out: dict = {"a": a, "b": b, "c": c3}

    with conn() as c:
        for sid, name in ((a, f"case-a-{TAG}"), (b, f"case-b-{TAG}"),
                          (c3, f"case-c-{TAG}")):
            c.execute(
                "INSERT INTO servers(id, hostname, display_name, os_family,"
                " status, created_at) VALUES(%s,%s,%s,'debian','active',%s)",
                (sid, name, name, T0 - timedelta(days=5)),
            )
        coll = {}
        for sid in (a, b, c3):
            coll[sid] = c.execute(
                "INSERT INTO collections(server_id, agent_run_id, collected_at,"
                " schema_version, payload_sha256, signature_ok, event_count)"
                " VALUES(%s,%s,%s,1,'\\x00',true,0) RETURNING id",
                (sid, str(uuid.uuid4()), T0),
            ).fetchone()["id"]

        def event(sid, etype, subject, payload, at, dedupe):
            return c.execute(
                "INSERT INTO events(server_id, collection_id, event_type,"
                " observed_at, subject, dedupe_key, payload)"
                " VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING id",
                (sid, coll[sid], etype, at, subject, f"{TAG}-{dedupe}",
                 json.dumps(payload)),
            ).fetchone()["id"]

        ev_a = event(a, "process_started", "x", {
            "event_type": "process_started", "pid": 1, "ppid": 1, "uid": 0,
            "username": "root", "comm": "x", "cmdline": "/tmp/x",
            "exe_path": "/tmp/x", "cwd": "/tmp", "rss_kb": 1, "vsz_kb": 1,
            "started_at": T0.isoformat(), "exe_sha256": LOOSE, "exe_size": 1,
        }, T0, "proc-a")

        # The same hash on a third host, carried by an event no incident
        # owns. Nothing in the fleet view connects this to anything.
        ev_c = event(c3, "file_created", "/var/www/shell.php", {
            "event_type": "file_created", "path": "/var/www/shell.php",
            "sha256": LOOSE, "size": 1, "mode": 33188, "uid": 33, "gid": 33,
            "mtime": (T0 + timedelta(minutes=3)).isoformat(),
            "watch_label": "webroot",
        }, T0 + timedelta(minutes=3), "file-c")
        out["loose_event"] = str(ev_c)

        c.execute(
            "INSERT INTO event_entities"
            " (event_id, server_id, entity_type, value, role, observed_at)"
            " SELECT * FROM event_entity_rows(%s) ON CONFLICT DO NOTHING",
            ([ev_a, ev_c],),
        )

        inc = {}
        for key, sid, sev, at in (
            ("a", a, "high", T0 + timedelta(minutes=10)),
            ("b", b, "medium", T0 + timedelta(minutes=20)),
        ):
            inc[key] = str(c.execute(
                "INSERT INTO incidents(server_id, title, severity,"
                " triage_score, triage_reasons, opened_at)"
                " VALUES(%s,%s,%s,70,'[]'::jsonb,%s) RETURNING id",
                (sid, f"case incident {key} {TAG}", sev, at),
            ).fetchone()["id"])
        out["inc"] = inc
        c.execute(
            "INSERT INTO incident_events(incident_id, event_id) VALUES(%s,%s)",
            (inc["a"], ev_a))

        email = f"case-admin-{TAG}@example.com"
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
    out["email"] = email
    return out


@pytest.fixture
def case(world):
    """A fresh case per test, so one test's attachments cannot confuse another."""
    r = world["client"].post("/api/v1/cases", json={
        "title": f"intrusion {TAG} {secrets.token_hex(3)}",
        "summary": "same key reused across the tier",
        "severity": "high",
    })
    assert r.status_code == 201, r.text
    return r.json()["id"]


# ---------------------------------------------------------------------------
# the object
# ---------------------------------------------------------------------------


def test_a_case_gathers_incidents_from_different_hosts(world, case):
    cl = world["client"]
    for key in ("a", "b"):
        r = cl.post(f"/api/v1/cases/{case}/incidents", json={
            "incident_id": world["inc"][key],
            "rationale": "same key",
        })
        assert r.status_code == 201, r.text

    body = cl.get(f"/api/v1/cases/{case}").json()
    assert {i["hostname"] for i in body["incidents"]} == {
        f"case-a-{TAG}", f"case-b-{TAG}"}
    assert len(body["servers"]) == 2
    assert all(i["rationale"] == "same key" for i in body["incidents"])

    # The span is derived from the incidents, not stored.
    assert body["span"]["first_incident_at"].startswith("2026-04-01T03:10")


def test_the_severity_a_person_set_is_kept_apart_from_the_worst_incident(
    world, case
):
    """
    Nine medium incidents on nine hosts is not a medium problem. The case
    carries the judgement; the derived maximum is reported next to it so a
    disagreement between them is visible in either direction.
    """
    cl = world["client"]
    cl.post(f"/api/v1/cases/{case}/incidents",
            json={"incident_id": world["inc"]["b"]})   # medium

    row = [c for c in cl.get("/api/v1/cases").json()["cases"]
           if c["id"] == case][0]
    assert row["severity"] == "high"               # set on creation
    assert row["max_incident_severity"] == "medium"
    assert row["incident_count"] == 1
    assert row["server_count"] == 1


def test_an_incident_may_belong_to_two_cases(world, case):
    """
    A host compromised through a web shell in June and reused as a jump box
    in August is part of two investigations. Forcing a choice would leave one
    of them incomplete.
    """
    cl = world["client"]
    other = cl.post("/api/v1/cases", json={
        "title": f"second {TAG}", "severity": "low"}).json()["id"]
    for cid in (case, other):
        r = cl.post(f"/api/v1/cases/{cid}/incidents",
                    json={"incident_id": world["inc"]["a"]})
        assert r.status_code == 201, r.text

    r = cl.get(f"/api/v1/incidents/{world['inc']['a']}/cases")
    assert r.status_code == 200, r.text
    assert {c["id"] for c in r.json()["cases"]} >= {case, other}


def test_attaching_twice_updates_the_reason_instead_of_failing(world, case):
    """A double click, or two people reaching the same conclusion."""
    cl = world["client"]
    cl.post(f"/api/v1/cases/{case}/incidents", json={
        "incident_id": world["inc"]["a"], "rationale": "first thought"})
    r = cl.post(f"/api/v1/cases/{case}/incidents", json={
        "incident_id": world["inc"]["a"], "rationale": "same ssh key"})
    assert r.status_code == 201, r.text

    body = cl.get(f"/api/v1/cases/{case}").json()
    assert len(body["incidents"]) == 1
    assert body["incidents"][0]["rationale"] == "same ssh key"


def test_detaching_leaves_the_incident_alone(world, case):
    cl = world["client"]
    cl.post(f"/api/v1/cases/{case}/incidents",
            json={"incident_id": world["inc"]["a"]})
    assert cl.delete(
        f"/api/v1/cases/{case}/incidents/{world['inc']['a']}"
    ).status_code == 204
    assert cl.get(f"/api/v1/cases/{case}").json()["incidents"] == []
    # The incident itself still exists and is untouched.
    r = cl.get(f"/api/v1/incidents/{world['inc']['a']}")
    assert r.status_code == 200


def test_closing_and_reopening_keep_status_and_closed_at_in_step(world, case):
    """
    017 has a CHECK that status='closed' and closed_at agree. The endpoint
    sets closed_at itself rather than taking it from the caller, which is how
    the two come apart.
    """
    cl = world["client"]
    r = cl.patch(f"/api/v1/cases/{case}", json={
        "status": "closed", "resolution_note": "rebuilt both hosts"})
    assert r.status_code == 200, r.text
    assert r.json()["closed_at"] is not None

    r = cl.patch(f"/api/v1/cases/{case}", json={"status": "open"})
    assert r.status_code == 200, r.text
    assert r.json()["closed_at"] is None


def test_an_empty_patch_is_refused_rather_than_a_silent_no_op(world, case):
    r = world["client"].patch(f"/api/v1/cases/{case}", json={})
    assert r.status_code == 400


def test_an_unknown_severity_or_status_is_refused(world, case):
    cl = world["client"]
    assert cl.post("/api/v1/cases", json={
        "title": "x", "severity": "catastrophic"}).status_code == 400
    assert cl.patch(f"/api/v1/cases/{case}", json={
        "status": "mostly closed"}).status_code == 400


# ---------------------------------------------------------------------------
# the values a case is about
# ---------------------------------------------------------------------------


def test_a_value_can_be_pinned_before_it_has_ever_been_seen(world, case):
    """
    A hash from a vendor bulletin is worth recording as something to watch
    for. Refusing it would make a case a record of what has already happened
    rather than of what is being looked for -- which is why case_entities is
    not a foreign key into event_entities.
    """
    cl = world["client"]
    r = cl.post(f"/api/v1/cases/{case}/entities", json={
        "entity_type": "sha256", "value": UNSEEN,
        "note": "from the JPCERT advisory"})
    assert r.status_code == 201, r.text

    pinned = cl.get(f"/api/v1/cases/{case}").json()["entities"]
    assert len(pinned) == 1
    assert pinned[0]["event_count"] == 0
    assert pinned[0]["server_count"] == 0
    assert pinned[0]["note"] == "from the JPCERT advisory"


def test_a_pinned_value_reports_hosts_that_are_not_in_the_case(world, case):
    """
    The payoff. The hash is on host C, which has no incident and is in no
    case. Pinning it to the investigation says so immediately -- and that is
    the host somebody should open next.
    """
    cl = world["client"]
    cl.post(f"/api/v1/cases/{case}/incidents",
            json={"incident_id": world["inc"]["a"]})
    cl.post(f"/api/v1/cases/{case}/entities", json={
        "entity_type": "sha256", "value": LOOSE})

    body = cl.get(f"/api/v1/cases/{case}").json()
    pinned = [e for e in body["entities"] if e["value"] == LOOSE][0]
    # Host A's process event and host C's file event.
    assert pinned["server_count"] == 2
    assert len(body["servers"]) == 1       # only A is in the case


def test_unpinning_takes_a_value_in_the_query_string(world, case):
    """
    Paths are entities, so /cases/x/entities/path//var/www/.x would be the
    alternative. Once was enough.
    """
    cl = world["client"]
    cl.post(f"/api/v1/cases/{case}/entities", json={
        "entity_type": "path", "value": "/var/www/shell.php"})
    r = cl.delete(f"/api/v1/cases/{case}/entities", params={
        "entity_type": "path", "value": "/var/www/shell.php"})
    assert r.status_code == 204, r.text
    assert cl.get(f"/api/v1/cases/{case}").json()["entities"] == []


def test_an_unknown_entity_type_cannot_be_pinned(world, case):
    r = world["client"].post(f"/api/v1/cases/{case}/entities", json={
        "entity_type": "hostname", "value": "web-01"})
    assert r.status_code == 400


# ---------------------------------------------------------------------------
# notes
# ---------------------------------------------------------------------------


def test_a_note_records_who_wrote_it(world, case):
    r = world["client"].post(f"/api/v1/cases/{case}/notes", json={
        "body": "rang the network team; they confirmed the NAT"})
    assert r.status_code == 201, r.text
    assert r.json()["author_label"] == world["email"]
    assert r.json()["occurred_at"] is None


def test_a_note_can_say_when_its_subject_happened(world, case):
    """
    Null occurred_at means "no claim about a time". Defaulting it to the
    moment the note was typed would put "rang the network team" hours away
    from when the call happened, and state it as fact.
    """
    cl = world["client"]
    when = (T0 + timedelta(minutes=35)).isoformat()
    r = cl.post(f"/api/v1/cases/{case}/notes", json={
        "body": "isolated the VLAN", "occurred_at": when})
    assert r.status_code == 201, r.text
    assert r.json()["occurred_at"].startswith("2026-04-01T03:35")


def test_a_bad_note_timestamp_is_refused(world, case):
    r = world["client"].post(f"/api/v1/cases/{case}/notes", json={
        "body": "x", "occurred_at": "yesterday evening"})
    assert r.status_code == 400


# ---------------------------------------------------------------------------
# the case's timeline
# ---------------------------------------------------------------------------


def _timeline(world, case, **params):
    r = world["client"].get("/api/v1/timeline", params={
        "case_id": case,
        "since": (T0 - timedelta(days=10)).isoformat(),
        "until": (T0 + timedelta(days=1)).isoformat(),
        **params,
    })
    assert r.status_code == 200, r.text
    return r.json()


def test_the_case_timeline_carries_its_incidents_and_their_events(world, case):
    cl = world["client"]
    cl.post(f"/api/v1/cases/{case}/incidents",
            json={"incident_id": world["inc"]["a"]})

    body = _timeline(world, case)
    kinds = {e["kind"] for e in body["entries"]}
    assert "incident_opened" in kinds
    assert "event" in kinds
    # Host B's incident is not in this case and must not appear.
    assert world["inc"]["b"] not in {e["incident_id"] for e in body["entries"]}


def test_a_pinned_value_puts_an_unclaimed_event_on_the_case_timeline(
    world, case
):
    """
    The event on host C belongs to no incident, so nothing about the case's
    membership reaches it. The pinned hash does -- and this is where the next
    affected host first becomes visible.
    """
    cl = world["client"]
    cl.post(f"/api/v1/cases/{case}/incidents",
            json={"incident_id": world["inc"]["a"]})

    before = _timeline(world, case)
    assert world["loose_event"] not in {e["id"] for e in before["entries"]}

    cl.post(f"/api/v1/cases/{case}/entities", json={
        "entity_type": "sha256", "value": LOOSE})

    after = _timeline(world, case)
    hit = [e for e in after["entries"] if e["id"] == world["loose_event"]]
    assert hit, "the pinned value did not reach the unclaimed event"
    assert hit[0]["hostname"] == f"case-c-{TAG}"
    assert hit[0]["incident_id"] is None


def test_a_note_with_a_time_appears_on_the_case_timeline(world, case):
    cl = world["client"]
    when = (T0 + timedelta(minutes=35)).isoformat()
    cl.post(f"/api/v1/cases/{case}/notes", json={
        "body": "isolated the VLAN", "occurred_at": when})
    cl.post(f"/api/v1/cases/{case}/notes", json={
        "body": "no time claimed for this one"})

    body = _timeline(world, case, kinds=["case_note"])
    bodies = {e["title"] for e in body["entries"]}
    assert "isolated the VLAN" in bodies
    assert "no time claimed for this one" not in bodies
    # A case note belongs to no host, which the merge has to tolerate.
    note = [e for e in body["entries"] if e["title"] == "isolated the VLAN"][0]
    assert note["server_id"] is None
    assert note["hostname"] is None
    assert note["detail"] == world["email"]


def test_the_case_note_kind_needs_a_case(world):
    r = world["client"].get("/api/v1/timeline", params={"kinds": ["case_note"]})
    assert r.status_code == 400
    assert "case_id" in r.json()["detail"]


def test_host_enrolments_are_not_part_of_a_case(world, case):
    body = _timeline(world, case)
    assert "server_enrolled" not in {e["kind"] for e in body["entries"]}


# ---------------------------------------------------------------------------
# visibility
# ---------------------------------------------------------------------------
#
# A case is visible only to a caller who can see every server it touches,
# because its title and summary are prose written by somebody looking at the
# whole estate -- "web shell across the student-portal tier" names hosts, and
# there is no way to filter that to a subset.


@pytest.fixture
def only_a(monkeypatch, world):
    for module in ("cases", "timeline", "entities"):
        monkeypatch.setattr(
            f"app.api.{module}.visible_servers",
            lambda user, resource, verb="read": [world["a"]],
        )
    return world


def test_a_case_spanning_an_invisible_host_is_hidden_entirely(
    world, case, monkeypatch
):
    cl = world["client"]
    for key in ("a", "b"):
        cl.post(f"/api/v1/cases/{case}/incidents",
                json={"incident_id": world["inc"][key]})

    # The scope narrows only now: the case was built while both hosts were
    # visible, which is the situation this rule is about.
    monkeypatch.setattr(
        "app.api.cases.visible_servers",
        lambda user, resource, verb="read": [world["a"]],
    )

    # 404 and not 403: a 403 would confirm that a case exists which spans
    # hosts this caller is not allowed to know about.
    assert cl.get(f"/api/v1/cases/{case}").status_code == 404
    listed = {c["id"] for c in cl.get("/api/v1/cases").json()["cases"]}
    assert case not in listed


def test_an_empty_case_is_visible(world, only_a):
    """
    A case with no incidents touches no servers. Hiding it would make the
    object unusable in the minutes between creating it and attaching the
    first incident.
    """
    cl = world["client"]
    empty = cl.post("/api/v1/cases", json={
        "title": f"brand new {TAG}", "severity": "info"}).json()["id"]
    assert cl.get(f"/api/v1/cases/{empty}").status_code == 200


def test_an_incident_on_an_invisible_host_cannot_be_attached(world, case, only_a):
    r = world["client"].post(f"/api/v1/cases/{case}/incidents",
                             json={"incident_id": world["inc"]["b"]})
    assert r.status_code == 404


def test_a_case_timeline_refuses_a_case_you_cannot_see(
    world, case, monkeypatch
):
    """
    The timeline defers the rule to cases.readable_case rather than
    restating it, so this is also a test that the deferral is wired.
    """
    cl = world["client"]
    for key in ("a", "b"):
        cl.post(f"/api/v1/cases/{case}/incidents",
                json={"incident_id": world["inc"][key]})

    monkeypatch.setattr(
        "app.api.cases.visible_servers",
        lambda user, resource, verb="read": [world["a"]],
    )
    r = cl.get("/api/v1/timeline", params={"case_id": case})
    assert r.status_code == 404, r.text
