"""
How an incident ends, where it goes, and what may be written up.

WHY FOUR ENDINGS AND NOT TWO

`benign` and `false_positive` are the pair people conflate, and the cost is
concrete. kp1 opened eight high-severity incidents because an empty rpmdb
reported every daemon as unpackaged — the rule was wrong, and the fix was in
the agent. tenggirivm-c opened twenty-eight because a composer install landed
a vendored libsvm tree in a webroot with the executable bit set on every file
— the rule was right and the activity was authorised.

File the second as a false positive and the next person learns that
`executable_dropped_in_webroot` is unreliable; the person after that deletes
it, and a real web shell walks in. The words have to stay distinct, and the
note requirement is what makes either of them checkable later.

WHAT THESE TESTS ARE ACTUALLY GUARDING

Three things that would be quiet failures:

  A row appearing in two tabs at once, or in none. Bucket membership is
  computed from timestamps rather than from the status word for exactly this
  reason, and the round-trip through reopen is where it would break.

  Suppression reachable from `false_positive`. Silencing a rule that is
  wrong hides the next genuine hit on the same identity as well — the fix
  belongs in the rule.

  The knowledge base accepting anything unexamined, anything from an
  untrusted host, or the same incident twice. It is what future incidents
  are matched against, so each of those poisons detection rather than merely
  cluttering a list.
"""
from __future__ import annotations

import json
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
def world():
    """
    Fresh per test. These tests move incidents between states, so sharing
    them across tests would make the order matter and the failures lie.
    """
    from app.db import conn

    tag = uuid.uuid4().hex[:8]
    w: dict = {"i": {}, "tag": tag}
    with conn() as c:
        w["user"] = c.execute(
            "INSERT INTO users(email, password_hash, role) "
            "VALUES(%s,'x','superadmin') RETURNING id", (f"u-{tag}@t.local",),
        ).fetchone()["id"]
        w["trusted"] = c.execute(
            "INSERT INTO servers(hostname, display_name, os_family, status, trust,"
            " last_seen_at) VALUES(%s,%s,'debian','active','trusted',now())"
            " RETURNING id", (f"kp-{tag}", f"kp-{tag}"),
        ).fetchone()["id"]
        w["untrusted"] = c.execute(
            "INSERT INTO servers(hostname, display_name, os_family, status, trust,"
            " last_seen_at) VALUES(%s,%s,'rhel','active','untrusted',now())"
            " RETURNING id", (f"tv-{tag}", f"tv-{tag}"),
        ).fetchone()["id"]
        coll = c.execute(
            "INSERT INTO collections(server_id, agent_run_id, collected_at,"
            " agent_version, schema_version, payload_sha256, signature_ok,"
            " event_count) VALUES(%s,%s,now(),'0.4.2',1,%s,true,0) RETURNING id",
            (w["trusted"], str(uuid.uuid4()), b"\x00" * 32),
        ).fetchone()["id"]

        for name, server in (("deploy", w["trusted"]), ("daemon", w["trusted"]),
                             ("real", w["trusted"]), ("hostile", w["untrusted"])):
            w["i"][name] = c.execute(
                "INSERT INTO incidents(server_id, title, severity, triage_score,"
                " triage_reasons, last_seen_at) VALUES(%s,%s,'high',60,%s, now())"
                " RETURNING id",
                (server, f"{name} [{tag}]", json.dumps(
                    [{"code": "executable_dropped_in_webroot", "weight": 50,
                      "detail": name}])),
            ).fetchone()["id"]

        # Two file events on 'deploy', so suppression has identities to find.
        for path in (f"/home/{tag}/public_html/vendor/README.md",
                     f"/home/{tag}/public_html/vendor/svm-train"):
            ev = c.execute(
                "INSERT INTO events(server_id, collection_id, event_type,"
                " observed_at, subject, dedupe_key, payload)"
                " VALUES(%s,%s,'file_created',now(),%s,%s,%s) RETURNING id",
                (w["trusted"], coll, path, uuid.uuid4().bytes + b"\x00" * 16,
                 json.dumps({"event_type": "file_created", "path": path})),
            ).fetchone()["id"]
            c.execute(
                "INSERT INTO incident_events(incident_id, event_id) VALUES(%s,%s)",
                (w["i"]["deploy"], ev),
            )
    return w


@pytest.fixture
def client(world):
    from fastapi.testclient import TestClient
    from app.api.deps import current_user
    from app.db import one
    from app.main import app

    user = dict(one("SELECT * FROM users WHERE id = %s", (world["user"],)))
    app.dependency_overrides[current_user] = lambda: user
    return TestClient(app)


def _set(client, incident_id, **body):
    return client.post(f"/api/v1/incidents/{incident_id}/status", json=body)


def _bucket(client, world, name):
    r = client.get(f"/api/v1/incidents?bucket={name}&limit=500")
    assert r.status_code == 200, r.text[:200]
    mine = {str(v) for v in world["i"].values()}
    return {i["title"].split(" [")[0] for i in r.json()["incidents"]
            if i["id"] in mine}


# ---------------------------------------------------------------------------
# the words
# ---------------------------------------------------------------------------

def test_every_disposition_is_accepted(client, world):
    for name, status in (("deploy", "benign"), ("daemon", "false_positive"),
                         ("real", "examined"), ("hostile", "resolved")):
        r = _set(client, world["i"][name], status=status, note="because")
        assert r.status_code == 200, (status, r.text[:200])
        assert r.json()["status"] == status


def test_an_unknown_disposition_is_refused(client, world):
    assert _set(client, world["i"]["real"], status="banana").status_code == 400


def test_benign_and_false_positive_both_need_a_note(client, world):
    """
    Each is a claim somebody else has to be able to check: one says the rule
    was wrong, the other says hostile-looking activity was authorised here.
    """
    for status in ("benign", "false_positive"):
        r = _set(client, world["i"]["deploy"], status=status)
        assert r.status_code == 400
        assert "note" in r.json()["detail"].lower()
        assert _set(client, world["i"]["deploy"], status=status,
                    note="composer deploy, 0755 tree").status_code == 200


def test_examined_and_resolved_do_not_require_a_note(client, world):
    assert _set(client, world["i"]["real"], status="examined").status_code == 200
    assert _set(client, world["i"]["daemon"], status="resolved").status_code == 200


# ---------------------------------------------------------------------------
# the tabs
# ---------------------------------------------------------------------------

def test_an_incident_is_in_exactly_one_tab(client, world):
    """
    THE INVARIANT.

    Membership is computed from examined_at and closed_at rather than from
    the status word, so this holds by construction — and this test is what
    says so, through every transition including the round trip back to open.
    """
    _set(client, world["i"]["deploy"], status="benign", note="authorised")
    _set(client, world["i"]["real"], status="examined")

    open_, examined, closed = (_bucket(client, world, b)
                               for b in ("open", "examined", "closed"))
    assert open_ == {"daemon", "hostile"}
    assert examined == {"real"}
    assert closed == {"deploy"}
    assert not (open_ & examined) and not (examined & closed) and not (open_ & closed)
    assert open_ | examined | closed == _bucket(client, world, "all")


def test_reopening_returns_an_incident_to_the_open_tab(client, world):
    """
    Including from `examined`, which clears examined_at as well — a row that
    was both open and examined would sit in two tabs at once.
    """
    _set(client, world["i"]["real"], status="examined")
    assert _bucket(client, world, "examined") == {"real"}

    assert _set(client, world["i"]["real"], status="open").status_code == 200
    assert _bucket(client, world, "examined") == set()
    assert "real" in _bucket(client, world, "open")


def test_nothing_is_ever_lost(client, world):
    """
    The whole point of the tabs: a dispositioned incident is filed, not
    deleted. Everything is still there under `all`, and still reachable.
    """
    for name, status in (("deploy", "benign"), ("daemon", "false_positive"),
                         ("real", "examined")):
        _set(client, world["i"][name], status=status, note="x")
    assert _bucket(client, world, "all") == {"deploy", "daemon", "real", "hostile"}
    r = client.get(f"/api/v1/incidents/{world['i']['daemon']}")
    assert r.status_code == 200 and r.json()["status"] == "false_positive"


def test_a_bad_bucket_is_refused_rather_than_ignored(client):
    assert client.get("/api/v1/incidents?bucket=nope").status_code == 400


def test_disposition_can_still_be_filtered_within_a_tab(client, world):
    _set(client, world["i"]["deploy"], status="benign", note="x")
    _set(client, world["i"]["daemon"], status="false_positive", note="x")
    r = client.get("/api/v1/incidents?bucket=closed&status=benign&limit=500")
    titles = {i["title"].split(" [")[0] for i in r.json()["incidents"]
              if i["id"] in {str(v) for v in world["i"].values()}}
    assert titles == {"deploy"}


# ---------------------------------------------------------------------------
# suppression
# ---------------------------------------------------------------------------

def test_benign_can_suppress_the_identities_that_caused_it(client, world):
    """
    The libsvm case: the same authorised deploy would otherwise reopen the
    same incident every time it runs. The identities come from the
    incident's own events through the triage engine's own
    `_baseline_identity`, so what gets suppressed is exactly what would
    otherwise be scored again.
    """
    from app.db import query

    r = _set(client, world["i"]["deploy"], status="benign",
             note="composer deploy", suppress=True)
    assert r.status_code == 200
    assert r.json()["suppressed"] == 2

    rows = query(
        "SELECT dimension, key, state, suppress_reason FROM baselines "
        "WHERE server_id = %s AND state = 'suppressed'", (world["trusted"],))
    assert {r["key"].rsplit("/", 1)[-1] for r in rows} == {"README.md", "svm-train"}
    assert all(r["dimension"] == "file" for r in rows)
    assert all(r["suppress_reason"] for r in rows)


def test_suppression_is_opt_in(client, world):
    from app.db import query

    r = _set(client, world["i"]["deploy"], status="benign", note="authorised")
    assert r.json()["suppressed"] == 0
    assert not query("SELECT 1 FROM baselines WHERE server_id = %s AND "
                     "state = 'suppressed'", (world["trusted"],))


def test_a_false_positive_cannot_suppress(client, world):
    """
    A rule that is WRONG must be fixed, not silenced. Suppressing here would
    also hide the next genuine hit on the same identity, which is the
    failure mode that turns a bad rule into a blind spot.
    """
    from app.db import query

    r = _set(client, world["i"]["deploy"], status="false_positive",
             note="empty rpmdb", suppress=True)
    assert r.status_code == 200
    assert r.json()["suppressed"] == 0
    assert not query("SELECT 1 FROM baselines WHERE server_id = %s AND "
                     "state = 'suppressed'", (world["trusted"],))


# ---------------------------------------------------------------------------
# promotion to the knowledge base
# ---------------------------------------------------------------------------

def test_promoting_an_examined_incident(client, world):
    from app.db import one

    _set(client, world["i"]["real"], status="examined")
    r = client.post(f"/api/v1/incidents/{world['i']['real']}/knowledge")
    assert r.status_code == 201, r.text[:300]
    body = r.json()
    assert body["slug"] and body["signals"] == ["executable_dropped_in_webroot"]

    entry = one("SELECT * FROM malware_kb WHERE id = %s", (body["id"],))
    assert entry["summary"], "summary is NOT NULL and no analysis existed"
    assert str(entry["origin_incident_id"]) == str(world["i"]["real"])
    assert entry["source"] == "learned_from_incident"

    inc = one("SELECT kb_entry_id FROM incidents WHERE id = %s", (world["i"]["real"],))
    assert str(inc["kb_entry_id"]) == body["id"]


def test_an_unexamined_incident_cannot_be_promoted(client, world):
    r = client.post(f"/api/v1/incidents/{world['i']['real']}/knowledge")
    assert r.status_code == 400
    assert r.json()["detail"]["code"] == "not_examined"


@pytest.mark.parametrize("status", ["benign", "false_positive"])
def test_benign_and_false_positives_never_reach_the_knowledge_base(
    client, world, status
):
    """
    The knowledge base is what future incidents are matched against.
    Promoting a false positive enshrines a rule's mistake as a fact about
    the world; promoting a benign entry files authorised activity as malware.
    """
    _set(client, world["i"]["deploy"], status=status, note="x")
    r = client.post(f"/api/v1/incidents/{world['i']['deploy']}/knowledge")
    assert r.status_code == 400
    assert r.json()["detail"]["code"] == "not_examined"


def test_an_untrusted_host_cannot_teach_the_knowledge_base(client, world):
    """
    Promoting from a host an attacker may own turns one compromised client
    into poisoned detection knowledge for every other client on this control
    plane. Migration 004's trigger is the real enforcement; this is the
    readable refusal in front of it.
    """
    _set(client, world["i"]["hostile"], status="examined")
    r = client.post(f"/api/v1/incidents/{world['i']['hostile']}/knowledge")
    assert r.status_code == 400
    assert "untrusted" in json.dumps(r.json()).lower()


def test_promoting_twice_is_refused_and_says_where_the_first_one_is(client, world):
    """
    Two entries from one investigation both match a future incident and
    neither supersedes the other, which is worse than having none.
    """
    _set(client, world["i"]["real"], status="examined")
    first = client.post(f"/api/v1/incidents/{world['i']['real']}/knowledge")
    assert first.status_code == 201

    again = client.post(f"/api/v1/incidents/{world['i']['real']}/knowledge")
    assert again.status_code == 409
    detail = again.json()["detail"]
    assert detail["code"] == "already_promoted"
    assert detail["entry_id"] == first.json()["id"]
    assert detail["slug"] == first.json()["slug"]


def test_two_incidents_with_the_same_title_both_get_written_up(client, world):
    """
    A slug is unique and a title is not — the same finding on two hosts is
    the normal case here. The second promotion is numbered rather than
    refused, because a 409 would send somebody to the editor to invent a
    slug by hand, which is the retyping this endpoint exists to remove.
    """
    from app.db import conn

    with conn() as c:
        twin = c.execute(
            "INSERT INTO incidents(server_id, title, severity, triage_score,"
            " triage_reasons, last_seen_at) VALUES(%s,%s,'high',60,%s, now())"
            " RETURNING id",
            (world["trusted"], f"real [{world['tag']}]", json.dumps([])),
        ).fetchone()["id"]

    _set(client, world["i"]["real"], status="examined")
    _set(client, twin, status="examined")

    a = client.post(f"/api/v1/incidents/{world['i']['real']}/knowledge")
    b = client.post(f"/api/v1/incidents/{twin}/knowledge")
    assert a.status_code == 201 and b.status_code == 201
    assert a.json()["slug"] != b.json()["slug"]


def test_promotion_is_audited(client, world):
    from app.db import query

    _set(client, world["i"]["real"], status="examined")
    client.post(f"/api/v1/incidents/{world['i']['real']}/knowledge")
    row = query(
        "SELECT detail FROM audit_log WHERE action = 'knowledge.promote' "
        "ORDER BY occurred_at DESC LIMIT 1")
    assert str(world["i"]["real"]) == row[0]["detail"]["incident_id"]


def test_marking_examined_is_audited_separately_from_closing(client, world):
    """
    `examined` is not a close, and an audit trail that called it one would
    make "what is still outstanding" unanswerable after the fact.
    """
    from app.db import query

    _set(client, world["i"]["real"], status="examined")
    _set(client, world["i"]["daemon"], status="resolved")
    actions = {r["action"] for r in query(
        "SELECT action FROM audit_log WHERE target_id IN (%s,%s)",
        (str(world["i"]["real"]), str(world["i"]["daemon"])))}
    assert "incident.examined" in actions
    assert "incident.close" in actions
