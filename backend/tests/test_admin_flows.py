"""
Invite, activation, permissions and baseline editing.

These run only when SIAGA_TEST_DATABASE_URL points at a throwaway Postgres —
every other test in this suite needs no database, and that stays true. Run
them with:

    SIAGA_TEST_DATABASE_URL=postgresql://... pytest tests/test_admin_flows.py

They exist because this is the half of the system where a mistake hands
someone access rather than producing a wrong number, and none of it had ever
been executed: the deployment has exactly one user, so the invite path, the
permission grid and the `Can` component's locked state had all been written
and never run.
"""
from __future__ import annotations

import os
import secrets

import pytest

DB_URL = os.environ.get("CYGNUS_TEST_DATABASE_URL") or os.environ.get(
    "SIAGA_TEST_DATABASE_URL"
)
pytestmark = pytest.mark.skipif(
    not DB_URL, reason="CYGNUS_TEST_DATABASE_URL not set"
)

if DB_URL:
    os.environ["SIAGA_DATABASE_URL"] = DB_URL
    os.environ.setdefault("SIAGA_SECRET_KEY", secrets.token_hex(32))


@pytest.fixture(scope="module")
def client():
    import pyotp
    from fastapi.testclient import TestClient

    from app.crypto import encrypt, hash_password
    from app.db import conn
    from app.main import app

    class _WithClientIP:
        """TestClient reports 'testclient', which is not valid inet."""

        def __init__(self, inner):
            self.inner = inner

        async def __call__(self, scope, receive, send):
            if scope.get("type") == "http":
                scope = dict(scope, client=("192.0.2.10", 5000))
            await self.inner(scope, receive, send)

    # secure=True on the session cookie means https or the cookie is dropped.
    c = TestClient(_WithClientIP(app), base_url="https://testserver")

    secret = pyotp.random_base32()
    with conn() as db:
        db.execute(
            "INSERT INTO users(email, password_hash, totp_secret_enc, role,"
            " totp_enabled, activated_at)"
            " VALUES(%s,%s,%s,'superadmin',true, now())"
            " ON CONFLICT (email) DO UPDATE SET password_hash=EXCLUDED.password_hash,"
            " totp_secret_enc=EXCLUDED.totp_secret_enc",
            ("admin-test@example.com", hash_password("a-very-long-password"),
             encrypt(secret)),
        )

    r = c.post("/api/v1/auth/login", json={
        "email": "admin-test@example.com",
        "password": "a-very-long-password",
        "totp_code": pyotp.TOTP(secret).now(),
    })
    assert r.status_code == 200, r.text
    return c


def _fresh_email() -> str:
    return f"invitee-{secrets.token_hex(4)}@example.com"


# ---------------------------------------------------------------------------
# invite and activation
# ---------------------------------------------------------------------------


def test_invite_then_activate(client):
    import pyotp

    email = _fresh_email()
    r = client.post("/api/v1/users/invite", json={"email": email, "role": "member"})
    assert r.status_code == 201, r.text
    token = r.json()["invite_path"].split("token=")[1]

    # The token is returned once and never stored in recoverable form.
    from app.db import one
    row = one("SELECT invite_token_hash FROM users WHERE email = %s", (email,))
    assert row["invite_token_hash"] is not None
    assert token.encode() not in bytes(row["invite_token_hash"])

    start = client.post(f"/api/v1/auth/activate/start?token={token}")
    assert start.status_code == 200, start.text
    secret = start.json()["totp_secret"]

    # A wrong code must not activate the account: an account that activates
    # without a working authenticator is locked out of an MFA-only console.
    bad = client.post("/api/v1/auth/activate", json={
        "token": token, "password": "another-long-password", "totp_code": "000000",
    })
    assert bad.status_code == 400
    assert one("SELECT activated_at FROM users WHERE email = %s",
               (email,))["activated_at"] is None

    ok = client.post("/api/v1/auth/activate", json={
        "token": token,
        "password": "another-long-password",
        "totp_code": pyotp.TOTP(secret).now(),
    })
    assert ok.status_code == 200, ok.text

    user = one("SELECT * FROM users WHERE email = %s", (email,))
    assert user["activated_at"] is not None
    assert user["totp_enabled"] is True
    # Single use: the token is destroyed on activation.
    assert user["invite_token_hash"] is None


def test_an_invite_cannot_be_replayed(client):
    import pyotp

    email = _fresh_email()
    token = client.post(
        "/api/v1/users/invite", json={"email": email, "role": "member"}
    ).json()["invite_path"].split("token=")[1]

    secret = client.post(f"/api/v1/auth/activate/start?token={token}").json()["totp_secret"]
    client.post("/api/v1/auth/activate", json={
        "token": token, "password": "first-password-here",
        "totp_code": pyotp.TOTP(secret).now(),
    })

    again = client.post("/api/v1/auth/activate", json={
        "token": token, "password": "attacker-password",
        "totp_code": pyotp.TOTP(secret).now(),
    })
    assert again.status_code == 400


def test_a_bogus_token_reveals_nothing(client):
    r = client.post("/api/v1/auth/activate/start?token=not-a-real-token")
    assert r.status_code == 400
    assert "@" not in r.text, "an error must not leak an address"


def test_duplicate_invite_is_refused(client):
    email = _fresh_email()
    assert client.post("/api/v1/users/invite",
                       json={"email": email, "role": "member"}).status_code == 201
    assert client.post("/api/v1/users/invite",
                       json={"email": email, "role": "member"}).status_code == 409


def test_new_accounts_can_read_everything_and_change_nothing(client):
    email = _fresh_email()
    client.post("/api/v1/users/invite", json={"email": email, "role": "member"})

    users = client.get("/api/v1/users").json()["users"]
    created = next(u for u in users if u["email"] == email)
    verbs = {p["verb"] for p in created["permissions"]}
    assert verbs == {"read"}, f"default grant should be read-only, got {verbs}"


# ---------------------------------------------------------------------------
# permissions
# ---------------------------------------------------------------------------


def test_grant_and_revoke_a_permission(client):
    email = _fresh_email()
    uid = client.post("/api/v1/users/invite",
                      json={"email": email, "role": "member"}).json()["id"]

    def held():
        users = client.get("/api/v1/users").json()["users"]
        u = next(x for x in users if x["id"] == uid)
        return {(p["resource"], p["verb"], p["server_id"]) for p in u["permissions"]}

    assert ("incidents", "update", None) not in held()

    client.post(f"/api/v1/users/{uid}/permissions", json={
        "resource": "incidents", "verb": "update", "server_id": None, "granted": True,
    })
    assert ("incidents", "update", None) in held()

    client.post(f"/api/v1/users/{uid}/permissions", json={
        "resource": "incidents", "verb": "update", "server_id": None, "granted": False,
    })
    assert ("incidents", "update", None) not in held()


def test_approval_verbs_are_refused_outside_action_jobs(client):
    email = _fresh_email()
    uid = client.post("/api/v1/users/invite",
                      json={"email": email, "role": "member"}).json()["id"]

    r = client.post(f"/api/v1/users/{uid}/permissions", json={
        "resource": "incidents", "verb": "approve_destructive",
        "server_id": None, "granted": True,
    })
    assert r.status_code == 400


def test_unknown_resource_or_verb_is_refused(client):
    email = _fresh_email()
    uid = client.post("/api/v1/users/invite",
                      json={"email": email, "role": "member"}).json()["id"]

    for body in (
        {"resource": "everything", "verb": "read", "server_id": None, "granted": True},
        {"resource": "incidents", "verb": "sudo", "server_id": None, "granted": True},
    ):
        assert client.post(f"/api/v1/users/{uid}/permissions",
                           json=body).status_code == 400


def test_the_permission_lists_match_the_database_enums(client):
    """
    The UI draws its grid from these. If a migration adds a resource and this
    list is not updated, the grid silently cannot grant it.
    """
    from app.db import query

    meta = client.get("/api/v1/users").json()
    for name, field in (("perm_resource", "resources"), ("perm_verb", "verbs")):
        actual = {
            r["enumlabel"]
            for r in query(
                "SELECT e.enumlabel FROM pg_type t JOIN pg_enum e ON e.enumtypid = t.oid "
                "WHERE t.typname = %s",
                (name,),
            )
        }
        assert set(meta[field]) == actual, f"{field} drifted from {name}"


# ---------------------------------------------------------------------------
# disabling
# ---------------------------------------------------------------------------


def test_disabling_revokes_sessions_immediately(client):
    import pyotp

    from app.db import one, query

    email = _fresh_email()
    uid = client.post("/api/v1/users/invite",
                      json={"email": email, "role": "member"}).json()["id"]
    token = one("SELECT invite_token_hash FROM users WHERE id = %s", (uid,))
    assert token is not None

    # Activate so the account can hold a session.
    inv = client.post(f"/api/v1/users/{uid}/reinvite", json={}).json()
    t = inv["invite_path"].split("token=")[1]
    secret = client.post(f"/api/v1/auth/activate/start?token={t}").json()["totp_secret"]
    client.post("/api/v1/auth/activate", json={
        "token": t, "password": "member-long-password",
        "totp_code": pyotp.TOTP(secret).now(),
    })

    from fastapi.testclient import TestClient
    from app.main import app
    member = TestClient(app, base_url="https://testserver")
    assert member.post("/api/v1/auth/login", json={
        "email": email, "password": "member-long-password",
        "totp_code": pyotp.TOTP(secret).now(),
    }).status_code == 200
    assert member.get("/api/v1/me").status_code == 200

    client.post(f"/api/v1/users/{uid}/disable")

    # Sessions are database-backed rather than JWTs precisely so this is
    # immediate rather than whenever a token would have expired.
    assert member.get("/api/v1/me").status_code == 401
    assert not query(
        "SELECT id FROM sessions WHERE user_id = %s AND revoked_at IS NULL", (uid,)
    )


def test_you_cannot_disable_yourself(client):
    me = client.get("/api/v1/me").json()
    assert client.post(f"/api/v1/users/{me['id']}/disable").status_code == 400


# ---------------------------------------------------------------------------
# baselines
# ---------------------------------------------------------------------------


def test_suppressing_a_baseline_entry_records_who_and_why(client):
    from app.db import conn, one, query

    server = one("SELECT id FROM servers LIMIT 1")
    if not server:
        pytest.skip("no server in this database")

    key = f"test-identity-{secrets.token_hex(4)}"
    with conn() as c:
        row = c.execute(
            "INSERT INTO baselines(server_id, dimension, key, state, first_seen,"
            " last_seen) VALUES(%s,'process',%s,'benign', now(), now()) RETURNING id",
            (server["id"], key),
        ).fetchone()

    r = client.patch(f"/api/v1/baselines/{row['id']}", json={
        "state": "suppressed", "reason": "vendor-installed, verified by hand",
    })
    assert r.status_code == 200, r.text

    after = one("SELECT state, suppressed_by, suppress_reason FROM baselines "
                "WHERE id = %s", (row["id"],))
    assert after["state"] == "suppressed"
    assert after["suppressed_by"] is not None
    assert "vendor-installed" in after["suppress_reason"]

    # It must be in the append-only audit log, because this is the switch that
    # silences rules which otherwise ignore the baseline entirely.
    assert query(
        "SELECT id FROM audit_log WHERE action = 'baseline.state_change' "
        "AND target_id = %s", (str(row["id"]),)
    )

    # Un-suppressing clears the attribution rather than leaving it stale.
    client.patch(f"/api/v1/baselines/{row['id']}", json={"state": "benign"})
    cleared = one("SELECT state, suppressed_by, suppress_reason FROM baselines "
                  "WHERE id = %s", (row["id"],))
    assert cleared["state"] == "benign"
    assert cleared["suppressed_by"] is None
    assert cleared["suppress_reason"] is None


def test_an_invalid_baseline_state_is_refused(client):
    from app.db import conn, one

    server = one("SELECT id FROM servers LIMIT 1")
    if not server:
        pytest.skip("no server in this database")
    with conn() as c:
        row = c.execute(
            "INSERT INTO baselines(server_id, dimension, key, state, first_seen,"
            " last_seen) VALUES(%s,'process',%s,'benign', now(), now()) RETURNING id",
            (server["id"], f"bad-state-{secrets.token_hex(4)}"),
        ).fetchone()

    assert client.patch(f"/api/v1/baselines/{row['id']}",
                        json={"state": "definitely-fine"}).status_code == 400


# ---------------------------------------------------------------------------
# stream
# ---------------------------------------------------------------------------


def test_the_stream_requires_a_session():
    from fastapi.testclient import TestClient
    from app.main import app

    anon = TestClient(app, base_url="https://testserver")
    assert anon.get("/api/v1/stream").status_code == 401


def test_the_stream_emits_watermarks_and_no_content(client, monkeypatch):
    """
    The generator is infinite by design, so the test bounds it rather than
    trusting a break to unwind the ASGI portal. A short lifetime makes the
    server close the connection by itself, which is also the path a real
    client takes every fifteen minutes.
    """
    from app.api import stream as stream_mod

    monkeypatch.setattr(stream_mod, "POLL_SECONDS", 0.05)
    monkeypatch.setattr(stream_mod, "MAX_LIFETIME", 1.0)

    body = ""
    with client.stream("GET", "/api/v1/stream") as resp:
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("text/event-stream")
        for chunk in resp.iter_text():
            body += chunk
            if "event: bye" in body:
                break

    assert "retry:" in body
    assert "event: tick" in body
    assert "event: bye" in body, "the stream should retire itself, not run forever"
    # Watermarks only. If a row's content ever appears here, the stream has
    # become a second, unscoped read path.
    for field in ("open_incidents", "max_event", "analyses_at"):
        assert field in body
    for leaked in ("cmdline", "exe_path", "payload", "hostname"):
        assert leaked not in body


# ---------------------------------------------------------------------------
# the observation-window blackout
# ---------------------------------------------------------------------------


def test_closing_the_observation_window_rewinds_the_cursor(client):
    """
    The bug this fixes, reproduced.

    A host enrolled while already compromised has its infection ingested
    during the window, scored as nothing, and left behind the cursor forever.
    Closing the window must look backwards.
    """
    from app.db import conn, one
    from app.triage.engine import run_for_server

    with conn() as c:
        srv = c.execute(
            "INSERT INTO servers(hostname, os_family, status, trust,"
            " observation_until, observation_cursor, triage_cursor)"
            " VALUES(%s,'rhel','observing','provisional',"
            "        now() + interval '1 hour', 0, 0) RETURNING id",
            (f"obs-{secrets.token_hex(3)}",),
        ).fetchone()
        sid = str(srv["id"])

        coll = c.execute(
            "INSERT INTO collections(server_id, agent_run_id, collected_at,"
            " schema_version, payload_sha256, signature_ok)"
            " VALUES(%s, gen_random_uuid(), now(), 1, %s, true) RETURNING id",
            (sid, secrets.token_bytes(32)),
        ).fetchone()

        # An infection recorded during the blackout.
        for n in range(3):
            c.execute(
                "INSERT INTO events(server_id, collection_id, event_type,"
                " observed_at, subject, dedupe_key, payload)"
                " VALUES(%s,%s,'process_started', now(), 'zsvc', %s, %s)",
                (sid, coll["id"], secrets.token_bytes(32),
                 '{"event_type":"process_started","pid":1,"ppid":1,"uid":0,'
                 '"username":"root","comm":"zsvc","cmdline":"./zsvc",'
                 '"exe_path":null,"cwd":"/","rss_kb":1,"vsz_kb":1,'
                 '"started_at":"2026-09-15T00:00:00+00:00","exe_sha256":null,'
                 '"exe_size":null,"exe_deleted":true,"identical_siblings":1,'
                 '"under_webroot":false,"cwd_under_webroot":false}'),
            )

    # While observing: nothing scored, but the cursor still advances.
    during = run_for_server(sid)
    assert during["findings"] == 0
    assert during.get("observing") is True
    moved = one("SELECT triage_cursor FROM servers WHERE id = %s", (sid,))
    assert moved["triage_cursor"] > 0, "the cursor advances during the blackout"

    # Close the window.
    with conn() as c:
        c.execute("UPDATE servers SET observation_until = now() - interval '1 minute' "
                  "WHERE id = %s", (sid,))

    closing = run_for_server(sid)
    assert closing.get("observation_closed") is True
    assert closing["rewound_to"] == 0
    assert one("SELECT status FROM servers WHERE id = %s", (sid,))["status"] == "active"

    # The next pass sees the blackout's events and scores them.
    after = run_for_server(sid)
    assert after["events"] > 0, "rewound events must be re-read"
    assert after["findings"] > 0, "exe_deleted should fire on the re-read"


def test_a_quiet_server_still_leaves_observation(client):
    """
    The transition is checked before the empty-batch early return. On a host
    that has gone silent, coming out of observation is exactly when it matters.
    """
    from app.db import conn, one
    from app.triage.engine import run_for_server

    with conn() as c:
        srv = c.execute(
            "INSERT INTO servers(hostname, os_family, status, trust,"
            " observation_until, observation_cursor, triage_cursor)"
            " VALUES(%s,'rhel','observing','provisional',"
            "        now() - interval '1 minute', 0, 0) RETURNING id",
            (f"quiet-{secrets.token_hex(3)}",),
        ).fetchone()

    result = run_for_server(str(srv["id"]))
    assert result.get("observation_closed") is True
    assert one("SELECT status FROM servers WHERE id = %s",
               (srv["id"],))["status"] == "active"


# ---------------------------------------------------------------------------
# analysis retry backoff
# ---------------------------------------------------------------------------


def _incident_with_failure(kind: str, age_minutes: int) -> str:
    from app.db import conn

    with conn() as c:
        srv = c.execute(
            "INSERT INTO servers(hostname, os_family, status, trust)"
            " VALUES(%s,'rhel','active','trusted') RETURNING id",
            (f"fail-{secrets.token_hex(3)}",),
        ).fetchone()
        inc = c.execute(
            "INSERT INTO incidents(server_id, title, severity, triage_score,"
            " status) VALUES(%s,'test','critical',90,'open') RETURNING id",
            (srv["id"],),
        ).fetchone()
        c.execute(
            "INSERT INTO analyses(incident_id, server_id, model, prompt_version,"
            " request_redacted, response_raw, error, error_kind, created_at)"
            " VALUES(%s,%s,'m','1','{}','{}','failed',%s,"
            "        now() - make_interval(mins => %s))",
            (inc["id"], srv["id"], kind, age_minutes),
        )
    return str(inc["id"])


def test_a_bad_key_is_not_retried_by_the_worker(client):
    """
    Without this the worker retries every 60 seconds forever. With up to five
    incidents a pass and three HTTP attempts inside each call, a wrong key is
    several hundred rejected requests an hour against a metered account.
    """
    from app.analyzer.engine import analyse_pending
    from app.db import query

    iid = _incident_with_failure("auth", age_minutes=120)
    picked = query(
        "SELECT i.id FROM incidents i WHERE i.id = %s", (iid,)
    )
    assert picked, "fixture incident should exist"

    # analyse_pending selects; it would then call the provider, so inspect the
    # selection rather than running it.
    from app.analyzer import engine as eng
    calls = []
    original = eng.analyse_incident
    eng.analyse_incident = lambda x, **k: calls.append(x)
    try:
        analyse_pending(limit=50)
    finally:
        eng.analyse_incident = original

    assert iid not in calls, "a permanent failure must not be retried automatically"


def test_a_transient_failure_is_retried_after_the_cooldown(client):
    from app.analyzer import engine as eng
    from app.analyzer.engine import analyse_pending

    recent = _incident_with_failure("rate_limit", age_minutes=1)
    stale = _incident_with_failure("rate_limit", age_minutes=60)

    calls = []
    original = eng.analyse_incident
    eng.analyse_incident = lambda x, **k: calls.append(x)
    try:
        analyse_pending(limit=50)
    finally:
        eng.analyse_incident = original

    assert recent not in calls, "still inside the cooldown"
    assert stale in calls, "past the cooldown, a transient failure is retried"


# ---------------------------------------------------------------------------
# enrolment tokens
# ---------------------------------------------------------------------------
#
# There was no way to create one before this. The enrol endpoint consumed
# tokens and nothing minted them, so adding a server meant an INSERT by hand
# against production Postgres.


def test_a_token_is_returned_once_and_only_its_hash_is_kept(client):
    r = client.post("/api/v1/enrollment-tokens",
                    json={"label": "batch-1", "max_uses": 5, "ttl_hours": 2})
    assert r.status_code == 201, r.text
    token = r.json()["token"]
    assert len(token) >= 32

    # A database dump must not yield a working token.
    from app.crypto import sha256
    from app.db import one
    row = one("SELECT token_hash, max_uses, use_count FROM enrollment_tokens"
              " WHERE id = %s", (r.json()["id"],))
    assert bytes(row["token_hash"]) == sha256(token.encode())
    assert token.encode() not in bytes(row["token_hash"])
    assert row["max_uses"] == 5 and row["use_count"] == 0

    # ...and it is never handed back by the listing.
    listed = client.get("/api/v1/enrollment-tokens").json()["tokens"]
    mine = next(t for t in listed if t["id"] == r.json()["id"])
    assert "token" not in mine
    assert mine["label"] == "batch-1"


def test_a_minted_token_actually_enrols_a_server(client):
    """End to end: the thing the endpoint exists to make possible."""
    token = client.post("/api/v1/enrollment-tokens",
                        json={"label": "e2e", "max_uses": 1}).json()["token"]

    from fastapi.testclient import TestClient
    from app.main import app
    agent = TestClient(app, base_url="https://testserver")
    r = agent.post("/api/v1/enroll", json={
        "token": token,
        "hostname": "enrol-test.example",
        "agent_version": "0.4.2",
        "os_pretty_name": "Ubuntu 22.04.3 LTS",
        "kernel": "5.15.0",
    })
    assert r.status_code == 200, r.text
    assert r.json()["server_id"] and r.json()["secret"]


def test_a_token_is_exhausted_by_its_max_uses(client):
    """max_uses is what stops one batch token enrolling the internet."""
    from fastapi.testclient import TestClient
    from app.main import app
    agent = TestClient(app, base_url="https://testserver")

    token = client.post("/api/v1/enrollment-tokens",
                        json={"label": "once", "max_uses": 1}).json()["token"]
    body = {"token": token, "hostname": "h1.example", "agent_version": "0.4.2",
            "os_pretty_name": "Debian 12", "kernel": "6.1.0"}
    assert agent.post("/api/v1/enroll", json=body).status_code == 200
    body["hostname"] = "h2.example"
    assert agent.post("/api/v1/enroll", json=body).status_code == 401


def test_revoking_a_token_stops_it_enrolling(client):
    from fastapi.testclient import TestClient
    from app.main import app
    agent = TestClient(app, base_url="https://testserver")

    created = client.post("/api/v1/enrollment-tokens",
                          json={"label": "revoke-me", "max_uses": 10}).json()
    assert client.post(
        f"/api/v1/enrollment-tokens/{created['id']}/revoke").status_code == 200

    r = agent.post("/api/v1/enroll", json={
        "token": created["token"], "hostname": "nope.example",
        "agent_version": "0.4.2", "os_pretty_name": "Debian 12",
        "kernel": "6.1.0",
    })
    assert r.status_code == 401


def test_minting_is_bounded(client):
    """A typo must not mint something that can enrol a thousand machines."""
    assert client.post("/api/v1/enrollment-tokens",
                       json={"label": "x", "max_uses": 100000}).status_code == 422
    assert client.post("/api/v1/enrollment-tokens",
                       json={"label": "x", "ttl_hours": 100000}).status_code == 422
    assert client.post("/api/v1/enrollment-tokens",
                       json={"label": ""}).status_code == 422
