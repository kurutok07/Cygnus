"""
The job lifecycle, under attack.

This is the first code path in Siaga where a mistake runs something as root on
a production server, so these tests assume the other layers will be wrong and
check that each gate holds on its own. They need a database because most of
the enforcement is in it — the CHECK constraint and the triggers are the
point, not an implementation detail.

    SIAGA_TEST_DATABASE_URL=postgresql://... pytest tests/test_action_jobs.py
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets

import pytest

DB_URL = os.environ.get("CYGNUS_TEST_DATABASE_URL") or os.environ.get(
    "SIAGA_TEST_DATABASE_URL"
)
pytestmark = pytest.mark.skipif(not DB_URL, reason="CYGNUS_TEST_DATABASE_URL not set")

if DB_URL:
    os.environ["SIAGA_DATABASE_URL"] = DB_URL
    os.environ.setdefault("SIAGA_SECRET_KEY", secrets.token_hex(32))
    # Destructive actions on by default for these tests, so the gates can be
    # tested rather than hidden behind a single global off switch.
    os.environ["SIAGA_ENABLE_DESTRUCTIVE"] = "true"


class _WithClientIP:
    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http":
            scope = dict(scope, client=("192.0.2.20", 5000))
        await self.inner(scope, receive, send)


def _login(email, password, secret):
    import pyotp
    from fastapi.testclient import TestClient
    from app.main import app

    c = TestClient(_WithClientIP(app), base_url="https://testserver")
    r = c.post("/api/v1/auth/login", json={
        "email": email, "password": password,
        "totp_code": pyotp.TOTP(secret).now(),
    })
    assert r.status_code == 200, r.text
    return c


def _make_user(email, role="member", totp=True):
    import pyotp
    from app.crypto import encrypt, hash_password
    from app.db import conn

    secret = pyotp.random_base32()
    with conn() as db:
        row = db.execute(
            "INSERT INTO users(email, password_hash, totp_secret_enc, role,"
            " totp_enabled, activated_at) VALUES(%s,%s,%s,%s,%s, now()) "
            "ON CONFLICT (email) DO UPDATE SET password_hash=EXCLUDED.password_hash,"
            " totp_secret_enc=EXCLUDED.totp_secret_enc, role=EXCLUDED.role,"
            " totp_enabled=EXCLUDED.totp_enabled RETURNING id",
            (email, hash_password("a-very-long-password"), encrypt(secret),
             role, totp),
        ).fetchone()
    return str(row["id"]), secret


@pytest.fixture(scope="module")
def env():
    """A superadmin, a server with an agent credential, and an incident."""
    from app.crypto import encrypt
    from app.db import conn

    uid, secret = _make_user(f"jobs-admin-{secrets.token_hex(3)}@example.com",
                             role="superadmin")
    from app.db import one
    email = one("SELECT email FROM users WHERE id = %s", (uid,))["email"]
    client = _login(email, "a-very-long-password", secret)

    agent_secret = secrets.token_hex(32)
    with conn() as c:
        srv = c.execute(
            "INSERT INTO servers(hostname, os_family, status, trust)"
            " VALUES(%s,'rhel','active','trusted') RETURNING id",
            (f"jobs-host-{secrets.token_hex(3)}",),
        ).fetchone()
        c.execute(
            "INSERT INTO agent_credentials(server_id, secret_encrypted)"
            " VALUES(%s,%s)",
            (srv["id"], encrypt(agent_secret)),
        )
        inc = c.execute(
            "INSERT INTO incidents(server_id, title, severity, triage_score)"
            " VALUES(%s,'test incident','critical',90) RETURNING id",
            (srv["id"],),
        ).fetchone()

    return {
        "client": client, "user_id": uid, "email": email,
        "server_id": str(srv["id"]), "incident_id": str(inc["id"]),
        "agent_secret": agent_secret,
    }


def _agent_post(env, path, body, prefix="siaga"):
    """
    Sign like the executor does.

    `prefix` picks the header spelling. The default is the OLD one, which is
    deliberate: every existing test in this file therefore exercises the
    backward-compatibility path that a part-migrated fleet depends on, rather
    than only the spelling a current agent sends.
    """
    from fastapi.testclient import TestClient
    from app.main import app

    payload = json.dumps(body, separators=(",", ":"), sort_keys=True).encode()
    sig = hmac.new(bytes.fromhex(env["agent_secret"]), payload,
                   hashlib.sha256).hexdigest()
    agent = TestClient(_WithClientIP(app), base_url="https://testserver")
    return agent.post(path, content=payload, headers={
        "content-type": "application/json",
        f"x-{prefix}-server": env["server_id"],
        f"x-{prefix}-signature": sig,
    })


def _propose(env, action_id="hash_file", params=None, client=None):
    c = client or env["client"]
    return c.post("/api/v1/jobs", json={
        "server_id": env["server_id"],
        "action_id": action_id,
        "params": params if params is not None else {"path": "/etc/hostname"},
        "incident_id": env["incident_id"],
        "rationale": "test",
    })


# ---------------------------------------------------------------------------
# what may be proposed at all
# ---------------------------------------------------------------------------


def test_an_action_outside_the_registry_is_refused(env):
    r = _propose(env, "run_command", {"cmd": "id"})
    assert r.status_code == 400
    assert "unknown action" in r.text


@pytest.mark.parametrize("params", [
    {"path": "../../etc/shadow"},
    {"path": "relative"},
    {"path": "/tmp/x; rm -rf /"},
    {"path": "/tmp/x`id`"},
    {"path": "/etc/hostname", "extra": "surprise"},
    {},
])
def test_hostile_parameters_are_refused(env, params):
    assert _propose(env, "hash_file", params).status_code == 400


def test_proposing_does_not_approve(env):
    r = _propose(env)
    assert r.status_code == 201
    assert r.json()["status"] == "proposed"

    from app.db import one
    row = one("SELECT status, approved_by FROM action_jobs WHERE id = %s",
              (r.json()["id"],))
    assert row["status"] == "proposed" and row["approved_by"] is None


def test_a_job_cannot_be_attached_to_another_servers_incident(env):
    from app.db import conn

    with conn() as c:
        other = c.execute(
            "INSERT INTO servers(hostname, os_family, status, trust)"
            " VALUES(%s,'rhel','active','trusted') RETURNING id",
            (f"other-{secrets.token_hex(3)}",),
        ).fetchone()
        inc = c.execute(
            "INSERT INTO incidents(server_id, title, severity)"
            " VALUES(%s,'elsewhere','high') RETURNING id",
            (other["id"],),
        ).fetchone()

    r = env["client"].post("/api/v1/jobs", json={
        "server_id": env["server_id"], "action_id": "hash_file",
        "params": {"path": "/etc/hostname"}, "incident_id": str(inc["id"]),
    })
    assert r.status_code == 400


# ---------------------------------------------------------------------------
# approval
# ---------------------------------------------------------------------------


def test_an_unapproved_job_is_never_dispatched(env):
    """The whole point. A proposal sitting there must not reach an agent."""
    job_id = _propose(env).json()["id"]

    pulled = _agent_post(env, "/api/v1/jobs/pull", {"server_id": env["server_id"]})
    assert pulled.status_code == 200
    assert job_id not in [j["job"]["job_id"] for j in pulled.json()["jobs"]]


def test_approval_makes_a_job_collectable_exactly_once(env):
    job_id = _propose(env).json()["id"]
    assert env["client"].post(f"/api/v1/jobs/{job_id}/approve",
                              json={"note": None}).status_code == 200

    first = _agent_post(env, "/api/v1/jobs/pull", {"server_id": env["server_id"]})
    ids = [j["job"]["job_id"] for j in first.json()["jobs"]]
    assert job_id in ids

    # Collected once: the second pull must not hand it over again, or a job
    # could be executed twice by an agent that simply asks twice.
    second = _agent_post(env, "/api/v1/jobs/pull", {"server_id": env["server_id"]})
    assert job_id not in [j["job"]["job_id"] for j in second.json()["jobs"]]


def test_a_dispatched_job_is_signed_for_that_server(env):
    job_id = _propose(env).json()["id"]
    env["client"].post(f"/api/v1/jobs/{job_id}/approve", json={"note": None})

    item = next(
        j for j in _agent_post(env, "/api/v1/jobs/pull",
                               {"server_id": env["server_id"]}).json()["jobs"]
        if j["job"]["job_id"] == job_id
    )
    payload = json.dumps(item["job"], separators=(",", ":"), sort_keys=True).encode()
    expected = hmac.new(bytes.fromhex(env["agent_secret"]), payload,
                        hashlib.sha256).hexdigest()
    assert hmac.compare_digest(expected, item["signature"])
    assert item["job"]["server_id"] == env["server_id"]
    assert item["job"]["nonce"] and item["job"]["expires_at"]


def test_approving_twice_is_refused(env):
    job_id = _propose(env).json()["id"]
    assert env["client"].post(f"/api/v1/jobs/{job_id}/approve",
                              json={"note": None}).status_code == 200
    assert env["client"].post(f"/api/v1/jobs/{job_id}/approve",
                              json={"note": None}).status_code == 409


def test_approving_without_mfa_is_refused(env):
    """
    The database trigger says the same thing for destructive actions. This
    covers investigative ones too: an approval is only meaningful if the
    account that gave it could not be used by somebody who merely knows a
    password.
    """
    email = f"nomfa-{secrets.token_hex(3)}@example.com"
    uid, secret = _make_user(email, role="superadmin", totp=True)
    client = _login(email, "a-very-long-password", secret)

    job_id = _propose(env).json()["id"]

    from app.db import conn
    with conn() as c:
        c.execute("UPDATE users SET totp_enabled = false WHERE id = %s", (uid,))

    r = client.post(f"/api/v1/jobs/{job_id}/approve", json={"note": None})
    assert r.status_code == 403
    assert "MFA" in r.text


# ---------------------------------------------------------------------------
# destructive actions
# ---------------------------------------------------------------------------


def test_destructive_needs_a_second_pair_of_eyes(env):
    """
    One person deciding alone to kill a process on production is exactly the
    decision that benefits from someone else agreeing.
    """
    job_id = _propose(env, "kill_process", {"pid": 4242}).json()["id"]
    r = env["client"].post(f"/api/v1/jobs/{job_id}/approve", json={"note": None})
    assert r.status_code == 403
    assert "four_eyes" in r.text or "other than" in r.text


def test_a_second_superadmin_can_approve_a_destructive_job(env):
    email = f"approver-{secrets.token_hex(3)}@example.com"
    _make_user(email, role="superadmin")
    from app.db import one
    import pyotp
    from app.crypto import decrypt
    secret = decrypt(bytes(one("SELECT totp_secret_enc FROM users WHERE email = %s",
                               (email,))["totp_secret_enc"]))
    approver = _login(email, "a-very-long-password", secret)

    job_id = _propose(env, "kill_process", {"pid": 4242}).json()["id"]
    r = approver.post(f"/api/v1/jobs/{job_id}/approve", json={"note": None})
    assert r.status_code == 200, r.text

    row = one("SELECT status, approved_by FROM action_jobs WHERE id = %s", (job_id,))
    assert row["status"] == "approved" and row["approved_by"] is not None


def test_the_database_refuses_a_destructive_job_with_no_approver(env):
    """
    Not the endpoint — the database. A buggy endpoint, or an LLM output that
    somehow reached the approval path, is refused by the CHECK constraint.
    """
    import psycopg
    from app.db import conn

    job_id = _propose(env, "kill_process", {"pid": 4242}).json()["id"]
    with pytest.raises(psycopg.errors.CheckViolation):
        with conn() as c:
            c.execute(
                "UPDATE action_jobs SET status = 'approved' WHERE id = %s",
                (job_id,),
            )


def test_destructive_is_refused_entirely_when_switched_off(env, monkeypatch):
    from app.api import actions

    monkeypatch.setattr(actions, "destructive_enabled", lambda: False)
    r = _propose(env, "kill_process", {"pid": 4242})
    assert r.status_code == 403
    assert "destructive_disabled" in r.text


# ---------------------------------------------------------------------------
# immutability
# ---------------------------------------------------------------------------


def test_an_approved_job_cannot_change_what_it_does(env):
    """
    The approval is a person saying "run THIS on THAT server". If the action
    or its parameters could change afterwards, the approval would be
    transferable to something nobody agreed to.
    """
    import psycopg
    from app.db import conn

    job_id = _propose(env).json()["id"]
    env["client"].post(f"/api/v1/jobs/{job_id}/approve", json={"note": None})

    for column, value in (
        ("action_id", "kill_process"),
        ("params", json.dumps({"path": "/etc/shadow"})),
        ("kind", "destructive"),
    ):
        with pytest.raises(psycopg.errors.RaiseException):
            with conn() as c:
                c.execute(
                    f"UPDATE action_jobs SET {column} = %s WHERE id = %s",
                    (value, job_id),
                )


def test_a_finished_job_cannot_be_reopened(env):
    import psycopg
    from app.db import conn

    job_id = _propose(env).json()["id"]
    env["client"].post(f"/api/v1/jobs/{job_id}/cancel", json={"note": "changed my mind"})

    with pytest.raises(psycopg.errors.RaiseException):
        with conn() as c:
            c.execute("UPDATE action_jobs SET status = 'approved' WHERE id = %s",
                      (job_id,))


# ---------------------------------------------------------------------------
# results
# ---------------------------------------------------------------------------


def test_an_agent_can_only_report_on_its_own_jobs(env):
    """
    A compromised monitored server must not be able to write results onto
    another server's jobs — which would let it fabricate evidence about a
    machine it has nothing to do with.
    """
    from app.crypto import encrypt
    from app.db import conn

    job_id = _propose(env).json()["id"]
    env["client"].post(f"/api/v1/jobs/{job_id}/approve", json={"note": None})

    other_secret = secrets.token_hex(32)
    with conn() as c:
        other = c.execute(
            "INSERT INTO servers(hostname, os_family, status, trust)"
            " VALUES(%s,'rhel','active','trusted') RETURNING id",
            (f"impostor-{secrets.token_hex(3)}",),
        ).fetchone()
        c.execute("INSERT INTO agent_credentials(server_id, secret_encrypted)"
                  " VALUES(%s,%s)", (other["id"], encrypt(other_secret)))

    impostor = dict(env, server_id=str(other["id"]), agent_secret=other_secret)
    r = _agent_post(impostor, f"/api/v1/jobs/{job_id}/result",
                    {"ok": True, "result": {"faked": True}})
    assert r.status_code == 403


def test_an_unsigned_result_is_refused(env):
    from fastapi.testclient import TestClient
    from app.main import app

    job_id = _propose(env).json()["id"]
    anon = TestClient(app, base_url="https://testserver")
    assert anon.post(f"/api/v1/jobs/{job_id}/result",
                     json={"ok": True}).status_code == 401


def test_a_result_completes_the_job(env):
    from app.db import one

    job_id = _propose(env).json()["id"]
    env["client"].post(f"/api/v1/jobs/{job_id}/approve", json={"note": None})
    _agent_post(env, "/api/v1/jobs/pull", {"server_id": env["server_id"]})

    r = _agent_post(env, f"/api/v1/jobs/{job_id}/result", {
        "ok": True, "exit_code": 0,
        "result": {"sha256": "a" * 64, "size": 12},
    })
    assert r.status_code == 200

    row = one("SELECT status, result, exit_code FROM action_jobs WHERE id = %s",
              (job_id,))
    assert row["status"] == "succeeded"
    assert row["result"]["size"] == 12


def test_a_refusal_from_the_executor_is_recorded_not_hidden(env):
    """
    A job the server declined is something the operator needs to see. Silently
    dropping it would look identical to the agent being offline.
    """
    from app.db import one

    job_id = _propose(env).json()["id"]
    env["client"].post(f"/api/v1/jobs/{job_id}/approve", json={"note": None})
    _agent_post(env, "/api/v1/jobs/pull", {"server_id": env["server_id"]})

    _agent_post(env, f"/api/v1/jobs/{job_id}/result", {
        "ok": False, "exit_code": 126,
        "error": "destructive actions are not enabled on this server",
        "result": {"refused_by": "executor"},
    })
    row = one("SELECT status, error FROM action_jobs WHERE id = %s", (job_id,))
    assert row["status"] == "failed"
    assert "not enabled on this server" in row["error"]


def test_a_second_result_cannot_overwrite_the_first(env):
    """
    A terminal job is the record of something that happened on a server.
    Rewriting it is both a way to hide an action and a way to lose the only
    evidence it ran.
    """
    from app.db import one

    job_id = _propose(env).json()["id"]
    env["client"].post(f"/api/v1/jobs/{job_id}/approve", json={"note": None})
    _agent_post(env, "/api/v1/jobs/pull", {"server_id": env["server_id"]})

    _agent_post(env, f"/api/v1/jobs/{job_id}/result",
                {"ok": True, "result": {"first": True}})
    second = _agent_post(env, f"/api/v1/jobs/{job_id}/result",
                         {"ok": False, "result": {"second": True}})

    assert second.status_code == 200
    assert "ignored" in second.text
    row = one("SELECT status, result FROM action_jobs WHERE id = %s", (job_id,))
    assert row["status"] == "succeeded" and row["result"]["first"] is True


def test_an_oversized_result_is_truncated_not_stored(env):
    from app.api.actions import MAX_RESULT_BYTES
    from app.db import one

    job_id = _propose(env).json()["id"]
    env["client"].post(f"/api/v1/jobs/{job_id}/approve", json={"note": None})
    _agent_post(env, "/api/v1/jobs/pull", {"server_id": env["server_id"]})

    _agent_post(env, f"/api/v1/jobs/{job_id}/result", {
        "ok": True, "result": {"blob": "A" * (MAX_RESULT_BYTES + 5000)},
    })
    row = one("SELECT result FROM action_jobs WHERE id = %s", (job_id,))
    assert row["result"].get("truncated") is True


# ---------------------------------------------------------------------------
# expiry
# ---------------------------------------------------------------------------


def test_an_approval_that_sat_too_long_expires(env):
    """
    An approval is a decision about a server's state at a moment, and that
    state moves. A job approved an hour ago should not still be runnable.
    """
    from app.db import conn, one

    job_id = _propose(env).json()["id"]
    env["client"].post(f"/api/v1/jobs/{job_id}/approve", json={"note": None})

    with conn() as c:
        c.execute("UPDATE action_jobs SET expires_at = now() - interval '1 minute' "
                  "WHERE id = %s", (job_id,))

    pulled = _agent_post(env, "/api/v1/jobs/pull", {"server_id": env["server_id"]})
    assert job_id not in [j["job"]["job_id"] for j in pulled.json()["jobs"]]
    assert one("SELECT status FROM action_jobs WHERE id = %s",
               (job_id,))["status"] == "expired"


# ---------------------------------------------------------------------------
# both header spellings, end to end
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("prefix", ["siaga", "cygnus"])
def test_an_agent_can_pull_jobs_under_either_header_spelling(env, prefix):
    """
    A fleet does not convert in the same second. Until every host has run
    `cygnus_agent.py migrate`, some send x-siaga-* and some send x-cygnus-*,
    and refusing either locks out hosts the migration has not reached --
    including the ones whose migration failed and so need to keep reporting
    most of all.

    Safe to accept both because the header name is not a credential: the HMAC
    below is, and it is computed with this server's own secret. The name only
    says which secret to verify against.
    """
    job_id = _propose(env).json()["id"]
    # ApprovalRequest is a required body; without it this 422s and the job is
    # never approved, so the pull below returns an empty list under BOTH
    # spellings and looks like a header bug that is not there.
    assert env["client"].post(f"/api/v1/jobs/{job_id}/approve",
                              json={"note": None}).status_code == 200

    pulled = _agent_post(env, "/api/v1/jobs/pull",
                         {"server_id": env["server_id"]}, prefix=prefix)

    assert pulled.status_code == 200, pulled.text
    assert job_id in [j["job"]["job_id"] for j in pulled.json()["jobs"]]


def test_an_unsigned_request_is_refused_whatever_the_header_spelling(env):
    """Accepting two names must not mean accepting an unsigned body."""
    from fastapi.testclient import TestClient
    from app.main import app

    agent = TestClient(_WithClientIP(app), base_url="https://testserver")
    for prefix in ("siaga", "cygnus"):
        r = agent.post("/api/v1/jobs/pull", content=b"{}", headers={
            "content-type": "application/json",
            f"x-{prefix}-server": env["server_id"],
        })
        assert r.status_code == 401, f"{prefix}: {r.status_code}"
