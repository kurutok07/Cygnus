"""
Storing captured configuration, and reading it back.

The storage rules are where this phase can go quietly wrong. A snapshot
written per collection instead of per change turns one file into twenty
thousand rows a week; a blob reference written without the blob leaves a
diff that 500s months later; an empty config list treated as "every file was
deleted" raises the whole fleet at once the first time the stage fails.

Each of those is one line of SQL away and none of them is visible from
reading the endpoint.
"""
from __future__ import annotations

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
T0 = datetime(2026, 5, 1, tzinfo=timezone.utc)

SSHD_A = "Port 22\nPermitRootLogin no\nUsePAM yes\n"
SSHD_B = "Port 22\nPermitRootLogin yes\nUsePAM yes\n"


def _cf(path, content, **kw):
    """A ConfigFile as the agent would send it."""
    import hashlib

    from app.schemas.events import ConfigFile

    text = kw.pop("text_for_hash", content)
    return ConfigFile(
        path=path,
        sha256=hashlib.sha256(text.encode()).hexdigest(),
        size=kw.pop("size", len(text.encode())),
        mode=kw.pop("mode", 0o644),
        uid=kw.pop("uid", 0),
        gid=kw.pop("gid", 0),
        mtime=kw.pop("mtime", T0),
        content=content,
        **kw,
    )


def _hash(text):
    import hashlib

    return hashlib.sha256(text.encode()).hexdigest()


def _store(server_id, configs):
    from app.api.ingest import _store_configs
    from app.db import conn

    with conn() as c:
        _store_configs(c, server_id, configs)


def _live(server_id, path):
    from app.db import one

    return one(
        "SELECT *, encode(sha256,'hex') AS hex FROM config_snapshots"
        " WHERE server_id = %s AND path = %s AND superseded_at IS NULL",
        (server_id, path),
    )


def _all(server_id, path):
    from app.db import query

    return query(
        "SELECT *, encode(sha256,'hex') AS hex FROM config_snapshots"
        " WHERE server_id = %s AND path = %s ORDER BY captured_at",
        (server_id, path),
    )


@pytest.fixture
def host():
    from app.db import conn

    sid = str(uuid.uuid4())
    with conn() as c:
        c.execute(
            "INSERT INTO servers(id, hostname, display_name, os_family, status)"
            " VALUES(%s,%s,%s,'debian','active')",
            (sid, f"cfg-{TAG}-{sid[:6]}", "cfg"),
        )
    return sid


# ---------------------------------------------------------------------------
# storage
# ---------------------------------------------------------------------------


def test_a_capture_stores_the_text_once_and_a_reference(host):
    from app.db import one

    _store(host, [_cf("/etc/ssh/sshd_config", SSHD_A)])

    blob = one(
        "SELECT content, line_count, byte_length FROM config_blobs"
        " WHERE sha256 = decode(%s, 'hex')", (_hash(SSHD_A),))
    assert blob["content"] == SSHD_A
    assert blob["line_count"] == 3

    snap = _live(host, "/etc/ssh/sshd_config")
    assert snap["hex"] == _hash(SSHD_A)
    assert snap["gone_at"] is None


def test_an_unchanged_file_writes_no_new_snapshot(host):
    """
    One row per change, not per collection. A fleet at a ten-minute
    interval produces 144 collections a day per host; a row each would be
    half a million rows a year for a file nobody has touched since March,
    and the history view would be unusable.
    """
    _store(host, [_cf("/etc/ssh/sshd_config", SSHD_A)])
    first = _live(host, "/etc/ssh/sshd_config")

    _store(host, [_cf("/etc/ssh/sshd_config", SSHD_A)])
    again = _live(host, "/etc/ssh/sshd_config")

    assert len(_all(host, "/etc/ssh/sshd_config")) == 1
    assert again["id"] == first["id"]
    # ...but we know it is still there, which is a different fact from
    # "nobody has looked since March".
    assert again["last_seen_at"] >= first["last_seen_at"]


def test_a_change_supersedes_rather_than_overwrites(host):
    _store(host, [_cf("/etc/ssh/sshd_config", SSHD_A)])
    _store(host, [_cf("/etc/ssh/sshd_config", SSHD_B)])

    rows = _all(host, "/etc/ssh/sshd_config")
    assert len(rows) == 2
    old, new = rows
    assert old["superseded_at"] is not None
    assert new["superseded_at"] is None
    assert old["hex"] == _hash(SSHD_A)
    assert new["hex"] == _hash(SSHD_B)
    # The old text is still readable, which is the entire point.
    from app.db import one
    assert one("SELECT content FROM config_blobs WHERE sha256 = decode(%s,'hex')",
               (_hash(SSHD_A),))["content"] == SSHD_A


def test_a_metadata_only_change_is_still_a_change(host):
    """
    A config whose mode goes 600 -> 644 has not changed a byte and is still
    news: it is now readable by everyone on the host.
    """
    _store(host, [_cf("/etc/ssh/sshd_config", SSHD_A, mode=0o600)])
    _store(host, [_cf("/etc/ssh/sshd_config", SSHD_A, mode=0o644)])

    rows = _all(host, "/etc/ssh/sshd_config")
    assert len(rows) == 2
    assert rows[-1]["mode"] == 0o644


def test_content_is_omitted_when_the_control_plane_already_has_it(host):
    """
    The agent sends content only when its hash differs from what it last
    shipped, which is what keeps a megabyte of unchanged nginx off the wire
    every ten minutes. The snapshot still has to be written.
    """
    other = str(uuid.uuid4())
    from app.db import conn
    with conn() as c:
        c.execute(
            "INSERT INTO servers(id, hostname, display_name, os_family, status)"
            " VALUES(%s,%s,%s,'debian','active')",
            (other, f"cfg-other-{TAG}", "other"))

    _store(other, [_cf("/etc/nginx/nginx.conf", SSHD_A)])

    # This host reports the same hash with no content.
    cf = _cf("/etc/nginx/nginx.conf", None, text_for_hash=SSHD_A)
    _store(host, [cf])

    snap = _live(host, "/etc/nginx/nginx.conf")
    assert snap is not None
    assert snap["hex"] == _hash(SSHD_A)


def test_a_reference_to_a_blob_we_do_not_have_is_skipped(host):
    """
    The agent believes we hold this text and we do not -- a restored
    backup, a rebuilt control plane. Writing the snapshot anyway would give
    every later diff a dangling reference and a 500; writing nothing leaves
    the previous snapshot standing, which is honest, because we genuinely
    do not know what the file says now.
    """
    cf = _cf("/etc/hosts", None, text_for_hash="never seen " + TAG)
    _store(host, [cf])
    assert _live(host, "/etc/hosts") is None

    from app.db import one
    logged = one(
        "SELECT 1 FROM audit_log WHERE action = 'config.blob_missing'"
        " AND target_id = %s", (host,))
    assert logged, "a missing blob must be recorded, not silently dropped"


def test_a_path_that_stops_being_reported_is_marked_gone(host):
    _store(host, [
        _cf("/etc/ssh/sshd_config", SSHD_A),
        _cf("/etc/hosts", "127.0.0.1 localhost\n"),
    ])
    _store(host, [_cf("/etc/ssh/sshd_config", SSHD_A)])

    gone = _live(host, "/etc/hosts")
    assert gone["gone_at"] is not None
    # Still readable. A config file disappearing is a finding, and what it
    # used to say is what somebody will want.
    from app.db import one
    assert one(
        "SELECT content FROM config_blobs WHERE sha256 = decode(%s,'hex')",
        (_hash("127.0.0.1 localhost\n"),))["content"]


def test_an_empty_report_does_not_delete_the_world(host):
    """
    The stage failed, or capture was switched off. Treating that as "every
    file on this host was deleted" would raise the whole fleet at once the
    first time an agent could not read /etc.
    """
    _store(host, [_cf("/etc/ssh/sshd_config", SSHD_A)])
    _store(host, [])

    assert _live(host, "/etc/ssh/sshd_config")["gone_at"] is None


def test_a_file_that_comes_back_supersedes_the_gone_row(host):
    _store(host, [_cf("/etc/hosts", "127.0.0.1 localhost\n")])
    _store(host, [])                       # not gone: empty is not deletion
    _store(host, [_cf("/etc/ssh/sshd_config", SSHD_A)])   # now /etc/hosts is gone
    assert _live(host, "/etc/hosts")["gone_at"] is not None

    _store(host, [
        _cf("/etc/ssh/sshd_config", SSHD_A),
        _cf("/etc/hosts", "127.0.0.1 localhost\n"),
    ])
    live = _live(host, "/etc/hosts")
    assert live["gone_at"] is None
    assert len(_all(host, "/etc/hosts")) == 2


def test_identical_text_on_two_hosts_is_stored_once(host):
    from app.db import conn, one

    other = str(uuid.uuid4())
    with conn() as c:
        c.execute(
            "INSERT INTO servers(id, hostname, display_name, os_family, status)"
            " VALUES(%s,%s,%s,'debian','active')",
            (other, f"cfg-twin-{TAG}", "twin"))

    shared = "worker_processes auto;\n# " + TAG + "\n"
    _store(host, [_cf("/etc/nginx/nginx.conf", shared)])
    _store(other, [_cf("/etc/nginx/nginx.conf", shared)])

    n = one("SELECT count(*) AS n FROM config_blobs WHERE sha256 = decode(%s,'hex')",
            (_hash(shared),))
    assert n["n"] == 1


# ---------------------------------------------------------------------------
# reading it back
# ---------------------------------------------------------------------------


@pytest.fixture
def api(host):
    """A superadmin client, and two hosts that disagree about one file."""
    import pyotp
    from fastapi.testclient import TestClient

    from app.crypto import encrypt, hash_password
    from app.db import conn
    from app.main import app

    class _WithClientIP:
        def __init__(self, inner):
            self.inner = inner

        async def __call__(self, scope, receive, send):
            if scope.get("type") == "http":
                scope = dict(scope, client=("192.0.2.10", 5000))
            await self.inner(scope, receive, send)

    odd = str(uuid.uuid4())
    with conn() as c:
        c.execute(
            "INSERT INTO servers(id, hostname, display_name, os_family, status)"
            " VALUES(%s,%s,%s,'debian','active')",
            (odd, f"cfg-odd-{TAG}", "odd"))

    # Unique per test: `host` is function-scoped, so a shared path
    # accumulates a host per test in the run and the drift counts
    # climb with every one of them.
    path = f"/etc/ssh/sshd_config.d/{TAG}-{uuid.uuid4().hex[:6]}.conf"
    _store(host, [_cf(path, SSHD_A)])
    _store(odd, [_cf(path, SSHD_B)])

    email = f"cfg-{TAG}@example.com"
    secret = pyotp.random_base32()
    with conn() as c:
        c.execute(
            "INSERT INTO users(email, password_hash, totp_secret_enc, role,"
            " totp_enabled, activated_at)"
            " VALUES(%s,%s,%s,'superadmin',true,now())"
            " ON CONFLICT (email) DO UPDATE SET"
            " password_hash=EXCLUDED.password_hash,"
            " totp_secret_enc=EXCLUDED.totp_secret_enc",
            (email, hash_password("a-very-long-password"), encrypt(secret)))

    client = TestClient(_WithClientIP(app), base_url="https://testserver")
    r = client.post("/api/v1/auth/login", json={
        "email": email, "password": "a-very-long-password",
        "totp_code": pyotp.TOTP(secret).now()})
    assert r.status_code == 200, r.text
    return {"client": client, "a": host, "odd": odd, "path": path}


def test_a_host_lists_what_was_captured(api):
    r = api["client"].get(f"/api/v1/servers/{api['a']}/configs")
    assert r.status_code == 200, r.text
    mine = [c for c in r.json()["configs"] if c["path"] == api["path"]]
    assert len(mine) == 1
    assert mine[0]["mode"] == "0o644"
    assert mine[0]["versions"] == 1


def test_the_diff_says_what_changed_and_what_it_means(api):
    cl = api["client"]
    a = cl.get(f"/api/v1/servers/{api['a']}/configs").json()["configs"]
    b = cl.get(f"/api/v1/servers/{api['odd']}/configs").json()["configs"]
    sa = [c for c in a if c["path"] == api["path"]][0]["snapshot_id"]
    sb = [c for c in b if c["path"] == api["path"]][0]["snapshot_id"]

    r = cl.get("/api/v1/config-diff", params={"before": sa, "after": sb})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["same_path"]
    assert "PermitRootLogin" in body["diff"]
    assert [n["code"] for n in body["notable"]] == ["sshd_weakened"]


def test_drift_groups_hosts_by_what_the_file_actually_says(api):
    r = api["client"].get("/api/v1/config-drift", params={"path": api["path"]})
    assert r.status_code == 200, r.text
    groups = r.json()["groups"]
    assert len(groups) == 2
    assert sum(g["hosts"] for g in groups) == 2
    # Every other host in the fleet has no copy of this file at all, which
    # is a different finding from disagreeing about its contents.
    assert isinstance(r.json()["without_it"], list)


def test_the_path_list_flags_what_is_drifting(api):
    r = api["client"].get("/api/v1/config-paths", params={"only_drifted": True})
    assert r.status_code == 200, r.text
    mine = [p for p in r.json()["paths"] if p["path"] == api["path"]]
    assert len(mine) == 1
    assert mine[0]["versions"] == 2
    assert mine[0]["hosts"] == 2
    assert mine[0]["drifted"] is True


def test_config_reads_are_scoped(api, monkeypatch):
    """
    A config file names the hosts it serves, the ports it listens on and
    who may log in. It is at least as sensitive as the event list, and the
    aggregate queries have to be scoped the same way.
    """
    monkeypatch.setattr(
        "app.api.configs.visible_servers",
        lambda user, resource, verb="read": [api["a"]],
    )
    cl = api["client"]

    drift = cl.get("/api/v1/config-drift", params={"path": api["path"]}).json()
    assert sum(g["hosts"] for g in drift["groups"]) == 1

    paths = cl.get("/api/v1/config-paths").json()["paths"]
    mine = [p for p in paths if p["path"] == api["path"]][0]
    assert mine["hosts"] == 1
    assert mine["versions"] == 1
    assert mine["drifted"] is False

    hist = cl.get("/api/v1/config-history", params={
        "server_id": api["odd"], "path": api["path"]})
    assert hist.status_code == 404
