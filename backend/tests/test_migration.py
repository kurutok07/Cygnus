"""
Migrating a siaga-era install to Cygnus, in place.

WHY THESE TESTS ARE THE POINT OF THE WHOLE FEATURE

The tempting way to rename a product is uninstall-then-reinstall. The old
uninstall.sh ends with `rm -rf /opt/siaga /etc/siaga /var/lib/siaga`, which
deletes agent.conf -- this server's id and HMAC secret -- and state.db, which
holds everything the agent has learned about this host. A reinstall enrols
afresh, and on a fleet that costs:

  * a new server_id per host, so every machine appears twice in the dashboard
    and its incident history detaches from the box it belongs to
  * a restarted observation window, so nothing is scored anywhere for
    CYGNUS_OBSERVATION_HOURS -- 48 by default
  * a baseline rebuilt from nothing, which on a host that is ALREADY
    compromised records the attacker as normal, permanently
  * a reset webroot inventory, so an existing webshell is absorbed as part
    of the new normal rather than reported

So what is asserted below is mostly the absence of those: the same server_id,
the same secret, the same state database, the administrator's own executor
setting, and a rollback that leaves the old agent running when anything fails.
"""
from __future__ import annotations

import configparser
import importlib.util
import os
import pathlib
import sqlite3

import pytest

AGENT_PATH = pathlib.Path(__file__).resolve().parents[2] / "agent" / "cygnus_agent.py"


@pytest.fixture(scope="module")
def agent():
    spec = importlib.util.spec_from_file_location(
        "cygnus_agent_migration_under_test", AGENT_PATH
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SERVER_ID = "11111111-2222-3333-4444-555555555555"
SECRET = "a" * 64


def _write_legacy(root: pathlib.Path, *, destructive: bool = False) -> dict:
    """A plausible siaga-era install: config, executor opt-in, state."""
    conf_dir = root / "etc" / "siaga"
    state_dir = root / "var" / "lib" / "siaga"
    conf_dir.mkdir(parents=True)
    state_dir.mkdir(parents=True)

    cp = configparser.ConfigParser()
    cp["agent"] = {
        "endpoint": "https://cygnus.example.test",
        "server_id": SERVER_ID,
        "secret": SECRET,
    }
    with open(conf_dir / "agent.conf", "w") as fh:
        cp.write(fh)

    (conf_dir / "executor.conf").write_text(
        "[executor]\nallow_destructive = %s\n" % ("true" if destructive else "false")
    )

    # Learned state. One row is enough to prove the database crossed over
    # rather than being recreated empty.
    db = sqlite3.connect(state_dir / "state.db")
    db.execute("CREATE TABLE kv (key TEXT PRIMARY KEY, value TEXT)")
    db.execute("INSERT INTO kv VALUES ('baseline_marker', 'learned-on-this-host')")
    db.commit()
    db.close()

    return {"conf_dir": conf_dir, "state_dir": state_dir}


@pytest.fixture
def staged(agent, tmp_path, monkeypatch):
    """
    Redirect every path the migration touches into tmp_path.

    cmd_migrate reads these as module globals at call time, so patching them
    here is enough -- except for Config, whose `path` default was bound to the
    original CONFIG_PATH when the class was created. That one is wrapped.
    """
    legacy = _write_legacy(tmp_path)
    new_conf = tmp_path / "etc" / "cygnus" / "agent.conf"
    new_state = tmp_path / "var" / "lib" / "cygnus" / "state.db"

    monkeypatch.setattr(agent, "LEGACY_CONFIG_DIR", str(legacy["conf_dir"]))
    monkeypatch.setattr(agent, "LEGACY_STATE_DIR", str(legacy["state_dir"]))
    monkeypatch.setattr(agent, "CONFIG_PATH", str(new_conf))
    monkeypatch.setattr(agent, "STATE_DIR", str(new_state.parent))
    monkeypatch.setattr(agent, "STATE_DB", str(new_state))

    # The cron branch, so nothing shells out to systemctl in a test.
    cron = tmp_path / "etc" / "cron.d"
    cron.mkdir(parents=True)
    (cron / "siaga-agent").write_text("*/10 * * * * root /opt/siaga/siaga_agent.py run\n")
    monkeypatch.setattr(agent, "LEGACY_CRON", (str(cron / "siaga-agent"),))
    monkeypatch.setattr(agent, "_systemd", lambda: False)

    # Unix-only, and absent on the machine this is often edited from.
    monkeypatch.setattr(agent.os, "geteuid", lambda: 0, raising=False)

    real_config = agent.Config
    monkeypatch.setattr(agent, "Config", lambda *a, **k: real_config(agent.CONFIG_PATH))

    return {"new_conf": new_conf, "new_state": new_state, **legacy}


class _Args:
    def __init__(self, dry_run: bool = False):
        self.dry_run = dry_run


def _ping_ok(cfg, path, body, secret):
    assert path == "/api/v1/ping", f"migration verified with {path}, not a ping"
    return {"ok": True, "server_id": SERVER_ID}


# ---------------------------------------------------------------------------
# the happy path
# ---------------------------------------------------------------------------


def test_migrate_carries_identity_and_learned_state_across(agent, staged, monkeypatch):
    monkeypatch.setattr(agent, "post_json", _ping_ok)

    assert agent.cmd_migrate(_Args()) == 0

    cp = configparser.ConfigParser()
    cp.read(staged["new_conf"])
    # The two values that decide whether this is the same server or a new one.
    assert cp.get("agent", "server_id") == SERVER_ID
    assert cp.get("agent", "secret") == SECRET
    assert cp.get("agent", "endpoint") == "https://cygnus.example.test"

    # The baseline came with it, so no new observation window and no
    # re-learning of a host that may already be compromised.
    db = sqlite3.connect(staged["new_state"])
    try:
        row = db.execute(
            "SELECT value FROM kv WHERE key = 'baseline_marker'"
        ).fetchone()
    finally:
        db.close()
    assert row and row[0] == "learned-on-this-host"


def test_the_old_install_is_disabled_but_not_deleted(agent, staged, monkeypatch):
    """
    A migration you cannot undo is one nobody should run on forty servers.
    The old config and state stay on disk; only the schedule is taken away.
    """
    monkeypatch.setattr(agent, "post_json", _ping_ok)
    assert agent.cmd_migrate(_Args()) == 0

    assert (staged["conf_dir"] / "agent.conf").exists(), "legacy config was deleted"
    assert (staged["state_dir"] / "state.db").exists(), "legacy state was deleted"
    # The schedule is what stops.
    assert not pathlib.Path(agent.LEGACY_CRON[0]).exists()
    assert pathlib.Path(agent.LEGACY_CRON[0] + ".migrated").exists()


def test_the_administrators_destructive_setting_is_preserved(agent, tmp_path,
                                                             monkeypatch):
    """
    executor.conf records what the administrator of THIS machine decided about
    destructive actions, and install.sh promises never to overwrite it. A
    migration that recreated it at the default would silently revert that --
    in the safe direction, but still a decision taken away from whoever made
    it on the box.
    """
    legacy = _write_legacy(tmp_path, destructive=True)
    new_conf = tmp_path / "etc" / "cygnus" / "agent.conf"

    monkeypatch.setattr(agent, "LEGACY_CONFIG_DIR", str(legacy["conf_dir"]))
    monkeypatch.setattr(agent, "LEGACY_STATE_DIR", str(legacy["state_dir"]))
    monkeypatch.setattr(agent, "CONFIG_PATH", str(new_conf))
    monkeypatch.setattr(agent, "STATE_DIR", str(tmp_path / "var" / "lib" / "cygnus"))
    monkeypatch.setattr(agent, "STATE_DB",
                        str(tmp_path / "var" / "lib" / "cygnus" / "state.db"))
    monkeypatch.setattr(agent, "LEGACY_CRON", ())
    monkeypatch.setattr(agent, "_systemd", lambda: False)
    monkeypatch.setattr(agent.os, "geteuid", lambda: 0, raising=False)
    real_config = agent.Config
    monkeypatch.setattr(agent, "Config", lambda *a, **k: real_config(agent.CONFIG_PATH))
    monkeypatch.setattr(agent, "post_json", _ping_ok)

    assert agent.cmd_migrate(_Args()) == 0

    carried = (new_conf.parent / "executor.conf").read_text()
    assert "allow_destructive = true" in carried


# ---------------------------------------------------------------------------
# refusals
# ---------------------------------------------------------------------------


def test_migrate_does_nothing_when_there_is_no_legacy_install(agent, tmp_path,
                                                              monkeypatch):
    monkeypatch.setattr(agent, "LEGACY_CONFIG_DIR", str(tmp_path / "absent"))
    monkeypatch.setattr(agent, "CONFIG_PATH", str(tmp_path / "etc" / "cygnus" / "agent.conf"))
    monkeypatch.setattr(agent.os, "geteuid", lambda: 0, raising=False)
    assert agent.cmd_migrate(_Args()) == 2


def test_migrate_refuses_to_run_twice(agent, staged, monkeypatch):
    """
    The second run must not overwrite a working config with a stale copy of
    the one it replaced -- which, after the first migration, is what the
    legacy file has become.
    """
    monkeypatch.setattr(agent, "post_json", _ping_ok)
    assert agent.cmd_migrate(_Args()) == 0
    staged["new_conf"].write_text("[agent]\nserver_id = do-not-clobber\n")

    assert agent.cmd_migrate(_Args()) == 2
    assert "do-not-clobber" in staged["new_conf"].read_text()


def test_dry_run_changes_nothing(agent, staged, monkeypatch):
    def _never(*a, **k):
        raise AssertionError("a dry run must not contact the control plane")

    monkeypatch.setattr(agent, "post_json", _never)
    assert agent.cmd_migrate(_Args(dry_run=True)) == 0
    assert not staged["new_conf"].exists()
    assert pathlib.Path(agent.LEGACY_CRON[0]).exists(), "dry run stopped the old agent"


# ---------------------------------------------------------------------------
# rollback
# ---------------------------------------------------------------------------


def test_a_rejected_credential_rolls_back_and_restarts_the_old_agent(
    agent, staged, monkeypatch
):
    """
    The failure that matters. If the control plane does not accept the
    migrated credential, this host must end the attempt exactly as it began
    it -- still monitored by the old agent -- rather than half-migrated and
    reporting to nobody.
    """
    def _rejected(*a, **k):
        raise RuntimeError("401 unknown or revoked agent")

    monkeypatch.setattr(agent, "post_json", _rejected)

    assert agent.cmd_migrate(_Args()) == 1
    assert not staged["new_conf"].exists(), "a failed migration left its config behind"
    assert pathlib.Path(agent.LEGACY_CRON[0]).exists(), "the old agent was not restarted"
    assert (staged["conf_dir"] / "agent.conf").exists()


def test_a_ping_answering_for_another_server_rolls_back(agent, staged, monkeypatch):
    """
    A 200 is not enough. If the control plane answers for a different
    server_id, the credential did not carry across the way it looked like it
    did, and continuing would attach this host's evidence to another machine.
    """
    monkeypatch.setattr(
        agent, "post_json",
        lambda *a, **k: {"ok": True, "server_id": "99999999-0000-0000-0000-000000000000"},
    )
    assert agent.cmd_migrate(_Args()) == 1
    assert not staged["new_conf"].exists()
    assert pathlib.Path(agent.LEGACY_CRON[0]).exists()


# ---------------------------------------------------------------------------
# continuity of exec collection across the rename
# ---------------------------------------------------------------------------


AUDIT_TEMPLATE = (
    'type=SYSCALL msg=audit(1726761600.123:456): arch=c000003e syscall=59 '
    'success=yes exit=0 items=2 ppid=1234 pid=5678 auid=1000 uid=0 gid=0 '
    'comm="curl" exe="/usr/bin/curl" key="{key}"\n'
    'type=EXECVE msg=audit(1726761600.123:456): argc=2 a0="curl" a1="http://x/y"\n'
)


@pytest.mark.parametrize("key", ["cygnus_exec", "siaga_exec"])
def test_both_audit_rule_keys_are_still_read(agent, key):
    """
    The auditd rule is loaded by a separate privileged script, so a host that
    upgrades the agent still has the OLD rule in the kernel emitting
    key="siaga_exec" until somebody re-runs enable-auditd.sh.

    If only the new key matched, exec collection on every upgraded host would
    drop to zero and the agent would report idle:no_matching_records -- which
    is indistinguishable from "auditd was never set up here". A fleet-wide
    blind spot that looks like a configuration gap nobody introduced.
    """
    recs = list(agent.parse_audit_execs(AUDIT_TEMPLATE.format(key=key).splitlines()))
    assert len(recs) == 1, f"records keyed {key} were dropped"
    assert recs[0]["comm"] == "curl"


def test_somebody_elses_audit_rule_is_still_ignored(agent):
    """Accepting two keys must not mean accepting every key on the box."""
    text = AUDIT_TEMPLATE.format(key="some_compliance_baseline")
    assert list(agent.parse_audit_execs(text.splitlines())) == []


def test_a_single_key_can_still_be_pinned_by_a_caller(agent):
    """The old string form of want_key keeps working."""
    text = AUDIT_TEMPLATE.format(key="siaga_exec")
    assert list(agent.parse_audit_execs(text.splitlines(), want_key="cygnus_exec")) == []
    assert len(list(agent.parse_audit_execs(text.splitlines(), want_key="siaga_exec"))) == 1


# ---------------------------------------------------------------------------
# the agent sends the new header spelling
# ---------------------------------------------------------------------------


def test_the_agent_signs_with_the_cygnus_headers(agent, monkeypatch, tmp_path):
    """
    The control plane accepts both spellings; the agent only sends the new
    one. Checked because a half-renamed header pair -- server under one
    spelling, signature under the other -- authenticates as nothing and is
    invisible until a fleet stops reporting.
    """
    captured = {}

    class _Resp:
        def read(self):
            return b"{}"

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def _urlopen(req, **kw):
        captured["headers"] = {k.lower(): v for k, v in req.header_items()}
        return _Resp()

    conf = tmp_path / "agent.conf"
    cp = configparser.ConfigParser()
    cp["agent"] = {"endpoint": "https://cygnus.example.test",
                   "server_id": SERVER_ID, "secret": SECRET}
    with open(conf, "w") as fh:
        cp.write(fh)

    monkeypatch.setattr(agent.urllib.request, "urlopen", _urlopen)
    cfg = agent.Config(str(conf))
    agent.post_json(cfg, "/api/v1/ingest", {"hello": "world"}, SECRET)

    h = captured["headers"]
    assert h.get("x-cygnus-server") == SERVER_ID
    assert "x-cygnus-signature" in h
    assert h.get("user-agent", "").startswith("cygnus-agent/")
    assert "x-siaga-server" not in h and "x-siaga-signature" not in h


# ---------------------------------------------------------------------------
# the control plane accepts both spellings
# ---------------------------------------------------------------------------
#
# Tested against the dependency directly rather than through an endpoint, so
# it runs without Postgres. The DB-backed agent tests in test_action_jobs.py
# still send x-siaga-* and are themselves the backward-compatibility proof.


def test_control_plane_reads_the_new_header_spelling():
    from app.api.deps import agent_identity

    assert agent_identity(
        x_cygnus_server="s1", x_cygnus_signature="sig1",
        x_siaga_server=None, x_siaga_signature=None,
    ) == ("s1", "sig1")


def test_control_plane_still_reads_the_old_header_spelling():
    """
    A fleet does not convert in the same second. Dropping this locks out every
    host not yet reached -- including the ones whose migration failed and
    which therefore need to keep reporting most of all.
    """
    from app.api.deps import agent_identity

    assert agent_identity(
        x_cygnus_server=None, x_cygnus_signature=None,
        x_siaga_server="s2", x_siaga_signature="sig2",
    ) == ("s2", "sig2")


def test_the_new_spelling_wins_when_both_are_sent():
    from app.api.deps import agent_identity

    assert agent_identity(
        x_cygnus_server="new", x_cygnus_signature="newsig",
        x_siaga_server="old", x_siaga_signature="oldsig",
    ) == ("new", "newsig")


def test_no_headers_means_no_identity():
    """_authenticated_body turns this into a 401 rather than trusting a body."""
    from app.api.deps import agent_identity

    assert agent_identity(
        x_cygnus_server=None, x_cygnus_signature=None,
        x_siaga_server=None, x_siaga_signature=None,
    ) == (None, None)


# ---------------------------------------------------------------------------
# the cookie name, which must be defined exactly once
# ---------------------------------------------------------------------------


def test_the_session_cookie_has_a_single_definition():
    """
    Renaming the session cookie broke authentication completely, and every
    test that could have caught it needed a database it did not have.

    auth.py set one literal and deps.current_user read another, so login
    returned 200 and set a cookie no route would accept -- a dashboard that
    takes your password and then behaves as though you never signed in. This
    costs nothing and runs without Postgres.
    """
    from app.api import auth, deps

    assert auth.COOKIE == deps.SESSION_COOKIE
    assert auth.COOKIE is deps.SESSION_COOKIE, (
        "auth.COOKIE must be imported from deps, not re-declared with the "
        "same value -- an equal copy drifts the next time one is edited"
    )


def test_no_module_hardcodes_the_cookie_name():
    """One definition, enforced against the source rather than trusted."""
    import pathlib as _p

    app_dir = _p.Path(__file__).resolve().parents[1] / "app"
    offenders = []
    for py in app_dir.rglob("*.py"):
        text = py.read_text(encoding="utf-8")
        for literal in ('"cygnus_session"', '"siaga_session"'):
            if literal in text and py.name != "deps.py":
                offenders.append(f"{py.relative_to(app_dir)}: {literal}")
    assert not offenders, f"cookie name hardcoded outside deps.py: {offenders}"
