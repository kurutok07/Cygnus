"""
Config capture: what the agent refuses to send, and what it redacts.

This is the most dangerous code added to the agent. Everything else it does
is read a fact and report it; this reads a file and ships the contents. Get
it wrong once and a compromise of the control plane becomes a compromise of
every credential on every monitored host -- which is the one property the
whole design is arranged around not having.

So the refusals are tested first and hardest, and they are tested against
the real module rather than against a description of it. None of this needs
a database: a rule that can only be checked with Postgres running is a rule
nobody checks.
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import sys
import tempfile

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
AGENT_PATH = ROOT / "agent" / "cygnus_agent.py"

if not AGENT_PATH.exists():
    pytest.skip("agent source not present in this image", allow_module_level=True)


def _load():
    # Config and state paths that do not exist, so importing the module
    # cannot pick up a real server's enrolment or touch its state.
    os.environ.setdefault("CYGNUS_CONFIG", "/nonexistent-cygnus-agent.conf")
    os.environ.setdefault(
        "CYGNUS_STATE_DIR", tempfile.mkdtemp(prefix="cygnus-agent-test-")
    )
    spec = importlib.util.spec_from_file_location(
        "cygnus_agent_under_test", AGENT_PATH
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


ag = _load()

posix_only = pytest.mark.skipif(
    os.name == "nt", reason="needs POSIX paths and symlinks"
)


# ---------------------------------------------------------------------------
# the two lists are not the same list
# ---------------------------------------------------------------------------


def test_shadow_is_watched_and_never_captured():
    """
    The single most important assertion in this phase.

    /etc/shadow is on the file-integrity watch list, because a change to it
    is worth knowing about. Capture sends content. If one list served both
    purposes -- and the obvious implementation reuses watch_paths, because
    it is right there and already covers /etc -- every password hash on
    every monitored host would be sitting in the control plane's database.
    """
    assert "/etc/shadow" in ag.DEFAULT_WATCH_PATHS, (
        "shadow is no longer watched for integrity, which is a separate "
        "regression from the one this test is about"
    )
    assert "/etc/shadow" not in ag.DEFAULT_CONFIG_PATHS
    assert ag.config_capture_refused("/etc/shadow") is not None


@posix_only
def test_no_capture_path_is_a_credential_file():
    """
    POSIX only: realpath() on Windows turns /etc/ssh/sshd_config into
    D:\etc\ssh\sshd_config, which is correctly refused for being outside
    the roots and tells us nothing. The agent only runs on Linux; CI does
    too, so this runs where it means something.

    Every default capture path, run through the refusal rules.

    A path that ships by default and is then refused at runtime is a
    contradiction: either the rule is wrong or the default is. Catching it
    here rather than in a log line on forty hosts.
    """
    for pattern in ag.DEFAULT_CONFIG_PATHS:
        # Patterns, not paths: check a plausible expansion of each.
        sample = pattern.replace("*", "example")
        reason = ag.config_capture_refused(sample)
        assert reason is None, f"{pattern} would be refused: {reason}"


@posix_only
@pytest.mark.parametrize("path", [
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/security/opasswd",
    "/etc/ssl/private/server.key",
    "/etc/ssl/certs/bundle.pem",
    "/etc/ssh/ssh_host_ed25519_key",
    "/etc/app/.env",
    "/etc/nginx/.htpasswd",
    "/etc/pki/tls/private/x.p12",
])
def test_credential_shaped_paths_are_refused(path):
    assert ag.config_capture_refused(path) is not None, path


@posix_only
@pytest.mark.parametrize("path", [
    "/home/student/public_html/wp-config.php",
    "/root/.ssh/authorized_keys",
    "/var/www/html/.env",
    "/srv/app/config.yml",
    "/proc/self/environ",
    "/tmp/anything",
])
def test_paths_outside_the_capture_roots_are_refused(path):
    """
    The roots are the primary control. Enumerating dangerous filenames is a
    losing game -- there is always another one -- so capture is confined to
    system configuration and everything else is refused by construction.
    """
    reason = ag.config_capture_refused(path)
    assert reason is not None, path
    assert "capture roots" in reason or "never-capture" in reason


@posix_only
def test_a_symlink_into_a_refused_file_is_refused(tmp_path):
    """
    A filename list walks straight through a symlink.

    Somebody who can write /etc/nginx/conf.d can point a .conf at
    /etc/shadow, and a refusal that only looked at the configured path
    would read it, redact nothing -- a shadow line has no directive name --
    and ship it.
    """
    target = tmp_path / "secret"
    target.write_text("root:$6$deadbeef:19000:0:99999:7:::\n")
    link = tmp_path / "innocent.conf"
    link.symlink_to(target)

    # Refused for being outside /etc once resolved, which is the same rule
    # that catches the /etc/shadow case on a real host.
    assert ag.config_capture_refused(str(link)) is not None


@posix_only
def test_the_resolved_path_is_what_is_judged(monkeypatch, tmp_path):
    """
    The link above is refused because tmp_path is outside the roots, which
    would also be true without resolution. This pins the actual property:
    a link whose own path is acceptable and whose target is not.
    """
    real_refuse = ag.config_capture_refused

    etc = tmp_path / "etc"
    etc.mkdir()
    shadow = etc / "shadow"
    shadow.write_text("root:$6$x:19000:0:99999:7:::\n")
    link = etc / "nginx.conf"
    link.symlink_to(shadow)

    # Pretend this tmp tree is /etc, so the only thing that can refuse the
    # link is the resolution of its target.
    monkeypatch.setattr(ag, "CONFIG_ROOTS", (str(etc) + "/",))
    monkeypatch.setattr(
        ag, "CONFIG_REFUSE_EXACT", frozenset({str(shadow)})
    )
    reason = real_refuse(str(link))
    assert reason is not None
    assert str(shadow) in reason


# ---------------------------------------------------------------------------
# redaction
# ---------------------------------------------------------------------------


def test_a_password_value_never_survives_redaction():
    text = "user admin\npassword hunter2seventeen\nport 8080\n"
    out, n = ag.redact_config(text)
    assert "hunter2seventeen" not in out
    assert n == 1
    assert "port 8080" in out          # untouched
    assert "user admin" in out


def test_a_rotated_secret_is_visible_as_a_change():
    """
    The reason the marker carries a digest.

    Without it, redacting both sides produces identical text and the one
    config change an operator most wants to see -- the credential changed
    and nobody said so -- becomes invisible in the diff.
    """
    a, _ = ag.redact_config("db_password old-value\n")
    b, _ = ag.redact_config("db_password new-value\n")
    c, _ = ag.redact_config("db_password old-value\n")
    assert a != b
    assert a == c


def test_the_marker_does_not_carry_the_secret():
    out, _ = ag.redact_config("api_key SUPERSECRETVALUE\n")
    assert "SUPERSECRET" not in out
    # Eight hex characters. Enough to differ, too little to attack offline.
    assert "<redacted:" in out
    marker = out.split("<redacted:")[1].split(">")[0]
    assert len(marker) == 8
    assert all(ch in "0123456789abcdef" for ch in marker)


def test_a_key_path_is_not_redacted():
    """
    Over-redaction destroys what the diff is for.

    ssl_certificate_key names a FILE. Knowing which key a vhost uses, and
    seeing it change, is exactly the kind of thing this feature exists to
    show; the path is not the key.
    """
    out, n = ag.redact_config("    ssl_certificate_key /etc/ssl/site.key;\n")
    assert "/etc/ssl/site.key" in out
    assert n == 0


def test_an_inline_private_key_is_dropped_whole():
    text = (
        "cert /etc/ssl/a.crt\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n"
        "yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy\n"
        "-----END RSA PRIVATE KEY-----\n"
        "listen 443\n"
    )
    out, n = ag.redact_config(text)
    assert "MIIEow" not in out
    assert "yyyyyy" not in out
    assert "listen 443" in out
    assert "cert /etc/ssl/a.crt" in out
    assert n == 1


def test_an_unterminated_private_key_block_does_not_leak_its_tail():
    """
    Truncation at MAX_CONFIG_BYTES can cut a PEM block in half. Falling out
    of the block at end-of-text would let the next capture -- or a reader of
    this one -- see the remaining lines.
    """
    text = "-----BEGIN PRIVATE KEY-----\nAAAAAAAAAAAAAAAAAAAA\n"
    out, n = ag.redact_config(text)
    assert "AAAAAAAA" not in out
    assert n >= 1


def test_redaction_leaves_ordinary_config_alone():
    text = (
        "server {\n"
        "    listen 80;\n"
        "    root /var/www/html;\n"
        "    location / { try_files $uri =404; }\n"
        "}\n"
    )
    out, n = ag.redact_config(text)
    assert out == text
    assert n == 0


# ---------------------------------------------------------------------------
# the caps agree with the server's
# ---------------------------------------------------------------------------


def test_the_agent_and_the_server_agree_on_the_caps():
    """
    The server's caps are what actually reject a collection. If the agent's
    are larger it builds bodies that are refused -- a 422, which this
    system discards rather than retries, so the collection is simply lost.
    """
    from app.schemas.events import MAX_CONFIG_BYTES, MAX_CONFIG_FILES

    assert ag.MAX_CONFIG_BYTES == MAX_CONFIG_BYTES
    assert ag.MAX_CONFIG_FILES == MAX_CONFIG_FILES


def test_the_agent_will_not_send_configs_before_the_server_asks():
    """
    Collection forbids unknown keys, so an agent newer than its control
    plane that sent `configs` -- even an empty list -- would have every
    collection rejected with a 422 and discarded while reporting success.
    That exact failure happened in 0.4.1 with a health field.

    Source-level, because exercising it needs a full agent run. The two
    halves checked here are the ones a refactor would quietly drop.
    """
    src = AGENT_PATH.read_text(encoding="utf-8")
    assert 'body["configs"] = self.configs' in src, (
        "the configs key is no longer added conditionally"
    )
    assert 'self.state.server_accepts("configs")' in src
    assert "state.record_accepts(resp.get(\"accepts\"))" in src, (
        "ship() no longer learns what the control plane accepts, so the "
        "capability can never turn on"
    )


def test_the_server_advertises_what_it_accepts():
    from app.api.ingest import ACCEPTS

    assert "configs" in ACCEPTS


# ---------------------------------------------------------------------------
# symlinks into system-managed directories
# ---------------------------------------------------------------------------


@posix_only
def test_a_link_out_of_the_system_directories_is_still_refused(monkeypatch, tmp_path):
    """
    The exception is narrow, and this is what it must not become.

    The symlink rule exists because somebody who can write into
    /etc/nginx/conf.d can point a .conf at a file they cannot read and have
    the agent -- which is root -- read it for them. Widening the resolved
    path to "anywhere" would hand that back.
    """
    etc = tmp_path / "etc"
    etc.mkdir()
    secret = tmp_path / "elsewhere.txt"
    secret.write_text("not for you\n")
    link = etc / "innocent.conf"
    link.symlink_to(secret)

    monkeypatch.setattr(ag, "CONFIG_ROOTS", (str(etc) + "/",))
    assert ag.config_capture_refused(str(link)) is not None


@pytest.mark.parametrize("path,target,captured", [
    # The case that broke: resolv.conf is a link into /run on every
    # systemd-resolved host, which is most of them.
    ("/etc/resolv.conf", "/run/systemd/resolve/stub-resolv.conf", True),
    # A plain file is unaffected.
    ("/etc/ssh/sshd_config", "/etc/ssh/sshd_config", True),
    # The attack the resolution rule exists for: somebody who can write
    # into a config directory points a .conf at a file they cannot read,
    # and the agent, which is root, reads it for them.
    ("/etc/nginx/conf.d/x.conf", "/home/student/secrets.txt", False),
    ("/etc/nginx/conf.d/x.conf", "/etc/shadow", False),
    # /run is an allowed link target, so the never-capture globs are what
    # has to stop this one.
    ("/etc/nginx/conf.d/x.conf", "/run/secrets/db_password", False),
    ("/etc/nginx/conf.d/x.conf", "/etc/ssl/private/site.key", False),
])
def test_where_a_config_symlink_may_point(monkeypatch, path, target, captured):
    """
    Table-driven with realpath stubbed, rather than by making real
    symlinks.

    The first version of this asserted against the runner's own
    /etc/resolv.conf, which is a symlink on a systemd host and a plain
    file on a container -- so it tested the filesystem it happened to run
    on. Stubbing the resolution tests the branch, and works on Windows
    too, where realpath rewrites a POSIX path onto the current drive and
    every assertion about one becomes vacuous.
    """
    monkeypatch.setattr(
        ag.os.path, "realpath", lambda p: target if p == path else p
    )
    reason = ag.config_capture_refused(path)
    assert (reason is None) is captured, reason
