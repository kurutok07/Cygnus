"""
The shell side of enrolment: install.sh and cygnus-enroll.

These are source-level assertions, not executions. install.sh installs
systemd units as root and cygnus-enroll opens SSH connections, so neither
runs in a test — but the two properties checked here are the ones whose
failure is silent, and both are a one-line edit away at any time.
"""
from __future__ import annotations

import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
INSTALL = ROOT / "agent" / "install.sh"
ENROLL = ROOT / "scripts" / "cygnus-enroll"
AGENT = ROOT / "agent" / "cygnus_agent.py"


@pytest.fixture(scope="module")
def install_sh() -> str:
    return INSTALL.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def enroll_sh() -> str:
    return ENROLL.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# the token never becomes an argument
# ---------------------------------------------------------------------------
#
# A command line is world-readable in `ps` for as long as the process lives.
# These servers are shared hosting with other people's accounts on them, and
# an enrolment token is enough to add a machine to the fleet. The window is
# short, which is exactly what makes a regression here easy to miss.


def test_install_sh_pipes_the_token_to_the_agent(install_sh):
    assert "--token-stdin" in install_sh

    # The agent must be invoked with --token-stdin and fed over a pipe, not
    # handed --token "$TOKEN" on its command line.
    enroll_call = re.search(
        r"cygnus_agent\.py enroll[^\n]*", install_sh
    )
    assert enroll_call, "could not find the enrol invocation"
    assert "--token" not in enroll_call.group(0).replace("--token-stdin", ""), (
        f"the token is on the agent's command line: {enroll_call.group(0)}"
    )
    assert re.search(r'printf [^|]*\|\s*\n?\s*"\$PY"', install_sh), (
        "the token should reach the agent through a pipe"
    )


def test_cygnus_enroll_never_passes_the_token_as_an_argument(enroll_sh):
    assert "--token-stdin" in enroll_sh
    # No `--token <value>` form anywhere, and no token in the ssh command.
    assert not re.search(r"--token\s+[\"']?\$\{?TOKEN", enroll_sh), (
        "cygnus-enroll puts the token on a command line"
    )
    # Join shell line continuations first, so this does not depend on where
    # the line happens to wrap.
    flat = re.sub(r"\\\s*\n\s*", " ", enroll_sh)
    assert re.search(r"printf '%s\\n' \"\$TOKEN\"\s*\|\s*ssh", flat), (
        "the token should be piped into ssh, not interpolated into it"
    )


def test_the_agent_accepts_a_token_on_stdin():
    src = AGENT.read_text(encoding="utf-8")
    assert '"--token-stdin"' in src
    assert "sys.stdin.readline()" in src
    # --token stays for a human typing one by hand, so it must not be required.
    assert re.search(r'add_argument\("--token", default=None\)', src), (
        "--token should be optional now that --token-stdin exists"
    )


# ---------------------------------------------------------------------------
# a re-run must not duplicate a host
# ---------------------------------------------------------------------------


def test_install_sh_has_three_modes(install_sh):
    for mode in ("MODE=enroll", "MODE=upgrade", "MODE=migrate"):
        assert mode in install_sh, f"{mode} is gone"


def test_an_already_enrolled_host_upgrades_rather_than_re_enrolling(install_sh):
    """
    The failure this prevents is quiet and fleet-wide. After a batch install
    where some hosts fail, the obvious next move is to re-run the whole list.
    If an already-enrolled host enrolled again it would get a new server_id,
    appear twice in the dashboard with its history split between the two,
    restart its observation window and rebuild its baseline from scratch.
    """
    assert re.search(
        r"MODE=upgrade", install_sh
    ), "no upgrade mode"
    # The decision must be made from an existing server_id in the config.
    assert re.search(
        r"server_id.*\"\$NEW_CONF\"", install_sh
    ), "upgrade mode is not keyed on an existing server_id"
    # And a token alongside it must be refused, not ignored.
    assert re.search(
        r'MODE" == "upgrade" && -n "\$TOKEN"', install_sh
    ), "a token given to an already-enrolled host must be refused"


def test_enrolment_refuses_unknown_host_keys_by_default(enroll_sh):
    """
    'A key I have not seen' and 'somebody is between me and this server' look
    identical, and this command hands over a token and runs a script as root.
    accept-new has to be asked for.
    """
    assert "ACCEPT_NEW=0" in enroll_sh, "unknown host keys are accepted by default"
    assert "--accept-new-hostkeys" in enroll_sh
    assert 'HOSTKEY_OPT="yes"' in enroll_sh


def test_enrolment_never_blocks_on_a_password_prompt(enroll_sh):
    """BatchMode everywhere, and sudo -n: a prompt nobody can see is a hang."""
    assert "BatchMode=yes" in enroll_sh
    assert "sudo -n" in enroll_sh
