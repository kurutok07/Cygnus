"""
Per-stage event budgets, and the agent not reporting itself.

Both of these are bugs that already cost real data once. On the AlmaLinux box
the process collector consumed all 500 event slots and the file, port and auth
collectors reported nothing — silently, because a full collection and a
starved one look identical from the control plane. These tests are what stop
that regressing.

The agent is stdlib-only and lives outside the backend package, so it is
loaded by path rather than imported.
"""
from __future__ import annotations

import importlib.util
import pathlib
import sys

import pytest

# In a checkout the agent sits beside the backend. The backend container
# image does not ship it — it belongs on monitored hosts, not the control
# plane — so these tests skip there rather than failing confusingly.
AGENT_PATH = pathlib.Path(__file__).resolve().parents[2] / "agent" / "cygnus_agent.py"

if not AGENT_PATH.exists():
    pytest.skip("agent source not present in this image", allow_module_level=True)


def _load_agent():
    spec = importlib.util.spec_from_file_location("cygnus_agent_under_test", AGENT_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


agent = _load_agent()


class _FakeState:
    """Enough State for Collector.__init__ and PackageIndex."""

    def __init__(self):
        import sqlite3

        self.fresh = False
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.db.executescript(agent.SCHEMA)


def _collector():
    cfg = agent.Config(path="/nonexistent-siaga-test.conf")
    return agent.Collector(cfg, _FakeState())


# ---------------------------------------------------------------------------
# budgets
# ---------------------------------------------------------------------------


def test_budgets_sum_to_the_collection_cap():
    """
    The borrow rule in _budget_allows() depends on this exactly.

    If the budgets summed to less, the collection could never fill; if more,
    an early stage could starve a later one again and the floors would be a
    lie.
    """
    assert sum(agent.STAGE_BUDGETS.values()) == agent.MAX_EVENTS_PER_COLLECTION


def _flood(collector, stage: str, count: int) -> int:
    """Emit `count` events from `stage`; return how many were accepted."""
    before = len(collector.events)
    collector.current_stage = stage
    for i in range(count):
        collector.emit(
            stage, agent.now(), f"{stage}:{i}",
            {"event_type": "agent_error", "stage": stage,
             "message": str(i), "recoverable": True},
        )
    return len(collector.events) - before


def test_process_flood_cannot_starve_later_collectors():
    """The exact failure from the field: processes ate everything."""
    c = _collector()

    accepted = _flood(c, "collect_processes", 5000)
    assert accepted == agent.STAGE_BUDGETS["collect_processes"]
    assert c.truncated_by_stage["collect_processes"] == 5000 - accepted
    c.stages_done.add("collect_processes")

    # Every later stage still gets its full floor despite the flood.
    for stage in ("collect_files", "collect_cron", "collect_ports", "collect_auth"):
        got = _flood(c, stage, 5000)
        assert got == agent.STAGE_BUDGETS[stage], f"{stage} was starved: {got}"
        c.stages_done.add(stage)

    assert len(c.events) <= agent.MAX_EVENTS_PER_COLLECTION


def test_a_quiet_stage_lends_its_budget_to_an_earlier_one():
    """Floors are a guarantee, not a ceiling. Unused budget is spendable."""
    c = _collector()
    # Pretend cron, ports and auth already ran and emitted nothing.
    c.stages_done.update({"collect_cron", "collect_ports", "collect_auth"})

    accepted = _flood(c, "collect_processes", 5000)
    borrowable = (
        agent.STAGE_BUDGETS["collect_processes"]
        + agent.STAGE_BUDGETS["collect_cron"]
        + agent.STAGE_BUDGETS["collect_ports"]
        + agent.STAGE_BUDGETS["collect_auth"]
    )
    assert accepted == borrowable > agent.STAGE_BUDGETS["collect_processes"]


def test_truncation_is_reported_per_stage_not_just_as_a_total():
    """A scalar total said data was lost without saying whose."""
    c = _collector()
    _flood(c, "collect_processes", 400)
    c.stages_done.add("collect_processes")
    _flood(c, "collect_files", 400)

    assert c.truncated > 0
    assert set(c.truncated_by_stage) == {"collect_processes", "collect_files"}
    assert sum(c.truncated_by_stage.values()) == c.truncated


def test_a_stage_error_is_never_the_event_that_gets_dropped():
    """
    A collector that exhausted its budget and then crashed must still be able
    to say so, so the error is charged to the agent bucket.
    """
    c = _collector()
    _flood(c, "collect_processes", 5000)

    def boom():
        raise RuntimeError("collector exploded")

    c.stage("collect_processes", boom)

    reported = [
        e for e in c.events
        if e["data"]["event_type"] == "agent_error"
        and "exploded" in e["data"]["message"]
    ]
    assert reported, "the crash report was dropped by the budget"
    assert "collect_processes" in c.failed_stages


# ---------------------------------------------------------------------------
# self-suppression
# ---------------------------------------------------------------------------


def _proc(pid: int, ppid: int, comm: str, cmdline: str) -> dict:
    return {
        "pid": pid, "ppid": ppid, "uid": 0, "comm": comm, "cmdline": cmdline,
        "cmdline_sha": agent.sha256_text(cmdline), "exe_path": f"/usr/bin/{comm}",
        "exe_deleted": False, "cwd": "/", "rss_kb": 1, "vsz_kb": 1,
        "started_at": agent.now(),
    }


def test_agent_suppresses_itself_and_its_helpers(monkeypatch):
    """
    The agent is a new process on every timer firing. Reporting itself and the
    package-manager processes it spawns is permanent noise, and it is exactly
    the noise that teaches an operator to stop reading process events.
    """
    import os

    c = _collector()
    c.self_exe = "/usr/local/bin/cygnus_agent.py"
    me = os.getpid()

    seen = {
        "1:1": _proc(1, 0, "systemd", "/sbin/init"),
        "50:1": _proc(50, 1, "sh", "/bin/sh -c /usr/local/bin/cygnus_agent.py run"),
        f"{me}:1": _proc(me, 50, "python3", "python3 /usr/local/bin/cygnus_agent.py run"),
        f"{me + 1}:1": _proc(me + 1, me, "dpkg-query", "dpkg-query -S /usr/bin/x"),
        f"{me + 2}:1": _proc(me + 2, me + 1, "grandchild", "something nested"),
        "999:1": _proc(999, 1, "nginx", "nginx: worker process"),
    }

    dropped = c._self_tree(seen)

    assert f"{me}:1" in dropped, "the agent must drop itself"
    assert f"{me + 1}:1" in dropped, "package-manager children must be dropped"
    assert f"{me + 2}:1" in dropped, "descendants at any depth must be dropped"
    assert "50:1" in dropped, "the wrapper that exists only to launch it"
    assert "1:1" not in dropped, "init is a real process"
    assert "999:1" not in dropped, "unrelated processes must survive"


def test_suppression_does_not_walk_past_the_launcher():
    """
    A long-lived shell that happens to be an ancestor is a real process. Only
    wrappers naming the agent script are dropped, or an attacker could hide
    under the agent simply by being above it.
    """
    import os

    c = _collector()
    c.self_exe = "/usr/local/bin/cygnus_agent.py"
    me = os.getpid()

    seen = {
        "20:1": _proc(20, 1, "bash", "-bash"),                 # operator's shell
        f"{me}:1": _proc(me, 20, "python3", "python3 /usr/local/bin/cygnus_agent.py run"),
    }
    dropped = c._self_tree(seen)

    assert f"{me}:1" in dropped
    assert "20:1" not in dropped, "an interactive shell is not part of the agent"


# ---------------------------------------------------------------------------
# package ownership
# ---------------------------------------------------------------------------


def test_package_query_refuses_relative_and_flag_shaped_paths():
    """
    Binary names come from a possibly-hostile box. Absolute-only is what stops
    a file called '-qa' or '--eval' being handed to rpm as a flag.
    """
    idx = agent.PackageIndex(_FakeState())
    for hostile in ("-qa", "--version", "relative/path", "", None, "/bin/x\x00y"):
        assert idx.owner(hostile) == (None, None)


def test_unknown_is_not_the_same_as_unowned():
    """
    Three-valued on purpose. On a box with no package manager every answer is
    None, and None must never be scored — most container images have no rpmdb.
    """
    idx = agent.PackageIndex(_FakeState())
    idx.kind, idx.tool = None, None
    assert idx.available is False
    assert idx.owner("/usr/sbin/sshd") == (None, None)
    assert idx.name_collision("/usr/sbin/sshd") is False


def test_package_queries_are_bounded_by_a_deadline():
    """A wedged rpmdb degrades the answer, it does not hang the collection."""
    idx = agent.PackageIndex(_FakeState())
    if not idx.available:
        pytest.skip("no package manager in this environment")
    idx.deadline = 0  # already expired
    assert idx.owner("/usr/bin/definitely-not-cached-anywhere") == (None, None)
