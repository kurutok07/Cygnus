"""
Triage rules, pinned against the reference data.

The project rule is that no detection rule is decided from intuition. These
tests are the machine-readable half of that: the numbers below came from
running scripts/triage_fixture.py against the snapshot from the compromised
AlmaLinux host, not from reasoning about what ought to fire.

The two fixtures are different questions:

  compromised-snapshot.json      the real recording, no package data at all.
                                 Proves the package rules are inert on an
                                 older agent's output instead of guessing.

  compromised-snapshot-pkg.json  the same recording with the package answers
                                 the 0.2.0 agent would have collected, plus
                                 two impostors to catch and two controls that
                                 must stay silent. Regenerate it with
                                 scripts/enrich_fixture.py.

Both are run with --self-baseline semantics: every identity in the snapshot is
treated as already known. That is the false-positive test, and it is the one
that matters — a rule that only looks good on an unfamiliar server looks
terrible on a steady-state one.
"""
from __future__ import annotations

import json
import pathlib

import pytest

import ast

from app.triage.rules import (
    LOW,
    MEDIUM,
    SIGNAL_FAMILY,
    Finding,
    Signal,
    normalize_cmdline,
    score_process,
    triage,
)

def _fixture_dir() -> pathlib.Path:
    """
    Repo checkout, or the compose mount.

    docker-compose already mounts ./local-fixtures at /app/local-fixtures so
    triage_fixture.py can tune rules inside the container; the same mount is
    what lets these tests run there.
    """
    for candidate in (
        pathlib.Path(__file__).resolve().parents[2] / "local-fixtures",
        pathlib.Path("/app/local-fixtures"),
    ):
        if (candidate / "compromised-snapshot.json").exists():
            return candidate
    pytest.skip("reference snapshots not available", allow_module_level=True)


FIXTURES = _fixture_dir()


def _load(name: str):
    raw = json.loads((FIXTURES / name).read_text())
    events = [
        {
            "id": i,
            "server_id": "fixture",
            "event_type": ev["data"]["event_type"],
            "observed_at": ev["observed_at"],
            "subject": ev["subject"],
            "payload": ev["data"],
        }
        for i, ev in enumerate(raw["events"])
    ]
    known = set()
    for ev in events:
        d, t = ev["payload"], ev["event_type"]
        if t == "process_started":
            known.add(("process", normalize_cmdline(d.get("cmdline") or "")))
        elif t in ("cron_added", "cron_modified"):
            known.add(("cron", str(d.get("entry_id") or "")))
        elif t == "port_opened":
            known.add(("port", f"{d.get('proto')}:{d.get('local_port')}"))
        elif t in ("file_created", "file_changed"):
            known.add(("file", str(d.get("path") or "")))
    return events, known


def _triage(name: str, suppressed: set | None = None):
    events, known = _load(name)
    muted = suppressed or set()
    return triage(
        events,
        lambda dim, key: (dim, key) in known,
        is_suppressed=lambda dim, key: (dim, key) in muted,
    )


def _codes(findings) -> set[str]:
    return {s.code for f in findings for s in f.signals}


# ---------------------------------------------------------------------------
# the recorded snapshot: no regressions, ever
# ---------------------------------------------------------------------------


def test_steady_state_compromised_host_yields_exactly_two_findings():
    """
    680 real events from a live-infected cPanel box, every identity already
    baselined. Two findings, both real infections, nothing else.

    It took five rounds of removing false positives to reach this number and
    zero rounds of chasing missed detections. If a change moves it, the change
    is what is wrong until proven otherwise.
    """
    findings = _triage("compromised-snapshot.json")
    assert len(findings) == 2

    top = findings[0]
    assert top.severity == "critical" and top.score == 80
    assert "zsvc" in top.subject
    assert findings[1].severity == "high" and findings[1].score == 60


def test_exe_deleted_still_carries_both_infections():
    """
    The strongest single signal in the system, and the one that found all five
    hostile processes on the first attempt.
    """
    findings = _triage("compromised-snapshot.json")
    assert all("exe_deleted" in {s.code for s in f.signals} for f in findings)


def test_package_rules_are_inert_without_package_data():
    """
    A fleet upgrades one box at a time. An agent older than 0.2.0 sends no
    pkg_managed at all, and "we could not ask" must never be scored.
    """
    assert not _codes(_triage("compromised-snapshot.json")) & {
        "unpackaged_daemon_name", "daemon_name_collision",
        "daemon_name_wrong_directory", "unpackaged_system_binary",
    }


# ---------------------------------------------------------------------------
# the package-enriched snapshot: the miss this closes
# ---------------------------------------------------------------------------


def test_daemon_name_impostors_are_caught_on_a_fully_baselined_host():
    """
    The bug: a binary named after a system daemon, in a plausible directory,
    not deleted from disk, scored exactly zero. Seven characters, has vowels,
    matches its own basename — every shape-based rule passes it.

    Caught here even though both impostors are in the baseline, which is the
    point: this rule is deliberately not baseline-gated, because an impostor
    installed before the observation window is precisely the case it exists
    for.
    """
    findings = _triage("compromised-snapshot-pkg.json")
    codes = _codes(findings)
    assert "unpackaged_daemon_name" in codes
    assert "daemon_name_collision" in codes
    assert "daemon_name_wrong_directory" in codes

    root = [f for f in findings if f.username == "root"]
    assert root and root[0].severity == "critical"


def test_enriched_snapshot_adds_exactly_one_finding_and_no_others():
    """
    172 real processes get a real package answer here, and about a hundred of
    them are genuinely unpackaged: DirectAdmin, OpenLiteSpeed and every
    cPanel/DA PHP build install outside rpm entirely. None of them may open an
    incident. The only new finding is the pair of injected impostors.
    """
    before = _triage("compromised-snapshot.json")
    after = _triage("compromised-snapshot-pkg.json")
    assert len(after) == len(before) + 1


# ---------------------------------------------------------------------------
# the controls
# ---------------------------------------------------------------------------


def _synthetic(pid: int) -> dict:
    raw = json.loads((FIXTURES / "compromised-snapshot-pkg.json").read_text())
    for ev in raw["events"]:
        if ev["data"].get("pid") == pid:
            return ev["data"]
    raise AssertionError(f"synthetic pid {pid} missing from fixture")


def test_a_source_built_daemon_in_usr_local_is_silent():
    """
    The false positive that would kill this rule's credibility. Building Redis
    or nginx into /usr/local is a normal thing for a competent administrator
    to do, and an unpackaged binary there is a Tuesday. Silent in every
    baseline state.
    """
    redis = _synthetic(900003)
    for known in (True, False):
        assert score_process(redis, known=known) == []


def test_unpackaged_only_adds_weight_to_something_already_suspicious():
    """
    Corroboration, not accusation. The signal exists to strengthen a process
    another rule already flagged; on its own it opens nothing.
    """
    updater = _synthetic(900004)          # unpackaged AND unlinked while running
    codes = {s.code for s in score_process(updater, known=False)}
    assert codes == {"exe_deleted", "unpackaged_system_binary", "first_seen"}

    # Same binary, nothing else wrong with it: no finding at all.
    innocent = dict(updater, exe_deleted=False)
    assert score_process(innocent, known=False) == []


def test_an_operator_can_silence_an_ungated_rule():
    """
    A rule that ignores the baseline must still be switchable off, or a
    genuinely unpackaged daemon reports forever and the operator learns to
    ignore the whole category. 'benign' is what the baseline learned;
    'suppressed' is what a human decided, and only the second is honoured.
    """
    impostor = _synthetic(900001)
    assert score_process(impostor, known=True, suppressed=False)
    assert score_process(impostor, known=True, suppressed=True) == []


@pytest.mark.parametrize("pid,expected", [(900001, 50), (900002, 95)])
def test_impostor_scores_clear_the_thresholds_they_need_to(pid, expected):
    """50 is high, 80 is critical. Pinned so a weight tweak cannot quietly
    drop an impostor below the severity that gets it looked at."""
    assert sum(s.weight for s in score_process(_synthetic(pid), known=False)) == expected


# ---------------------------------------------------------------------------
# incident accumulation
# ---------------------------------------------------------------------------


def test_a_quieter_batch_cannot_downgrade_an_open_incident():
    """
    The bug that hid a real compromise on the reference deployment.

    A merged-by-actor finding gets the cluster key `actor:<server>:<user>`,
    which is stable for the life of the account, so every later batch with
    two findings under that user lands on the same incident row. The update
    replaced score and reasons wholesale — so `zsvc`, scored 85 for a binary
    unlinked while still running, was rewritten to 20 / `low` by a later
    batch of ordinary activity under the same account. The evidence rows
    survived; only the score justifying them was discarded, and the incident
    sat in the dashboard describing itself as minor.
    """
    from app.triage.engine import _merge_reasons, _severity_for

    loud = [
        {"code": "exe_deleted", "weight": 60, "detail": "binary unlinked: zsvc"},
        {"code": "relative_path_exec", "weight": 20, "detail": "./zsvc"},
        {"code": "first_seen", "weight": 5, "detail": "not in baseline"},
    ]
    quiet = [{"code": "relative_path_exec", "weight": 20, "detail": "./something"}]

    merged = _merge_reasons(loud, quiet)
    score = sum(r["weight"] for r in merged)

    assert score == 85, "the earlier evidence must survive the quieter batch"
    assert _severity_for(score) == "critical"
    assert "exe_deleted" in {r["code"] for r in merged}


def test_repeated_identical_batches_do_not_inflate_a_score():
    """
    The opposite failure. Accumulating must not mean adding the same signal
    every sixty seconds until everything is critical — signals union by
    code, so a process respawning forever stays at its honest score.
    """
    from app.triage.engine import _merge_reasons

    batch = [
        {"code": "exe_deleted", "weight": 60, "detail": "x"},
        {"code": "relative_path_exec", "weight": 20, "detail": "y"},
    ]
    acc = []
    for _ in range(50):
        acc = _merge_reasons(acc, batch)

    assert sum(r["weight"] for r in acc) == 80
    assert len(acc) == 2


def test_the_newest_detail_is_kept_for_a_repeated_signal():
    """
    The detail names the process or path an operator will go and look at, so
    for equal weight the recent one is the useful one.
    """
    from app.triage.engine import _merge_reasons

    old = [{"code": "exec_from_temp", "weight": 35, "detail": "/tmp/old"}]
    new = [{"code": "exec_from_temp", "weight": 35, "detail": "/tmp/new"}]
    assert _merge_reasons(old, new)[0]["detail"] == "/tmp/new"


def test_reasons_are_ordered_strongest_first():
    from app.triage.engine import _merge_reasons

    merged = _merge_reasons(
        [{"code": "first_seen", "weight": 5, "detail": "a"}],
        [{"code": "exe_deleted", "weight": 60, "detail": "b"}],
    )
    assert [r["code"] for r in merged] == ["exe_deleted", "first_seen"]


def test_severity_thresholds_match_the_rules_module():
    """One definition of 'critical', not two that drift apart."""
    from app.triage import rules
    from app.triage.engine import _severity_for

    assert _severity_for(rules.CRITICAL) == "critical"
    assert _severity_for(rules.CRITICAL - 1) == "high"
    assert _severity_for(rules.HIGH) == "high"
    assert _severity_for(rules.MEDIUM) == "medium"
    assert _severity_for(rules.LOW) == "low"
    assert _severity_for(rules.LOW - 1) == "info"


# ---------------------------------------------------------------------------
# false positives found on a real CloudLinux host
# ---------------------------------------------------------------------------


def _proc(**kw):
    base = {
        "comm": "x", "cmdline": "/usr/bin/x", "exe_path": "/usr/bin/x",
        "cwd": "/", "uid": 0, "username": "root", "rss_kb": 1000,
        "pid": 100, "ppid": 1, "pkg_managed": True,
    }
    base.update(kw)
    return base


def test_an_interpreter_running_a_script_is_not_a_name_mismatch():
    """
    ConfigServer's LFD is `lfd` running as /usr/bin/perl. It is three
    characters, has no vowels, and `perl` does not start with `lfd`, so it
    tripped generic_process_name on every host running CSF — which is most
    managed Linux hosting.

    The rule's premise is that the name misdescribes the binary. For an
    interpreter the name *is* the most accurate description available: it is
    the script being run.
    """
    from app.triage.rules import generic_name

    assert not generic_name("lfd", "/usr/bin/perl")
    assert not generic_name("cld", "/usr/bin/python3")
    assert not generic_name("wp", "/usr/bin/php")


def test_a_real_name_mismatch_still_fires():
    """
    The fix must not disarm the rule for what it was written to catch.

    Note the cases: the binary's basename must not merely differ, it must not
    *start with* comm — `zsvc` running as `zsvc-dropper` is not wearing a
    disguise, it is running as itself under a longer filename. The first
    version of this test asserted the opposite and was wrong about the rule
    rather than the rule being wrong.
    """
    from app.triage.rules import generic_name

    assert generic_name("zsvc", "/tmp/.x/kworker")
    assert generic_name("x64_nc", "/tmp/.x/payload")
    assert generic_name("ms", "/var/www/html/nc")

    # And the prefix case, stated explicitly so nobody re-breaks it.
    assert not generic_name("zsvc", "/home/admin/zsvc-dropper")


def test_lfd_scores_nothing_on_a_healthy_host():
    p = _proc(comm="lfd", cmdline="/usr/bin/perl /usr/sbin/lfd",
              exe_path="/usr/bin/perl")
    assert score_process(p, known=False) == []


def test_a_daemon_working_in_tmp_is_not_executing_from_tmp():
    """
    OpenLiteSpeed's lshttpd chdirs into /tmp/lshttpd on start — that is its
    documented runtime directory — while its binary lives at
    /usr/local/lsws/bin/openlitespeed. Scoring the working directory as if
    the binary lived there put a 35-point signal on every CloudLinux host.
    """
    p = _proc(comm="openlitespeed", cmdline="openlitespeed (lshttpd - main)",
              exe_path="/usr/local/lsws/bin/openlitespeed", cwd="/tmp/lshttpd")
    codes = {s.code for s in score_process(p, known=False)}
    assert "exec_from_temp" not in codes
    assert "cwd_in_temp" not in codes, "corroboration must not fire alone"


def test_a_binary_actually_living_in_tmp_still_scores_fully():
    p = _proc(comm="kworker", cmdline="/tmp/.x/kworker -d",
              exe_path="/tmp/.x/kworker", cwd="/tmp")
    sigs = score_process(p, known=False)
    codes = {s.code for s in sigs}
    assert "exec_from_temp" in codes
    assert next(s.weight for s in sigs if s.code == "exec_from_temp") == 35


def test_working_in_tmp_adds_weight_to_something_already_suspicious():
    """
    The corroboration case: a binary that lives somewhere real, working out
    of /tmp, alongside evidence that already stands on its own.
    """
    p = _proc(comm="httpd", cmdline="/usr/sbin/httpd", exe_path="/usr/sbin/httpd",
              cwd="/tmp/.hidden", exe_deleted=True)
    codes = {s.code for s in score_process(p, known=False)}
    assert "exe_deleted" in codes
    assert "cwd_in_temp" in codes


def test_a_stock_cloudlinux_host_does_not_light_up():
    """
    The whole point. These are the processes a freshly built CloudLinux box
    runs, and before this fix two of them opened findings on every new host
    in the fleet — which is the crying-wolf failure the rule file was written
    to avoid.
    """
    stock = [
        _proc(comm="lfd", cmdline="/usr/bin/perl /usr/sbin/lfd",
              exe_path="/usr/bin/perl"),
        _proc(comm="openlitespeed", cmdline="openlitespeed (lshttpd - main)",
              exe_path="/usr/local/lsws/bin/openlitespeed", cwd="/tmp/lshttpd"),
        _proc(comm="cldetect", cmdline="/usr/bin/python3 /usr/sbin/cldetect",
              exe_path="/usr/bin/python3"),
        _proc(comm="lscgid", cmdline="lscgid",
              exe_path="/usr/local/lsws/bin/openlitespeed", cwd="/tmp/lshttpd"),
    ]
    for p in stock:
        assert score_process(p, known=False) == [], p["comm"]


# ---------------------------------------------------------------------------
# promotion: what reaches an operator
# ---------------------------------------------------------------------------


def _finding(*signals: Signal) -> Finding:
    return Finding(
        cluster_key="k",
        server_id="s",
        title="t",
        subject="subj",
        username="www-data",
        signals=list(signals),
    )


def test_every_signal_code_has_a_family():
    """
    The family map decides whether two signals corroborate each other, so a
    code missing from it is scored as its own family and quietly makes
    promotion easier. Read the codes out of the source rather than listing
    them here, so adding a rule without a family fails this test instead of
    being discovered from the alert volume a month later.

    Multi-line Signal(...) calls are why this parses the AST and does not
    grep: `unpackaged_daemon_name` has its code and its weight on separate
    lines and a line-oriented pattern misses it.
    """
    source = (pathlib.Path(__file__).resolve().parents[1]
              / "app" / "triage" / "rules.py").read_text(encoding="utf-8")
    codes = set()
    for node in ast.walk(ast.parse(source)):
        if (isinstance(node, ast.Call)
                and getattr(node.func, "id", None) == "Signal"
                and node.args
                and isinstance(node.args[0], ast.Constant)):
            codes.add(node.args[0].value)

    assert codes, "no Signal codes found — the extraction broke, not the map"
    missing = sorted(c for c in codes if c not in SIGNAL_FAMILY)
    assert not missing, f"signal codes with no family: {missing}"


def test_a_lone_mid_weight_signal_does_not_open_an_incident():
    """
    The regression this whole gate exists for. A single +15 on a host where
    somebody legitimately added a cron job used to be an incident, because
    reaching LOW was the only requirement.
    """
    f = _finding(Signal("cron_new", 15, "new cron entry"))
    assert f.score >= LOW
    assert f.score < MEDIUM
    assert len(f.families) == 1
    assert not f.opens_incident


def test_two_signals_from_one_family_are_not_corroboration():
    """first_seen + exec_first_on_host are both 'never seen here before'."""
    f = _finding(
        Signal("first_seen", 5, "first seen"),
        Signal("exec_first_on_host", 8, "first exec"),
    )
    assert f.score >= LOW and f.score < MEDIUM
    assert f.families == {"novelty"}
    assert not f.opens_incident


def test_two_independent_families_below_medium_do_open_an_incident():
    f = _finding(
        Signal("exec_first_on_host", 8, "first exec"),
        Signal("exec_unpackaged", 15, "no package owns it"),
    )
    assert f.score < MEDIUM
    assert f.families == {"novelty", "identity"}
    assert f.opens_incident


def test_a_strong_single_signal_still_stands_alone():
    """
    'No package put this here' and 'the binary was unlinked while running'
    are meant to be sufficient by themselves.
    """
    for code, weight in (("unpackaged_daemon_name", 45), ("exe_deleted", 60)):
        f = _finding(Signal(code, weight, "d"))
        assert len(f.families) == 1
        assert f.opens_incident, f"{code} should open an incident alone"


def test_a_withdrawn_rule_cannot_help_open_an_incident():
    """
    detector_fault retracts a rule by replacing its signal with a zero-weight
    `<code>_withdrawn` marker. If that marker counted as a family, a rule just
    proven broken would still supply half the corroboration needed.
    """
    f = _finding(
        Signal("cron_new", 15, "new cron entry"),
        Signal("unpackaged_daemon_name_withdrawn", 0, "withdrawn: fired on 8/8"),
    )
    assert f.score == 15
    assert f.families == {"schedule"}
    assert not f.opens_incident


def test_a_context_marker_cannot_help_open_an_incident():
    f = _finding(
        Signal("new_web_executable", 15, "new php file"),
        Signal("arrived_during_bulk_write", 0, "part of a bulk write"),
    )
    assert f.families == {"novelty"}
    assert not f.opens_incident


def test_promotion_never_adds_what_the_score_floor_dropped():
    """The gate is strictly narrower than the old one, never wider."""
    f = _finding(
        Signal("first_seen", 5, "a"),
        Signal("auth_success", 3, "b"),
    )
    assert f.score < LOW
    assert len(f.families) == 2
    assert not f.opens_incident, "the LOW floor must still apply"
