"""
Catching a web shell, without alerting on every WordPress update.

WHAT WENT WRONG ON THE REFERENCE HOST

Ten web shells were written into one site on 13 September 2026 and Siaga
reported none of them, for two independent reasons:

  1. The agent's watch patterns used /home/*/public_html/... and the host
     runs DirectAdmin, where a site lives at
     /home/<user>/domains/<domain>/public_html. `glob` does not cross a
     directory separator with a single `*`, so not one pattern matched. File
     monitoring was inert on every webroot, silently, from installation.

  2. Even with correct patterns, watching NAMED files cannot catch a file
     called `kiw.php` or `plug-nstal.php`. No list could contain them.

THE HARD PART IS NOT NOTICING

WordPress writes hundreds of new PHP files every time it updates. A rule
that fires on "new PHP in a webroot" alerts on every upgrade night and is
switched off within a week — which is a worse outcome than never having
built it. Most of these tests are about staying quiet.
"""
from __future__ import annotations

import importlib.util
import os

import pytest

from app.triage.rules import BULK_WRITE, score_file

AGENT = os.path.join(os.path.dirname(__file__), "..", "..", "agent", "cygnus_agent.py")


@pytest.fixture(scope="module")
def agent():
    spec = importlib.util.spec_from_file_location("cygnus_agent", os.path.abspath(AGENT))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# the glob bug
# ---------------------------------------------------------------------------


def test_directadmin_webroots_are_matched(agent, tmp_path):
    """
    The bug that made all of this invisible. `glob` does not cross `/` with
    a single `*`, so /home/*/public_html never matched a DirectAdmin site
    and the failure looked exactly like a directory whose files never change.
    """
    from glob import glob

    site = tmp_path / "home/kabaruntan/domains/kabar.untan.ac.id/public_html"
    site.mkdir(parents=True)
    (tmp_path / "home/other/public_html").mkdir(parents=True)

    hits = []
    for pattern in agent.WEBROOT_PATTERNS:
        hits.extend(glob(str(tmp_path) + pattern))

    assert any("domains" in h for h in hits), "DirectAdmin layout must match"
    assert any(h.endswith("other/public_html") for h in hits), "cPanel must still match"


def test_the_old_pattern_really_did_not_match(tmp_path):
    """Guards the guard: proves the bug was real, not a misdiagnosis."""
    from glob import glob

    site = tmp_path / "home/kabaruntan/domains/kabar.untan.ac.id/public_html"
    site.mkdir(parents=True)
    assert glob(str(tmp_path) + "/home/*/public_html") == []


def test_stage_budgets_still_sum_to_the_cap(agent):
    assert sum(agent.STAGE_BUDGETS.values()) == agent.MAX_EVENTS_PER_COLLECTION


# ---------------------------------------------------------------------------
# the sweep
# ---------------------------------------------------------------------------


def _sweep(agent, root, db):
    class Cfg:
        server_id = None
        watch_paths: list = []
        webroots = agent.WEBROOT_PATTERNS

    state = agent.State(str(db))
    c = agent.Collector(Cfg(), state)
    c.stage("collect_webroot_files", c.collect_webroot_files)
    state.commit()
    return c


@pytest.fixture
def site(agent, tmp_path, monkeypatch):
    root = tmp_path / "srv"
    wr = root / "home/kabaruntan/domains/kabar.untan.ac.id/public_html"
    (wr / "wp-includes").mkdir(parents=True)
    (wr / "wp-admin").mkdir(parents=True)
    (wr / "index.php").write_text("<?php")
    for i in range(30):
        (wr / "wp-includes" / f"core-{i}.php").write_text("<?php")
    monkeypatch.setattr(
        agent, "WEBROOT_PATTERNS",
        [str(root) + p for p in agent.WEBROOT_PATTERNS],
    )
    return root, wr, tmp_path / "state.db"


def test_the_first_sweep_reports_nothing(agent, site):
    """
    A host adopted mid-life would otherwise announce twenty-six thousand
    new web shells on its first collection — the same crying-wolf failure
    the baseline exists to prevent, and the genuinely new file on day two
    would be lost in it.
    """
    root, wr, db = site
    c = _sweep(agent, root, db)
    assert c.webroots_found >= 1
    assert c.webroot_first_sweep is True
    assert c.events == []


def test_a_file_appearing_later_is_reported(agent, site):
    root, wr, db = site
    _sweep(agent, root, db)

    (wr / "wp-includes" / "kiw.php").write_text("<?php /* shell */")
    c = _sweep(agent, root, db)

    assert c.webroot_new == 1
    assert len(c.events) == 1
    d = c.events[0]["data"]
    assert d["path"].endswith("kiw.php")
    assert d["in_webroot"] and d["web_executable"] and d["in_platform_core"]
    assert d["arrived_with"] == 1


def test_a_hidden_directory_is_walked_not_skipped(agent, site):
    """
    Two of the ten shells were inside directories named `...`. Pruning
    hidden directories for tidiness would have missed exactly the files the
    attacker chose that name to hide.
    """
    root, wr, db = site
    _sweep(agent, root, db)

    hidden = wr / "wp-includes" / "block-bindings" / "data" / "..."
    hidden.mkdir(parents=True)
    (hidden / "data.php").write_text("<?php")

    c = _sweep(agent, root, db)
    assert len(c.events) == 1
    assert c.events[0]["data"]["in_hidden_dir"] is True


def test_a_dropped_binary_is_noticed_even_without_a_php_extension(agent, site):
    root, wr, db = site
    _sweep(agent, root, db)

    payload = wr / "wp-content" / "x64_nc"
    payload.parent.mkdir(parents=True, exist_ok=True)
    payload.write_bytes(b"\x7fELF")
    payload.chmod(0o755)

    c = _sweep(agent, root, db)
    assert len(c.events) == 1
    assert c.events[0]["data"]["file_executable"] is True


def test_the_sweep_is_bounded_by_its_own_budget(agent, site, monkeypatch):
    root, wr, db = site
    monkeypatch.setattr(agent, "MAX_WEBROOT_FILES", 5)
    c = _sweep(agent, root, db)
    assert c.webroot_scan_truncated is True
    assert c.webroot_files_seen <= 5


# ---------------------------------------------------------------------------
# scoring: the part that decides whether anyone keeps the tool switched on
# ---------------------------------------------------------------------------


def _new(**kw):
    base = {
        "path": "/home/k/domains/s/public_html/wp-content/plugins/x/a.php",
        "in_webroot": True, "web_executable": True, "file_executable": False,
        "in_platform_core": False, "in_hidden_dir": False, "arrived_with": 1,
    }
    base.update(kw)
    return base


def test_a_wordpress_update_does_not_open_an_incident():
    """
    The test this whole feature lives or dies by. A core upgrade writes
    hundreds of new PHP files into wp-includes. If that scores, the tool
    alerts every upgrade night and gets switched off.
    """
    f = _new(path="/home/k/domains/s/public_html/wp-includes/class-wp-x.php",
             in_platform_core=True, arrived_with=1900)
    assert score_file(f, "file_created", known=False) == []


def test_a_handful_in_platform_core_does_score():
    f = _new(path="/home/k/domains/s/public_html/wp-includes/kiw.php",
             in_platform_core=True, arrived_with=10)
    codes = {s.code for s in score_file(f, "file_created", known=False)}
    assert "new_file_in_platform_core" in codes


def test_a_hidden_directory_scores_on_its_own():
    f = _new(path="/home/k/domains/s/public_html/wp-content/.../config.php",
             in_hidden_dir=True, arrived_with=3)
    sigs = score_file(f, "file_created", known=False)
    assert sum(s.weight for s in sigs) >= 45


def test_an_executable_scores_even_during_a_bulk_update():
    """
    An update writes PHP, not ELF. Letting the bulk test suppress this would
    mean a dropper timed to coincide with an upgrade goes unreported.
    """
    f = _new(path="/home/k/domains/s/public_html/wp-content/x64_nc",
             web_executable=False, file_executable=True, arrived_with=2000)
    codes = {s.code for s in score_file(f, "file_created", known=False)}
    assert "executable_dropped_in_webroot" in codes


def test_a_bulk_write_says_it_was_considered():
    """
    A reader who sees nothing cannot tell that the possibility was weighed
    and dismissed. The zero-weight signal records the reasoning.
    """
    f = _new(path="/home/k/domains/s/public_html/wp-content/x64_nc",
             web_executable=False, file_executable=True, arrived_with=2000)
    sigs = score_file(f, "file_created", known=False)
    bulk = [s for s in sigs if s.code == "arrived_during_bulk_write"]
    assert bulk and bulk[0].weight == 0


def test_one_ordinary_new_php_file_is_weak():
    """Sites gain files. On its own this must not open an incident."""
    sigs = score_file(_new(), "file_created", known=False)
    assert sum(s.weight for s in sigs) < 25


def test_the_bulk_threshold_sits_between_an_update_and_a_compromise():
    """
    Hardcoded, not computed from the constant it guards — a test that moves
    with its own subject cannot fail. A WordPress core upgrade is ~1,900
    files; the real compromise wrote 10.
    """
    assert 10 < BULK_WRITE < 1900


def test_the_real_compromise_scores_high():
    """
    The ten files as they actually landed, at their real paths.
    """
    real = [
        ("wp-includes/block-bindings/data/.../data.php", True, True),
        ("wp-includes/block-bindings/kiw.php", True, False),
        ("wp-includes/js/codemirror/codemirror.php", True, False),
        ("wp-includes/reports.php", True, False),
        ("wp-admin/user/reports.php", True, False),
        ("wp-admin/plug-nstal.php", True, False),
        ("wp-content/plugins/fileorganizer/css/.../config.php", False, True),
    ]
    for rel, core, hidden in real:
        f = _new(path=f"/home/kabaruntan/domains/kabar.untan.ac.id/public_html/{rel}",
                 in_platform_core=core, in_hidden_dir=hidden, arrived_with=10)
        score = sum(s.weight for s in score_file(f, "file_created", known=False))
        assert score >= 40, f"{rel} scored {score}"


# ---------------------------------------------------------------------------
# webroot discovery: the sweep is only as good as the list of roots
# ---------------------------------------------------------------------------


def _da_host(agent, tmp_path, monkeypatch, accounts=4):
    """A DirectAdmin box: ~/public_html symlinked into domains/."""
    root = tmp_path / "srv"
    for i in range(accounts):
        u = f"acct{i}"
        wr = root / "home" / u / "domains" / f"{u}.example.ac.id" / "public_html"
        (wr / "wp-includes").mkdir(parents=True)
        (wr / "wp-includes" / "f.php").write_text("<?php")
        (root / "home" / u / "public_html").symlink_to(
            f"domains/{u}.example.ac.id/public_html"
        )
    (root / "var/www/html").mkdir(parents=True)
    (root / "var/www/html/index.php").write_text("<?php")
    monkeypatch.setattr(
        agent, "WEBROOT_PATTERNS",
        [str(root) + p for p in agent.WEBROOT_PATTERNS],
    )
    return root


def test_a_symlinked_public_html_is_not_walked_twice(agent, tmp_path, monkeypatch):
    """
    On DirectAdmin, ~/public_html is a symlink into domains/. Walking both
    names visits the same files under two paths, so every file appears twice
    in the inventory and would be reported twice when it changed. realpath
    collapses them.
    """
    root = _da_host(agent, tmp_path, monkeypatch, accounts=4)
    c = _sweep(agent, root, tmp_path / "state.db")

    assert c.webroots_found == 5, "four sites and /var/www, not nine"
    assert c.webroot_files_seen == 5, "each file once"


def test_no_discovered_root_sits_inside_another(agent, tmp_path, monkeypatch):
    """
    A root inside another root is walked twice for nothing. The first
    version included patterns ending in `/*`, which matched every
    subdirectory of every webroot; on the reference host that produced 231
    'webroots' and exhausted the file ceiling before the sweep finished —
    so part of the disk was never looked at while health reported success.
    """
    root = _da_host(agent, tmp_path, monkeypatch, accounts=3)

    class Cfg:
        server_id = None
        watch_paths: list = []
        webroots = agent.WEBROOT_PATTERNS

    c = agent.Collector(Cfg(), agent.State(str(tmp_path / "s.db")))
    roots = c._discover_webroots()

    for a in roots:
        for b in roots:
            if a is not b:
                assert not a.startswith(b.rstrip("/") + "/"), f"{a} is inside {b}"


def test_no_webroot_pattern_ends_in_a_wildcard_directory():
    """
    Walking a directory already covers everything beneath it, so a pattern
    ending in `/*` adds subdirectories rather than sites. This is the shape
    of the bug, asserted directly so it cannot come back by way of someone
    adding 'just one more layout'.
    """
    import importlib.util
    import os as _os

    spec = importlib.util.spec_from_file_location(
        "cygnus_agent", _os.path.abspath(AGENT))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    for pattern in mod.WEBROOT_PATTERNS:
        assert not pattern.endswith("/*"), pattern


def test_the_file_ceiling_is_high_enough_not_to_be_hit_by_ordinary_hosting():
    """
    It was 60,000 and a nineteen-site host exhausted it, which silently
    meant part of the disk was never swept. A ceiling low enough to hit on
    ordinary hardware is a ceiling that hides things; the wall-clock budget
    is the bound that should bite.
    """
    import importlib.util
    import os as _os

    spec = importlib.util.spec_from_file_location(
        "cygnus_agent", _os.path.abspath(AGENT))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    assert mod.MAX_WEBROOT_FILES >= 200000


# ---------------------------------------------------------------------------
# a program hidden in an SSH credential directory
# ---------------------------------------------------------------------------


def test_a_backdoor_in_a_dot_ssh_directory_scores():
    """
    The reference host carried a 7MB relay backdoor at
    .ssh/authorized_key/sshd — a directory named to read as the
    authorized_keys file at a glance. It was never running, so there was no
    process event, and under the generic new-file rule it scored 3 points
    and was filtered out as informational.
    """
    f = {"path": "/home/kabaruntan/.ssh/authorized_key/sshd",
         "size": 7209086, "mode": 0o755}
    sigs = score_file(f, "file_created", known=False)
    assert "executable_in_ssh_dir" in {s.code for s in sigs}
    assert sum(s.weight for s in sigs) >= 50, "must be high, not informational"


def test_a_large_file_in_dot_ssh_scores_even_without_the_execute_bit():
    """A dropper left un-chmodded is still a dropper, and .ssh holds keys."""
    f = {"path": "/home/u/.ssh/hidden/payload", "size": 7_000_000, "mode": 0o600}
    assert "executable_in_ssh_dir" in {
        s.code for s in score_file(f, "file_created", known=False)}


def test_ordinary_ssh_files_are_not_flagged():
    """
    Keys, known_hosts and config live there and are small and non-executable.
    Flagging them would make the rule useless within a day.
    """
    for path, size, mode in [
        ("/home/u/.ssh/id_ed25519", 464, 0o600),
        ("/home/u/.ssh/id_rsa.pub", 738, 0o644),
        ("/home/u/.ssh/known_hosts", 4200, 0o644),
        ("/home/u/.ssh/config", 310, 0o600),
        ("/home/u/.ssh/authorized_keys", 1200, 0o600),
    ]:
        sigs = score_file({"path": path, "size": size, "mode": mode},
                          "file_created", known=False)
        assert "executable_in_ssh_dir" not in {s.code for s in sigs}, path
        assert sum(s.weight for s in sigs) < 25, path


def test_the_watch_pattern_reaches_a_file_one_level_inside_dot_ssh(agent, tmp_path):
    """
    `/home/*/.ssh/*` matched the *directory* `authorized_key`, which the
    collector skips because it is not a regular file — so the binary inside
    it was never looked at. The depth, not the rule, was the reason it went
    unseen.
    """
    from glob import glob

    d = tmp_path / "home/kabaruntan/.ssh/authorized_key"
    d.mkdir(parents=True)
    (d / "sshd").write_bytes(b"\x7fELF")

    hits = []
    for pattern in agent.DEFAULT_WATCH_PATHS:
        hits.extend(glob(str(tmp_path) + pattern))

    assert any(h.endswith("authorized_key/sshd") for h in hits), (
        "the watch patterns must reach a file nested inside .ssh"
    )


# ---------------------------------------------------------------------------
# what gets dropped when the budget runs out
# ---------------------------------------------------------------------------


def test_a_backdoor_outranks_ordinary_ssh_files_for_a_scarce_budget(agent):
    """
    The bug that hid it on a real host.

    Widening the watch list to cover .ssh directories added roughly a
    hundred mundane files on a nineteen-account box — every id_rsa,
    known_hosts and config, all new the first time the wider patterns ran.
    Watch patterns are walked in order and `/home/*/.ssh/*/*` is last, so
    the 7MB relay backdoor one level deep was precisely the event the stage
    budget ate. The file was present, the pattern matched, the agent was
    current, and nothing was reported.

    A budget is always finite. What it discards has to be chosen.
    """
    seen = {
        f"/home/acct{i}/.ssh/known_hosts": {"mode": 0o644, "size": 95}
        for i in range(120)
    }
    seen["/home/kabaruntan/.ssh/authorized_key/sshd"] = {
        "mode": 0o755, "size": 7209086}

    order = [p for p, _ in sorted(seen.items(),
                                  key=lambda kv: agent._file_priority(*kv))]
    assert order[0].endswith("authorized_key/sshd")


def test_credential_files_outrank_noise_but_not_a_planted_program(agent):
    seen = {
        "/home/u/.ssh/known_hosts": {"mode": 0o644, "size": 95},
        "/etc/shadow": {"mode": 0o000, "size": 1200},
        "/home/k/.ssh/authorized_key/sshd": {"mode": 0o755, "size": 7209086},
    }
    order = [p for p, _ in sorted(seen.items(),
                                  key=lambda kv: agent._file_priority(*kv))]
    assert order == [
        "/home/k/.ssh/authorized_key/sshd",
        "/etc/shadow",
        "/home/u/.ssh/known_hosts",
    ]


def test_the_ordering_is_stable(agent):
    """
    A report that reshuffles between runs is a report nobody can diff. Ties
    break on the path, so the same inventory always emits in the same order.
    """
    seen = {f"/home/a{i}/.ssh/config": {"mode": 0o600, "size": 300}
            for i in range(20)}
    twice = [
        [p for p, _ in sorted(seen.items(), key=lambda kv: agent._file_priority(*kv))]
        for _ in range(2)
    ]
    assert twice[0] == twice[1] == sorted(seen)


def test_the_file_budget_grew_with_the_watch_list(agent):
    """
    Covering .ssh trees roughly doubled what this stage reports on a first
    run. Leaving the budget where it was would mean the widening made the
    stage worse, not better.
    """
    assert agent.STAGE_BUDGETS["collect_files"] >= 120
    assert sum(agent.STAGE_BUDGETS.values()) == agent.MAX_EVENTS_PER_COLLECTION
