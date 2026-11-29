"""
Where a binary LIVES scores. Where it happens to be WORKING corroborates.

THE BUG THIS EXISTS TO PREVENT

`path_looks_webroot(exe, target, cwd)` treated the working directory as
equal evidence to the binary's own path. On a shared host that is not an
edge case, it is the web server:

    cmdline=php-fpm: pool kabaruntan
    exe_path=/usr/local/php83/sbin/php-fpm
    cwd=/home/kabaruntan/domains/<site>/public_html

Changing into the pool's document root is php-fpm's entire job. Every
worker on a nineteen-site DirectAdmin box did it, and two HIGH incidents
came out of it — compounded by `mass_parallel_unknown` firing on what a
worker pool by definition is.

The same conflation had already been found once, for /tmp, where it scored
OpenLiteSpeed on every CloudLinux host because lshttpd chdirs into
/tmp/lshttpd on start. That one was fixed. The fix was never carried up
three lines to the webroot rule, so the identical bug sat directly above
the comment explaining it.

WHAT MUST NOT REGRESS

cmdline `target` stays in the strong test. When a binary is unlinked,
exe_path is empty and the command line is the only record of what ran —
which is the zsvc case, the most serious finding on the fleet. A fix that
quietened php-fpm by also quietening that would be a bad trade.
"""
from __future__ import annotations

from app.triage.rules import score_process


def _score(**p):
    p.setdefault("identical_siblings", 1)
    p.setdefault("uid", 1000)
    sigs = score_process(p, known=False)
    return {s.code: s.weight for s in sigs}, sum(s.weight for s in sigs)


def _severity(total: int) -> str:
    return ("critical" if total >= 80 else "high" if total >= 50
            else "medium" if total >= 25 else "low" if total >= 10 else "info")


# ---------------------------------------------------------------------------
# the false positives
# ---------------------------------------------------------------------------

def test_a_php_fpm_worker_in_its_pools_docroot_is_not_high():
    """Incidents 7 and 10, verbatim from the fleet."""
    codes, total = _score(
        comm="php-fpm", cmdline="php-fpm: pool kabaruntan",
        exe_path="/usr/local/php83/sbin/php-fpm",
        cwd="/home/kabaruntan/domains/kabar.untan.ac.id/public_html",
        username="kabaruntan", identical_siblings=9,
    )
    assert "exec_from_webroot" not in codes, (
        "the binary is where PHP installs it; only the cwd was in a webroot"
    )
    assert codes.get("cwd_in_webroot") == 12, "still worth recording"
    assert _severity(total) != "high"


def test_openlitespeed_in_its_own_runtime_directory_is_not_high():
    """Incident 9. The /tmp half of the same mistake."""
    codes, total = _score(
        comm="litespeed", cmdline="openlitespeed (lshttpd - main)",
        exe_path="/usr/local/lsws-tcab/bin/openlitespeed",
        cwd="/tmp/lshttpd", uid=0, username="root", identical_siblings=2,
    )
    assert "exec_from_temp" not in codes
    assert _severity(total) in ("info", "low")


def test_the_corroboration_signal_never_fires_alone():
    """
    Gated on something else having fired, like cwd_in_temp. Un-gated it
    would open a low-severity incident for every CGI process on the box,
    which is the crying-wolf failure the whole file is written against.
    """
    codes, _ = _score(
        comm="httpd", cmdline="/usr/sbin/httpd -DFOREGROUND",
        exe_path="/usr/sbin/httpd", cwd="/home/u/public_html", uid=0,
    )
    assert codes == {}


# ---------------------------------------------------------------------------
# what must still fire
# ---------------------------------------------------------------------------

def test_a_binary_that_actually_lives_in_a_webroot_still_scores_full():
    codes, _ = _score(
        comm="x64_nc", cmdline="./x64_nc",
        exe_path="/home/u/domains/s.ac.id/public_html/wp-includes/x64_nc",
        cwd="/home/u/domains/s.ac.id/public_html",
    )
    assert codes["exec_from_webroot"] == 40
    assert "cwd_in_webroot" not in codes, "not both — it is one finding"


def test_an_unlinked_binary_is_still_judged_by_its_command_line():
    """
    THE ONE THAT MUST NOT BREAK.

    zsvc: exe_path is empty because the file was unlinked, so the command
    line is the only record of what ran. If the fix had dropped `target`
    along with `cwd`, the most serious finding on the fleet would have lost
    its location evidence.
    """
    codes, total = _score(
        comm="zsvc", cmdline="./zsvc", exe_path=None, exe_deleted=True,
        cwd="/home/admin", username="admin",
    )
    assert codes["exe_deleted"] == 60
    assert codes["relative_path_exec"] == 20
    assert _severity(total) == "critical"


def test_a_webshell_dropping_a_binary_into_content_still_scores():
    codes, _ = _score(
        comm="kworker", cmdline="/home/u/public_html/.../kworker",
        exe_path=None, exe_deleted=True,
        cwd="/home/u/public_html/...",
    )
    # target carries it when exe_path is gone
    assert codes["exec_from_webroot"] == 40
    assert codes["exe_deleted"] == 60


def test_a_binary_running_out_of_tmp_still_scores_full():
    codes, _ = _score(
        comm="ms", cmdline="/tmp/.x/ms", exe_path="/tmp/.x/ms", cwd="/tmp/.x",
    )
    assert codes["exec_from_temp"] == 35
    assert "cwd_in_temp" not in codes


def test_the_two_corroboration_signals_read_the_same_way():
    """
    cwd_in_temp and cwd_in_webroot are the same idea about two directories,
    and the bug was that only one of them had been got right. Holding their
    weight and their gating identical is what stops them drifting apart
    again — which is how the webroot one ended up wrong while the comment
    explaining the correct shape sat three lines below it.
    """
    import inspect

    src = inspect.getsource(score_process)
    for code in ("cwd_in_temp", "cwd_in_webroot"):
        assert f'Signal("{code}", 12' in src, f"{code} should weigh 12"
        assert f"if {code} and out:" in src, f"{code} should be gated on out"
