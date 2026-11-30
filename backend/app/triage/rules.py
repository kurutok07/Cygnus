"""
Deterministic triage. No LLM, no database, no I/O.

Everything here is a pure function of (event, baseline lookup). That makes it
testable against a recorded snapshot, and it means the product still detects
things when the API key is revoked or the provider is down.

WHAT THE FIELD DATA CHANGED
---------------------------
These rules were rewritten after running the collector on two real servers.
Three assumptions died:

1. "Many identical processes is suspicious" is wrong. A cPanel box runs 19
   identical php-fpm workers per hosting account, and a plain nginx host runs
   four. Parallelism is the normal state of a web server. The rule only fires
   when the process is ALSO absent from the baseline.

2. The strongest single indicator is a boolean: exe_deleted. A binary unlinked
   while still running is deliberate anti-forensics. On the compromised host it
   flagged all five hostile processes, every one of which sat outside the top
   25 by memory, by sibling count, and by every other score.

3. Webroot detection must fall back to the command line. When a binary is
   deleted, /proc/<pid>/exe resolves to nothing, so exe_path is empty and a
   path check against it silently passes. Two hostile processes running out of
   wp-includes were missed exactly this way.

The general shape: the baseline does the heavy lifting, rules only score what
survives it. A rule that fires on things nginx also does is worthless no matter
how well tuned.
"""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Callable, Iterable

# ---------------------------------------------------------------------------
# scoring
# ---------------------------------------------------------------------------

CRITICAL, HIGH, MEDIUM, LOW = 80, 50, 25, 10


@dataclass(frozen=True)
class Signal:
    code: str
    weight: int
    detail: str


# ---------------------------------------------------------------------------
# signal families
# ---------------------------------------------------------------------------
#
# Which KIND of evidence a signal is. Two signals from the same family are one
# observation restated, not corroboration: `generic_process_name` and
# `unpackaged_system_binary` both say "this binary is not what it claims to
# be", and a process tripping both has been looked at once, from one angle.
#
# Finding.opens_incident uses this. A code missing from the map is treated as
# its own family, which fails toward alerting rather than toward silence;
# test_every_signal_code_has_a_family is what stops it staying missing.
SIGNAL_FAMILY: dict[str, str] = {
    # what a configuration file now permits. These live in `auth` rather
    # than a family of their own because that is what they are about: who
    # may log in, and as whom. A weakened sshd_config and a successful login
    # from a new address are the same story told twice, and corroboration
    # should not count them as two independent angles.
    "sshd_weakened": "auth",
    "sshd_hardened": "auth",
    "sshd_changed": "auth",
    "sudo_weakened": "auth",
    "pam_weakened": "auth",
    # what the box serves, and from where
    "web_config_changed": "integrity",
    "config_changed": "integrity",
    "config_noise": "integrity",
    # a schedule written into a config file rather than a crontab
    "cron_added_in_config": "schedule",
    # what a configuration file now permits. These live in `auth` rather
    # than a family of their own because that is what they are about: who
    # may log in, and as whom. A weakened sshd_config and a successful login
    # from a new address are the same story told twice, and corroboration
    # should not count them as two independent angles.
    "sshd_weakened": "auth",
    "sshd_hardened": "auth",
    "sshd_changed": "auth",
    "sudo_weakened": "auth",
    "pam_weakened": "auth",
    # what the box serves, and from where
    "web_config_changed": "integrity",
    "config_changed": "integrity",
    "config_noise": "integrity",
    # a schedule written into a config file rather than a crontab
    "cron_added_in_config": "schedule",
    # where it runs from, or where its working directory points
    "cwd_in_temp": "location",
    "cwd_in_webroot": "location",
    "exec_from_temp": "location",
    "exec_from_webroot": "location",
    "relative_path_exec": "location",
    "listener_from_writable_path": "location",

    # what the binary claims to be, and whether a package put it there
    "generic_process_name": "identity",
    "unpackaged_system_binary": "identity",
    "unpackaged_daemon_name": "identity",
    "daemon_name_collision": "identity",
    "daemon_name_wrong_directory": "identity",
    "exec_unpackaged": "identity",

    # the binary's own lifecycle on disk
    "exe_deleted": "lifecycle",
    "exec_deleted_binary": "lifecycle",
    "file_mode_changed": "lifecycle",

    # never seen on this host before
    "first_seen": "novelty",
    "exec_first_on_host": "novelty",
    "new_listening_port": "novelty",
    "new_web_executable": "novelty",
    "watched_file_appeared": "novelty",

    # how much of the machine it is taking
    "high_memory_nonroot": "resource",
    "mass_parallel_unknown": "resource",
    "exec_repeated": "resource",

    # it fetches or executes code from somewhere else
    "exec_inline_downloader": "remote_code",
    "exec_fetch_from_volatile": "remote_code",
    "cron_downloads_or_executes": "remote_code",
    "cron_references_writable_path": "remote_code",

    # a scheduled task changed
    "cron_new": "schedule",

    # a file we watch was altered
    "critical_file_changed": "integrity",
    "critical_file_deleted": "integrity",
    "php_in_webroot_changed": "integrity",

    # executable content appeared somewhere it has no business being
    "executable_dropped_in_webroot": "placement",
    "executable_in_ssh_dir": "placement",
    "new_file_in_hidden_dir": "placement",
    "new_file_in_platform_core": "placement",

    # authentication
    "auth_bruteforce": "auth",
    "auth_success": "auth",

    # context, zero weight by construction
    "arrived_during_bulk_write": "marker",
}


@dataclass
class Finding:
    """One cluster of signals about one thing on one server."""

    cluster_key: str
    server_id: str | None
    title: str
    subject: str
    username: str | None
    signals: list[Signal] = field(default_factory=list)
    event_ids: list[int] = field(default_factory=list)
    observed_at: str | None = None

    @property
    def score(self) -> int:
        return sum(s.weight for s in self.signals)

    @property
    def severity(self) -> str:
        s = self.score
        if s >= CRITICAL:
            return "critical"
        if s >= HIGH:
            return "high"
        if s >= MEDIUM:
            return "medium"
        if s >= LOW:
            return "low"
        return "info"

    @property
    def families(self) -> set[str]:
        """
        The distinct kinds of evidence behind this finding.

        Only signals that carry weight count. Two sorts of zero-weight signal
        exist and neither is corroboration: `arrived_during_bulk_write`, a
        context marker, and the `*_withdrawn` markers detector_fault leaves
        when it retracts a rule. Letting a withdrawn rule count toward
        promotion would mean a rule just proven broken could still help open
        an incident.
        """
        return {
            SIGNAL_FAMILY.get(s.code, s.code)
            for s in self.signals
            if s.weight > 0
        }

    @property
    def opens_incident(self) -> bool:
        """
        Does this belong in front of an operator, or only in the record?

        Score alone used to decide: anything reaching LOW became an incident.
        That meant ONE signal above 10 was sufficient, so a single +15
        `cron_new` on a host where somebody legitimately added a cron job
        opened one, and so did a lone +15 `generic_process_name`. Every other
        defence in this module -- the baseline, the observation window,
        clustering, the corroboration-only weights, detector_fault -- sits
        upstream of that line and could not help, because the line asked only
        for a number.

        So below MEDIUM a finding now needs two independent families. That is
        the same corroboration principle the individual rules already apply,
        raised to the level of the finding.

        Strong single signals are untouched, which is deliberate: "no package
        put this here" (`unpackaged_daemon_name`, +45) and "the binary was
        unlinked while still running" (`exe_deleted`, +60) are facts strong
        enough to stand alone, and they clear MEDIUM by themselves.

        This never promotes anything the old rule would have dropped: the
        LOW floor still applies, and the family requirement is additional.
        """
        if self.score >= MEDIUM:
            return True
        return self.score >= LOW and len(self.families) >= 2

    def as_reasons(self) -> list[dict]:
        return [{"code": s.code, "weight": s.weight, "detail": s.detail} for s in self.signals]


# ---------------------------------------------------------------------------
# normalisation
# ---------------------------------------------------------------------------

_DIGITS = re.compile(r"\d+")
_TMPISH = re.compile(r"/(tmp|var/tmp|dev/shm)/[^/\s]+")

SUSPICIOUS_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/")

# Directories a web server can write to. A binary here was almost certainly put
# here by something that reached the web application.
WEBROOT_HINTS = (
    "/public_html/", "/www/", "/htdocs/", "/wp-content/", "/wp-includes/",
    "/web/", "/httpdocs/",
)

# Cron content that downloads or executes. The original incident's watchdog
# re-dropped its payload from cron after every kill.
CRON_RED_FLAGS = re.compile(
    r"\b(curl|wget|base64|nc|ncat|socat|chmod\s*\+x|python\s*-c|perl\s*-e|"
    r"eval|/dev/tcp/|xxd|openssl\s+enc)\b",
    re.I,
)

# Files whose contents decide what a site serves.
CRITICAL_FILE_HINTS = (
    "wp-config.php", "index.php", ".htaccess", "functions.php",
    "authorized_keys", "sshd_config", "/etc/passwd", "/etc/shadow", "mu-plugins",
)

VOWELS = set("aeiouy")

# Names that arrive from a package or do not arrive at all.
#
# THE MISS THIS CLOSES
# --------------------
# A binary named after a system daemon, in a plausible directory, not deleted
# from disk, scored zero. Seven characters, has vowels, matches its own
# basename, sits where such a thing belongs: every rule above passes it. The
# operator has met this technique in the wild. Nothing about the file's SHAPE
# is wrong, so shape was never going to catch it — but on a package-managed
# server there is a fact to check instead: no package put it there.
#
# WHY THIS LIST AND NOT A LONGER ONE
# ----------------------------------
# Every name here ships as a distribution package essentially always. The
# tempting additions — nginx, httpd, mysqld, postgres, redis, node — are left
# out precisely because compiling those from source into /usr/local is a
# normal thing for a competent administrator to do, and an unpackaged nginx
# is a Tuesday, not an intrusion. Nobody builds crond from source. The list
# is short because a false positive here costs more than the miss it closes:
# operators stop reading a rule that cries wolf, and then it catches nothing
# at all.
#
# Classic names no longer shipped by modern distributions (syslogd, klogd,
# inetd) are kept deliberately. A binary wearing a name the system itself no
# longer uses is the exact case that started this.
SYSTEM_DAEMON_NAMES = frozenset({
    # logging
    "syslogd", "rsyslogd", "syslog-ng", "klogd", "metalogd", "auditd",
    # scheduling
    "crond", "cron", "atd", "anacron",
    # init and its family
    "systemd", "systemd-journald", "systemd-logind", "systemd-udevd",
    "systemd-resolved", "systemd-networkd", "systemd-timesyncd", "init",
    "udevd", "upstart",
    # remote access and sessions
    "sshd", "sshd-session", "agetty", "getty", "login", "xinetd", "inetd",
    "telnetd", "ftpd",
    # message bus, auth, identity
    "dbus-daemon", "dbus-broker", "polkitd", "sssd", "nscd", "nslcd",
    "saslauthd", "gssproxy", "rpcbind", "rpc.statd", "rpc.idmapd",
    # time
    "chronyd", "ntpd", "ntpdate", "timesyncd",
    # hardware and housekeeping
    "irqbalance", "smartd", "rngd", "mdadm", "lvmetad", "acpid", "tuned",
    "thermald", "haveged",
    # networking
    "networkmanager", "dhclient", "dhcpcd", "wpa_supplicant", "firewalld",
    "avahi-daemon",
    # mail transport (postfix's children are all short, generic names)
    "master", "qmgr", "pickup", "cleanup", "smtpd", "tlsmgr",
    # printing and desktop bits that still appear on servers
    "cupsd", "accounts-daemon", "upowerd", "packagekitd", "snapd",
})

# Directories where a system binary belongs. A daemon-named binary outside
# these is wearing a costume in the wrong room.
SYSTEM_BIN_DIRS = (
    "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/",
    "/usr/local/bin/", "/usr/local/sbin/", "/lib/systemd/", "/usr/lib/systemd/",
    # Daemons that ship their binary beside their own data rather than in a
    # shared bin directory. Omitting these made `daemon_name_wrong_directory`
    # fire on stock polkitd at its canonical path — a +20 for being exactly
    # where the distribution puts it.
    "/usr/lib/polkit-1/", "/usr/lib/policykit-1/", "/usr/libexec/polkit-1/",
    "/usr/lib/dbus-1/", "/usr/libexec/dbus-1/",
    "/usr/lib/NetworkManager/", "/usr/libexec/NetworkManager/",
    "/usr/lib/udisks2/", "/usr/libexec/udisks2/",
    "/usr/lib/upower/", "/usr/lib/accountsservice/", "/usr/lib/packagekit/",
    "/usr/lib/snapd/", "/usr/lib/cloud-init/", "/usr/lib/open-iscsi/",
    "/usr/lib/apt/", "/usr/lib/rpm/", "/usr/lib/dpkg/",
    "/usr/lib/postfix/", "/usr/lib/dovecot/", "/usr/lib/cyrus/",
    "/usr/lib/ssh/", "/usr/lib/openssh/", "/usr/lib/sssd/",
    "/usr/lib/chromium/", "/usr/lib/firefox/",
    # Multiarch. /usr/lib/x86_64-linux-gnu/<pkg>/<binary> is where a great
    # deal of Debian ships helper daemons.
    "/usr/lib/x86_64-linux-gnu/", "/usr/lib/aarch64-linux-gnu/",
)
# Deliberately enumerated rather than allowing /usr/lib/ wholesale. A bare
# /usr/lib/ would mean an attacker could drop /usr/lib/anything/sshd and lose
# the +20 for free; naming the packages that really do ship binaries there
# keeps the rule worth something. It will need adding to, and that is the
# correct kind of maintenance — the incorrect kind is the allowlist in
# redact.py, where the cost of an omission was silently misleading a model.

# /bin/sh is a symlink to bash or dash on essentially every Linux system, so a
# shell's comm never matches its binary's basename. Not masquerading, just Unix.
# This fired on imunify360's own scheduled scan before it was added.
KNOWN_ALIASES = {"sh", "dash", "bash", "ash", "ksh", "zsh", "csh", "tcsh", "fish"}

# Binaries whose process name is expected to differ from them, because they
# run somebody else's script and take its name. Checked against exe_path's
# basename, not against comm.
INTERPRETERS = frozenset({
    "perl", "python", "python2", "python3", "ruby", "php", "php-cgi",
    "node", "nodejs", "lua", "tclsh", "awk", "gawk", "mawk", "java",
    "sh", "bash", "dash", "zsh", "ksh", "busybox",
})


def normalize_cmdline(cmdline: str) -> str:
    """
    Stable identity for a process across restarts.

    Collapses PIDs, ports and random temp names so that the same program is
    recognised tomorrow. Without this, every php-fpm respawn looks new and the
    baseline never converges.
    """
    s = _TMPISH.sub(r"/\1/X", cmdline or "")
    s = _DIGITS.sub("#", s)
    return s.strip()[:512]


def is_kernel_thread(p: dict) -> bool:
    return (p.get("cmdline") or "").startswith("[")


def path_looks_webroot(*paths: str | None) -> str | None:
    for p in paths:
        if not p:
            continue
        # Append a separator so a directory that IS the webroot matches as well
        # as one inside it. "/home/x/public_html" and "/home/x/public_html/a"
        # are both the same finding.
        low = (p if p.endswith("/") else p + "/").lower()
        if any(h in low for h in WEBROOT_HINTS):
            return p
    return None


def path_looks_temp(*paths: str | None) -> str | None:
    for p in paths:
        if not p:
            continue
        if any(p.startswith(d) for d in SUSPICIOUS_DIRS):
            return p
    return None


def cmdline_target(cmdline: str | None) -> str | None:
    """
    The thing being executed, from the command line.

    Needed because exe_path is empty for a deleted binary, which is exactly
    when we most want to know where it lived.
    """
    if not cmdline:
        return None
    first = cmdline.split()[0] if cmdline.split() else ""
    if first.endswith(("/python3", "/python", "/bash", "/sh", "/perl")) or first in (
        "python3", "python", "bash", "sh", "perl",
    ):
        parts = cmdline.split()
        return parts[1] if len(parts) > 1 else first
    return first or None


def wears_daemon_name(comm: str | None, exe_path: str | None) -> str | None:
    """The daemon name this process is wearing, by comm or by binary name."""
    for candidate in (comm, posixpath.basename(exe_path) if exe_path else None):
        if candidate and candidate.lower() in SYSTEM_DAEMON_NAMES:
            return candidate
    return None


def in_system_bin_dir(path: str | None) -> bool:
    return bool(path) and any(path.startswith(d) for d in SYSTEM_BIN_DIRS)


def generic_name(comm: str, exe_path: str | None) -> bool:
    """
    Short, opaque process name that does not correspond to its binary.

    zsvc, x64_nc and ms all qualify. nginx does not (it has vowels and matches
    its binary). Deliberately conservative: this is worth little on its own and
    only contributes alongside something else.
    """
    if not comm or len(comm) > 6:
        return False
    if comm in KNOWN_ALIASES:
        return False
    if any(ch in VOWELS for ch in comm.lower()):
        return False
    # Requires positive evidence of a mismatch. When exe_path is unknown we
    # cannot show the name is a lie, and "cannot disprove" is not a signal.
    # This fired on mysqld and sh before the check was inverted.
    if not exe_path:
        return False

    # An interpreter's process name never matches its binary, and that is not
    # a lie — it is how every script on the system runs. ConfigServer's LFD
    # is `lfd` running as /usr/bin/perl; a Python daemon is its own name
    # running as /usr/bin/python3. This rule's premise is "the name
    # misdescribes the binary", and for an interpreter the name is the most
    # accurate description available.
    #
    # The cost is that a hostile script running under perl loses this one
    # 15-point corroborating signal. The benefit is that it stops firing on
    # every CSF, CloudLinux and Python daemon on every host, forever — which
    # it did, on the first CloudLinux box this ever saw.
    if posixpath.basename(exe_path) in INTERPRETERS:
        return False

    return not posixpath.basename(exe_path).startswith(comm)


# ---------------------------------------------------------------------------
# rules
# ---------------------------------------------------------------------------

# Returns True when this identity is already known-normal on this server.
BaselineFn = Callable[[str, str], bool]


def score_process(p: dict, known: bool, suppressed: bool = False) -> list[Signal]:
    """
    `known` — this identity is normal on this server (seen enough times, or
    marked so by an operator). Most rules gate on it.

    `suppressed` — an operator explicitly said "stop telling me about this".
    Narrower than `known`, and the only thing the ungated rules honour. The
    two are separated because "the baseline learned it" and "a human decided
    it" are different claims, and a rule that ignores the first must still
    respect the second or it can never be turned off.
    """
    out: list[Signal] = []
    if is_kernel_thread(p):
        return out

    cwd_in_temp: str | None = None
    cwd_in_webroot: str | None = None
    comm = p.get("comm") or ""
    cmdline = p.get("cmdline") or ""
    exe = p.get("exe_path")
    cwd = p.get("cwd")
    target = cmdline_target(cmdline)
    uid = p.get("uid", 0)

    # --- conclusive on its own ------------------------------------------
    # Deliberate anti-forensics. Legitimate software effectively never does
    # this; a dropper that unlinks its payload after exec always does.
    if p.get("exe_deleted"):
        out.append(Signal("exe_deleted", 60,
                          f"binary unlinked while still running: {target or comm}"))

    # --- where it lives --------------------------------------------------
    # WHERE THE BINARY IS, NOT WHERE IT HAPPENS TO BE WORKING.
    #
    # `cwd` used to sit alongside exe and target here, which made a program
    # installed in a perfectly normal place score 40 for having chdir'd
    # somewhere interesting. On a shared host that is not an edge case, it is
    # the web server:
    #
    #     cmdline=php-fpm: pool kabaruntan
    #     exe_path=/usr/local/php83/sbin/php-fpm
    #     cwd=/home/kabaruntan/domains/<site>/public_html
    #
    # Changing into the pool's document root is php-fpm's entire job, and
    # every worker on a nineteen-site box did it. Two HIGH incidents came out
    # of that, alongside `mass_parallel_unknown` firing on what a worker pool
    # by definition is.
    #
    # The lesson was already learned once for /tmp, three lines below, when
    # the same conflation scored OpenLiteSpeed on every CloudLinux host — and
    # the fix was never carried up to the webroot rule above it. Both now
    # read the same way: the binary's own location scores, the working
    # directory corroborates.
    #
    # cmdline `target` stays in the strong test on purpose. When a binary has
    # been unlinked, exe_path is empty and the command line is the only
    # record of what was run — which is exactly the zsvc case.
    if not known:
        web = path_looks_webroot(exe, target)
        if web:
            out.append(Signal("exec_from_webroot", 40,
                              f"executing from a web-writable directory: {web}"))
        elif p.get("under_webroot"):
            out.append(Signal("exec_from_webroot", 40,
                              "executing from a configured web root"))
        elif path_looks_webroot(cwd) or p.get("cwd_under_webroot"):
            cwd_in_webroot = cwd or "a configured web root"  # corroboration only

        # The binary itself living in a world-writable directory is the
        # signal. A binary that lives somewhere real and merely *works* in
        # one is a much weaker claim, and conflating the two scored
        # OpenLiteSpeed at 35 on every CloudLinux host — lshttpd chdirs into
        # /tmp/lshttpd on start, which is its documented runtime directory.
        tmp = path_looks_temp(exe, target)
        if tmp:
            out.append(Signal("exec_from_temp", 35, f"executing from {tmp}"))
        elif path_looks_temp(cwd):
            cwd_in_temp = cwd        # corroboration only; appended below

    if cmdline.startswith("./") or (target or "").startswith("./"):
        out.append(Signal("relative_path_exec", 20,
                          f"launched by relative path: {cmdline[:80]}"))

    # --- what it calls itself --------------------------------------------
    if generic_name(comm, exe):
        out.append(Signal("generic_process_name", 15,
                          f"short opaque name not matching its binary: {comm}"))

    # --- resources --------------------------------------------------------
    rss_mb = (p.get("rss_kb") or 0) // 1024
    if uid != 0 and rss_mb >= 1024:
        out.append(Signal("high_memory_nonroot", 20,
                          f"{rss_mb}MB resident as {p.get('username') or uid}"))

    # --- parallelism, but ONLY when unfamiliar ---------------------------
    # This is the rule the field data nearly killed. 19 identical php-fpm
    # workers is normal on cPanel; ten identical unknowns is not.
    siblings = p.get("identical_siblings", 1)
    if siblings >= 5 and not known:
        out.append(Signal("mass_parallel_unknown", 25,
                          f"{siblings} identical instances of an unfamiliar process"))

    # --- who put it there -------------------------------------------------
    # Last, so the corroboration rule below can see everything else that fired.
    #
    # `is False` is load-bearing and not a style choice. pkg_managed is
    # three-valued: None means the agent could not ask — no package manager on
    # the box, a query budget that ran out, an agent older than 0.2.0 — and a
    # truthiness test would read that silence as an accusation. Most container
    # images have no rpmdb at all.
    unpackaged = p.get("pkg_managed") is False
    daemon_name = wears_daemon_name(comm, exe)

    if unpackaged and daemon_name and not suppressed:
        # NOT baseline-gated, and that is the whole point.
        #
        # This rule exists for a binary that looks permanent and legitimate.
        # Gate it on the baseline and an impostor installed before or during
        # the 48-hour observation window becomes invisible forever — which is
        # precisely the attack against a baseline-driven system, and the same
        # reasoning that keeps exe_deleted ungated. It costs a repeat finding
        # on a genuinely unpackaged daemon, so it honours an explicit operator
        # suppression (state 'suppressed') even though it ignores the
        # automatic promotion to 'benign'.
        out.append(Signal(
            "unpackaged_daemon_name", 45,
            f"'{daemon_name}' at {exe or target} belongs to no installed package",
        ))
        # Wearing the name is one thing. The real one being installed
        # elsewhere at the same time is the impostor caught in the act.
        if p.get("name_collision"):
            out.append(Signal(
                "daemon_name_collision", 25,
                f"a packaged binary named '{daemon_name}' also exists elsewhere",
            ))
        if not in_system_bin_dir(exe):
            out.append(Signal(
                "daemon_name_wrong_directory", 20,
                f"daemon name running from {posixpath.dirname(exe or target or '?')}",
            ))
    elif unpackaged and not known and out and in_system_bin_dir(exe):
        # Corroboration only — note the `out` in the condition.
        #
        # An unpackaged binary under /usr/local is ordinary: DirectAdmin,
        # LiteSpeed and every cPanel PHP build on the reference host live
        # there, and none of them came from rpm. On its own this signal would
        # open a low-severity incident for each of them on every new server,
        # which is the crying-wolf failure the rest of this file was written
        # to avoid. It only adds weight to a process something else already
        # flagged.
        out.append(Signal("unpackaged_system_binary", 15,
                          f"no installed package owns {exe}"))

    # Working out of a temporary directory, for a binary that does not live
    # in one. Corroboration only — note the `out` in the condition. Plenty of
    # legitimate daemons use /tmp for runtime state, and on its own this
    # would open an incident for each of them; next to something already
    # suspicious it is worth having.
    if cwd_in_temp and out:
        out.append(Signal("cwd_in_temp", 12,
                          f"working directory is {cwd_in_temp}"))

    # Same reasoning as cwd_in_temp, and the same `out` gate. On its own this
    # describes every php-fpm worker and every CGI process on the box; next
    # to something already suspicious it is worth having, because a web shell
    # spawning a shell does leave a process working out of the docroot.
    if cwd_in_webroot and out:
        out.append(Signal("cwd_in_webroot", 12,
                          f"working directory is inside web content: {cwd_in_webroot}"))

    # A process nobody has seen before is mildly interesting, and it is what
    # gives the other signals something to attach to.
    if not known and out:
        out.append(Signal("first_seen", 5, "not present in this server's baseline"))

    return out


def score_exec(e: dict, known: bool, suppressed: bool = False) -> list[Signal]:
    """
    Score a short-lived process seen through auditd.

    Deliberately not a copy of score_process with different field names. A
    transient exec carries different evidence: there is no RSS, no listening
    socket and no parent still alive to inspect, but there *is* the exact argv
    and a count of how many times this precise command ran.

    The hard part here is that the obvious rule is wrong. `sh -c` is the most
    common exec on any Linux box — cron runs one per job, systemd runs one per
    unit with a shell in it — so "inline code" on its own would fire hundreds
    of times an hour on a perfectly healthy server and teach an operator to
    close the tab. What distinguishes a payload is not the `-c`, it is what
    follows it, which is why the inline rule below tests the argv against the
    same red flags the cron collector uses rather than the flag itself.
    """
    out: list[Signal] = []

    exe = e.get("exe_path") or ""
    argv = e.get("argv") or ""
    comm = e.get("comm") or ""
    count = int(e.get("exec_count") or 1)
    reasons = set(e.get("reasons") or [])

    # --- ungated: true whether or not the baseline has seen it -------------
    #
    # These stay loud for a learned identity because "we have seen this
    # before" is not reassurance when the thing itself is the problem. They
    # still honour an explicit human decision to silence them.
    if not suppressed:
        if e.get("exe_deleted") or "(deleted)" in exe:
            out.append(Signal("exec_deleted_binary", 60,
                              f"{comm or 'a process'} ran from a binary that had "
                              f"already been unlinked"))

        tmp = path_looks_temp(exe)
        if tmp:
            out.append(Signal("exec_from_temp", 35,
                              f"executed {tmp}, which is world-writable and not "
                              f"where software is installed"))

        web = path_looks_webroot(exe) or (
            e.get("under_webroot") and exe or None
        )
        if web:
            out.append(Signal("exec_from_webroot", 40,
                              f"executed {web}, inside web-servable content"))

        # Inline code is only interesting for what it says. CRON_RED_FLAGS is
        # the same test applied to crontab lines, and it is the same question:
        # does this command fetch something, decode something, or open a
        # socket?
        if "inline_code" in reasons and CRON_RED_FLAGS.search(argv):
            out.append(Signal("exec_inline_downloader", 45,
                              f"{comm} ran inline code that fetches or decodes: "
                              f"{argv[:160]}"))

        if "fetch_from_volatile_cwd" in reasons:
            out.append(Signal("exec_fetch_from_volatile", 30,
                              f"{comm} fetched while working in "
                              f"{e.get('cwd') or 'a temporary directory'}"))

    if suppressed:
        return []

    # --- corroboration: adds weight, never opens an incident alone ---------
    if out:
        # Repetition is what separates a beacon from a one-off. No interval
        # data is available here — auditd gives a count per window, not a
        # rhythm — so this claims only what it can see.
        if count >= 20:
            out.append(Signal("exec_repeated", 15,
                              f"ran {count} times in one collection window"))

        if e.get("pkg_managed") is False and in_system_bin_dir(exe):
            # Same reasoning as unpackaged_system_binary: a binary wearing a
            # system directory that no package will admit to. Worth nothing
            # alone, worth a lot next to the signals above.
            out.append(Signal("exec_unpackaged", 15,
                              f"no installed package owns {exe}"))

        if e.get("new_to_this_host") and not known:
            out.append(Signal("exec_first_on_host", 8,
                              "this host has never run this command before"))

    return out


def score_cron(c: dict, known: bool) -> list[Signal]:
    out: list[Signal] = []
    content = c.get("content") or c.get("content_after") or ""

    hit = CRON_RED_FLAGS.search(content)
    if hit:
        out.append(Signal("cron_downloads_or_executes", 45,
                          f"scheduled task uses {hit.group(0)}"))

    if path_looks_webroot(content) or path_looks_temp(content):
        out.append(Signal("cron_references_writable_path", 30,
                          "scheduled task references a web-writable or temp path"))

    if not known:
        weight = 15 if c.get("scope") in ("user_crontab", "cron_d") else 8
        out.append(Signal("cron_new", weight,
                          f"new {c.get('scope')} entry for {c.get('owner') or 'root'}"))

    return out


# A platform update writes this many new files at once, or more. Below it,
# files arriving together are a handful somebody put there.
#
# Calibrated against the reference host: a WordPress core upgrade touches
# roughly 1,900 PHP files and a large plugin several hundred, while the real
# compromise wrote ten. Forty is comfortably between the two and errs toward
# staying quiet during legitimate maintenance — the failure that gets a tool
# switched off is the one that fires every upgrade night.
BULK_WRITE = 40


def _is_executable_in_credential_dir(f: dict, path: str) -> bool:
    """
    A program sitting in an SSH credential directory.

    Detected by mode rather than by name, because the name is the attacker's
    choice and `sshd` was chosen precisely to survive a glance. Size is the
    secondary tell: .ssh holds keys and a config, none of which is a
    megabyte.
    """
    if "/.ssh/" not in path:
        return False
    mode = f.get("mode") or 0
    if mode & 0o111:
        return True
    # Not executable, but far too large to be a key or a config file. A
    # dropper left without the execute bit is still a dropper.
    return (f.get("size") or 0) > 1_000_000


def _score_new_web_file(f: dict, path: str) -> list[Signal]:
    """
    A file that has APPEARED in web content.

    This exists because watching named paths cannot catch a web shell. On the
    reference host, ten of them were written on 13 September with names
    nobody could have listed in advance — `kiw.php`, `plug-nstal.php`,
    `data.php` inside a directory called `...` — and every one went
    unreported.

    The hard part is not noticing new files. It is that WordPress writes
    hundreds of them every time it updates, so a rule that fires on "new PHP
    in a webroot" alerts on every upgrade night and gets switched off within
    a week. Everything below turns on distinguishing the two.
    """
    out: list[Signal] = []
    name = posixpath.basename(path)
    bulk = (f.get("arrived_with") or 1) >= BULK_WRITE

    # An executable binary in web content is not a content management
    # system doing its job, whatever else is going on. Ungated by the bulk
    # test on purpose: an update writes PHP, not ELF.
    if f.get("file_executable") and not (name.lower().endswith((".php", ".cgi", ".pl", ".py"))):
        out.append(Signal("executable_dropped_in_webroot", 50,
                          f"an executable file appeared in web content: {path}"))

    if bulk:
        # Hundreds of files at once is an update. Say so rather than staying
        # silent — a reader who sees nothing cannot tell that this was
        # considered and dismissed.
        if out:
            out.append(Signal("arrived_during_bulk_write", 0,
                              f"appeared alongside {f['arrived_with']} others, "
                              f"which is the shape of a platform update"))
        return out

    # --- a handful of files, deliberately placed ------------------------

    if f.get("in_hidden_dir"):
        # A directory named `...` reads as `..` at a glance and sorts oddly.
        # Web content has no legitimate use for a hidden directory.
        out.append(Signal("new_file_in_hidden_dir", 45,
                          f"appeared inside a hidden directory: {path}"))

    if f.get("in_platform_core"):
        # wp-includes and wp-admin belong to WordPress. Files arrive there
        # when WordPress updates itself, which is the bulk case already
        # returned above. A handful arriving there is somebody else.
        out.append(Signal("new_file_in_platform_core", 40,
                          f"appeared in a platform directory that only updates "
                          f"should write to: {path}"))
    elif f.get("web_executable"):
        # Ordinary new PHP outside core: real, weak, and the thing the other
        # signals attach to.
        out.append(Signal("new_web_executable", 15,
                          f"new web-executable file: {name}"))

    return out


def score_file(
    f: dict,
    event_type: str,
    known: bool,
    config_changes: list[dict] | None = None,
) -> list[Signal]:
    """
    A file EXISTING is not a signal. A file CHANGING is.

    The first collection on any server reports every watched path as created,
    which on a 28-account hosting box is 85 findings about wp-config.php files
    that have been sitting there for years. Creation only counts for a path the
    server has not seen before, and even then it is weak.
    """
    out: list[Signal] = []
    path = f.get("path") or ""
    low = path.lower()
    critical = any(h in low for h in CRITICAL_FILE_HINTS)

    if event_type == "file_created" and known:
        return out

    if event_type == "file_changed":
        # When the content was captured, score what actually changed.
        #
        # Without this every edit to sshd_config is worth 30 points, which
        # is wrong in both directions at once: a package upgrade that
        # reflows comments in four files opens four incidents that mean
        # nothing, and `PermitRootLogin yes` is buried among them at the
        # same weight. config_changes is None when no diff was available --
        # the file is not captured, or this is its first capture -- and the
        # flat score is still the right answer then, because a hash really
        # is all we know.
        if config_changes is not None:
            if not config_changes:
                # Compared, and nothing meaningful moved. Recorded rather
                # than dropped: "we looked and it was comments" is worth one
                # line on a timeline, and silence here would be
                # indistinguishable from the collector having failed.
                out.append(Signal(
                    "config_noise", 2,
                    f"changed, but only comments or whitespace: {path}"))
            else:
                for change in config_changes:
                    out.append(Signal(
                        change["code"],
                        int(change["weight"]),
                        f"{change['detail']} [{path}]",
                    ))
        else:
            out.append(Signal("critical_file_changed", 30 if critical else 12,
                              f"contents changed: {path}"))
        if f.get("mode_before") != f.get("mode_after"):
            out.append(Signal("file_mode_changed", 15,
                              f"permissions changed {f.get('mode_before')} -> {f.get('mode_after')}"))
    elif event_type == "file_deleted":
        out.append(Signal("critical_file_deleted", 35 if critical else 12,
                          f"removed: {path}"))
    elif event_type == "file_created" and f.get("in_webroot"):
        out.extend(_score_new_web_file(f, path))
    elif event_type == "file_created" and _is_executable_in_credential_dir(f, path):
        # An executable appearing inside a .ssh directory.
        #
        # The reference host carried a 7MB relay backdoor at
        # .ssh/authorized_key/sshd — a directory named to read as the
        # authorized_keys file at a glance. It was never running, so no
        # process event, and under the generic file rule it scored 3 points
        # and was filtered out as informational.
        #
        # Nothing legitimate puts a program in .ssh. That directory holds
        # keys and a config file, all of them small and none of them
        # executable, and its permissions are the reason an attacker likes
        # it: it is already private, so a file hidden there is hidden well.
        out.append(Signal("executable_in_ssh_dir", 55,
                          f"an executable file appeared in an SSH "
                          f"credential directory: {path}"))
    elif event_type == "file_created":
        # Deliberately weak. A new PHP file in a webroot is worth a look; a
        # newly-observed one is usually just the first time we looked.
        # Below the LOW threshold on purpose: a watched file merely being
        # present must never open a finding by itself.
        out.append(Signal("watched_file_appeared", 8 if critical else 3,
                          f"appeared: {path}"))

    # Only for content changes. A PHP file merely being present in a webroot is
    # what a webroot is.
    if event_type in ("file_changed", "file_deleted") and path_looks_webroot(path) \
            and low.endswith((".php", ".phtml", ".php5", ".php7")):
        out.append(Signal("php_in_webroot_changed", 15,
                          "PHP file in a web-served directory"))
    return out


def score_port(p: dict, known: bool) -> list[Signal]:
    out: list[Signal] = []
    if known:
        return out

    addr = p.get("local_address") or ""
    exposed = addr in ("0.0.0.0", "::", "")
    out.append(Signal("new_listening_port", 20 if exposed else 10,
                      f"{p.get('proto')}/{p.get('local_port')} opened by "
                      f"{p.get('comm') or 'unknown'}"
                      f"{' on all interfaces' if exposed else ''}"))

    exe = p.get("exe_path")
    if path_looks_webroot(exe) or path_looks_temp(exe):
        out.append(Signal("listener_from_writable_path", 40,
                          f"listener binary lives at {exe}"))
    return out


def score_auth(a: dict, event_type: str) -> list[Signal]:
    out: list[Signal] = []
    if event_type == "auth_failure":
        n = a.get("repeat_count", 1)
        # Deliberately low. Internal networks generate this constantly; on the
        # first real deployment a vulnerability scanner had produced 1,014
        # failures against one host. It matters as context, not as an alert.
        if n >= 100:
            out.append(Signal("auth_bruteforce", 12,
                              f"{n} failed logins for {a.get('username')} from {a.get('source_ip')}"))
    elif event_type == "auth_success":
        out.append(Signal("auth_success", 3,
                          f"{a.get('username')} logged in from {a.get('source_ip')}"))
    return out


# ---------------------------------------------------------------------------
# clustering
# ---------------------------------------------------------------------------


def cluster_key_for(event_type: str, payload: dict) -> str:
    if event_type == "process_exec":
        # Not the generic process key: an exec has no cmdline field, so the
        # fallback would collapse every `sh -c` on the box into one cluster
        # and title the incident after the shell rather than the payload.
        return "exec:" + normalize_cmdline(
            payload.get("argv") or payload.get("exe_path") or payload.get("comm") or ""
        )
    if event_type.startswith("process_"):
        return "proc:" + normalize_cmdline(payload.get("cmdline") or payload.get("comm") or "")
    if event_type.startswith("cron_"):
        return "cron:" + str(payload.get("entry_id") or payload.get("file_path") or "")
    if event_type.startswith("file_"):
        return "file:" + str(payload.get("path") or "")
    if event_type.startswith("port_"):
        return f"port:{payload.get('proto')}:{payload.get('local_port')}"
    if event_type.startswith("auth_"):
        return f"auth:{payload.get('source_ip')}"
    return f"other:{event_type}"


def triage(
    events: Iterable[dict],
    is_known: BaselineFn,
    *,
    is_suppressed: BaselineFn | None = None,
    observing: bool = False,
    tally: dict[str, int] | None = None,
) -> list[Finding]:
    """
    Score a batch of events into findings.

    `events` are dicts with id, server_id, event_type, observed_at, subject and
    payload. `is_known(dimension, key)` answers whether this identity is
    already normal on this server. `is_suppressed` answers the narrower
    question of whether an operator explicitly silenced it; when omitted,
    nothing is suppressed, which is the safe default for offline tooling.

    `tally`, if given, is filled with how many scored events each signal code
    fired on. It is counted here and not from the returned findings because
    clustering merges by account: eight daemons running as root become one
    finding carrying one copy of each reason, and the fact that a rule fired
    eight separate times is not recoverable afterwards. detector_fault.py
    needs exactly that count.

    During the observation window nothing is scored. A baseline built on a
    compromised host
    records the attacker's processes as normal, permanently, which is why this
    returns empty rather than being merely quieter.
    """
    if observing:
        return []

    muted = is_suppressed or (lambda _dim, _key: False)
    clusters: dict[str, Finding] = {}

    for ev in events:
        etype = ev["event_type"]
        payload = ev.get("payload") or {}
        signals: list[Signal] = []

        if etype == "process_started":
            identity = normalize_cmdline(payload.get("cmdline") or "")
            signals = score_process(
                payload, is_known("process", identity), muted("process", identity)
            )
        elif etype == "process_exec":
            # Keyed on the argv, not the cmdline field a polled process has.
            # Two `sh -c` execs with different code are different things and
            # must not share a baseline entry.
            identity = normalize_cmdline(payload.get("argv") or payload.get("comm") or "")
            signals = score_exec(
                payload, is_known("process", identity), muted("process", identity)
            )
        elif etype in ("cron_added", "cron_modified"):
            known = is_known("cron", str(payload.get("entry_id") or ""))
            signals = score_cron(payload, known)
        elif etype in ("file_changed", "file_deleted", "file_created"):
            known = is_known("file", str(payload.get("path") or ""))
            # Attached to the EVENT, not to the payload: the payload is what
            # the agent said and is immutable, while this is an
            # interpretation the control plane made by comparing two
            # captures of the same file.
            signals = score_file(
                payload, etype, known, ev.get("config_changes")
            )
        elif etype == "port_opened":
            known = is_known(
                "port", f"{payload.get('proto')}:{payload.get('local_port')}"
            )
            signals = score_port(payload, known)
        elif etype in ("auth_failure", "auth_success"):
            signals = score_auth(payload, etype)

        if tally is not None:
            # Counted BEFORE the empty-signal skip, and that placement is the
            # whole value of the tally.
            #
            # The population a package-ownership rule claims to discriminate
            # within is every daemon on the host, not every daemon that
            # already looked odd. Counting only the ones with signals means a
            # host where five planted daemons are the only daemons with
            # findings shows five out of five — and the guard withdraws the
            # rule that caught them. Counting the quiet ones too means those
            # five sit against a denominator of forty.
            #
            # The denominator is still only as complete as the batch. A
            # process is reported once per identity, so a steady-state host
            # re-reports nothing and the count is thin. That is survivable
            # because the failure this guards against — an empty or
            # unreadable package database — shows itself at boot or at first
            # enrolment, which is exactly when every daemon reports at once.
            if etype in ("process_started", "process_exec") and wears_daemon_name(
                payload.get("comm") or "", payload.get("exe_path")
            ):
                tally["wears_daemon_name"] = tally.get("wears_daemon_name", 0) + 1

            # Per event, not per signal: a code that fires twice on one
            # process is still one accusation about one thing.
            for code in {s.code for s in signals}:
                tally[code] = tally.get(code, 0) + 1

        if not signals:
            continue

        key = cluster_key_for(etype, payload)
        f = clusters.get(key)
        if f is None:
            f = Finding(
                cluster_key=key,
                server_id=ev.get("server_id"),
                title=_title_for(etype, payload),
                subject=ev.get("subject") or "",
                username=payload.get("username") or payload.get("owner"),
                observed_at=ev.get("observed_at"),
            )
            clusters[key] = f

        # Same signal from ten sibling processes is one signal, not ten.
        have = {s.code for s in f.signals}
        f.signals.extend(s for s in signals if s.code not in have)
        if ev.get("id") is not None:
            f.event_ids.append(ev["id"])

    return _merge_by_actor(
        [f for f in clusters.values() if f.opens_incident]
    )


def _title_for(etype: str, payload: dict) -> str:
    if etype == "process_exec":
        # Named as short-lived on purpose. An operator who goes looking for
        # this in `ps` will not find it, and the title should say why before
        # they conclude the tool is making things up.
        return f"Short-lived process: {payload.get('comm') or 'unknown'}"
    if etype.startswith("process_"):
        return f"Suspicious process: {payload.get('comm') or 'unknown'}"
    if etype.startswith("cron_"):
        return f"Scheduled task change ({payload.get('owner') or 'root'})"
    if etype.startswith("file_"):
        return f"File integrity: {posixpath.basename(payload.get('path') or '?')}"
    if etype.startswith("port_"):
        return f"New listener on {payload.get('proto')}/{payload.get('local_port')}"
    if etype.startswith("auth_"):
        return f"Authentication activity from {payload.get('source_ip')}"
    return "Anomaly"


def _merge_by_actor(findings: list[Finding]) -> list[Finding]:
    """
    Three hostile processes under one account are one incident, not three.

    Merges same-server findings that share a username, which is what turns
    "zsvc, x64_nc, ms" into a story rather than a list.
    """
    by_actor: dict[tuple, list[Finding]] = {}
    standalone: list[Finding] = []

    for f in findings:
        if f.username and f.server_id:
            by_actor.setdefault((f.server_id, f.username), []).append(f)
        else:
            standalone.append(f)

    merged: list[Finding] = []
    for (server_id, user), group in by_actor.items():
        if len(group) == 1:
            merged.append(group[0])
            continue
        lead = max(group, key=lambda g: g.score)
        combined = Finding(
            cluster_key=f"actor:{server_id}:{user}",
            server_id=server_id,
            title=f"{len(group)} findings under account '{user}'",
            subject=lead.subject,
            username=user,
            observed_at=lead.observed_at,
        )
        seen: set[str] = set()
        for g in group:
            for s in g.signals:
                if s.code not in seen:
                    seen.add(s.code)
                    combined.signals.append(s)
            combined.event_ids.extend(g.event_ids)
        merged.append(combined)

    return sorted(merged + standalone, key=lambda f: -f.score)
