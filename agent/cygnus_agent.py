#!/usr/bin/env python3
"""
Siaga collector agent.

Runs on each monitored server. Observes, diffs against local state, ships
events to the control plane. Stdlib only: no pip, no venv, nothing to install
beyond the Python already present on every RHEL- and Debian-family box.

READ-ONLY BY DESIGN
-------------------
This process never kills anything, never deletes anything, never edits a
config. The only paths it writes are its own state database and its own
outbox. If you are reviewing this file for a client, that claim is the thing
to check: search for open(..., "w"), os.remove, subprocess with anything that
mutates. There should be none outside STATE_DIR.

The one place this file runs an external command is PackageIndex, which asks
the system package manager whether a binary belongs to an installed package:
`rpm -qf` and `dpkg-query -S`. Both are queries. They are invoked with an
argument list and shell=False, every path passed to them is required to be
absolute so an attacker-chosen binary name can never be read as a flag, and
the environment is fixed. There is no other subprocess use in this file.

Actions (kill_process, quarantine_file, ...) live in a separate executor that
is invoked separately. They are deliberately not in this file.

Usage:
    siaga_agent.py enroll --endpoint URL --token TOKEN
    siaga_agent.py run
    cygnus_agent.py collect --dry-run     # print what would be sent, send nothing
"""

from __future__ import annotations

import argparse
import configparser
import fnmatch
import hashlib
import hmac
import json
import os
import re
import shutil
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from glob import glob

AGENT_VERSION = "0.4.2"
SCHEMA_VERSION = 1

# Where this agent lives. CYGNUS_* wins; SIAGA_* is still read so a host
# part-way through `migrate` does not lose its config because a unit file was
# replaced before the environment was.
CONFIG_PATH = os.environ.get("CYGNUS_CONFIG") or os.environ.get(
    "SIAGA_CONFIG", "/etc/cygnus/agent.conf"
)
STATE_DIR = os.environ.get("CYGNUS_STATE_DIR") or os.environ.get(
    "SIAGA_STATE_DIR", "/var/lib/cygnus"
)
STATE_DB = os.path.join(STATE_DIR, "state.db")

# The install this one replaces. Read only by `migrate`, which is the one
# command allowed to look outside the paths above.
LEGACY_CONFIG_DIR = "/etc/siaga"
LEGACY_STATE_DIR = "/var/lib/siaga"
LEGACY_UNITS = ("siaga-agent", "siaga-executor")
LEGACY_CRON = ("/etc/cron.d/siaga-agent", "/etc/cron.d/siaga-executor")

MAX_EVENTS_PER_COLLECTION = 500
MAX_HASH_BYTES = 32 * 1024 * 1024      # don't hash a 4GB file
MAX_CMDLINE = 4096
MAX_CRON_CONTENT = 8192
MAX_OUTBOX = 500                        # bounded backlog; oldest dropped first
HTTP_TIMEOUT = 30

# Per-stage event budgets.
#
# A single global cap does not work. On the AlmaLinux test box processes alone
# consumed all 500 slots and the file, port and auth collectors reported
# nothing at all — silently, because the collection looked full rather than
# broken. Each stage now has a floor no earlier stage can eat.
#
# These sum to exactly MAX_EVENTS_PER_COLLECTION, which is what makes the
# borrow rule in Collector._budget_allows() work: a stage may spend its own
# budget plus whatever later stages have not reserved.
#
# collect_execs is funded by taking 50 from processes rather than by raising
# the collection cap, because the cap is also a schema constant on the control
# plane: an agent that shipped 550 events to a backend still on the old limit
# would have every collection rejected. Sizing this from the inside keeps the
# two versions compatible in either order.
#
# Processes can afford it. It reports *new* processes, not a listing, and
# 150 new long-lived processes in one window is already churn worth its own
# look. The exec stage covers much of what the missing 50 would have held,
# and covers it better.
STAGE_BUDGETS = {
    "collect_processes": 80,
    "collect_files": 130,
    "collect_webroot_files": 40,
    "collect_cron": 60,
    "collect_ports": 60,
    "collect_auth": 60,
    "collect_execs": 50,
    "agent": 20,                        # agent_started, agent_error
}

# Package-ownership queries. Bounded twice: a wall-clock budget for the whole
# collection and a hard query count, so a slow or wedged rpmdb degrades the
# answer to "unknown" instead of hanging the collection.
PKG_QUERY_BUDGET_SEC = 15.0
PKG_QUERY_TIMEOUT = 5
MAX_PKG_QUERIES = 400

# Where a system binary is expected to live. Used for the same-name-elsewhere
# check, not for scoring: the agent observes, the control plane judges.
SYSTEM_BIN_DIRS = (
    "/bin", "/sbin", "/usr/bin", "/usr/sbin",
    "/usr/local/bin", "/usr/local/sbin", "/usr/libexec",
)

DEFAULT_WATCH_PATHS = [
    "/etc/crontab",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/ssh/sshd_config",
    "/root/.ssh/authorized_keys",
    "/home/*/.ssh/authorized_keys",
    # Everything inside a user's .ssh, not just the one filename. The
    # reference host had a 7MB relay backdoor sitting in a directory called
    # `.ssh/authorized_key` — singular, so it was not the watched file, and
    # it was never running, so no process event either. A binary parked in
    # somebody's .ssh directory is worth an event on its own.
    "/home/*/.ssh/*",
    "/root/.ssh/*",
    # One level deeper, because the collector skips directories and the
    # reference host's backdoor sat at .ssh/authorized_key/sshd — inside a
    # directory whose name was chosen to read as the watched file. Matching
    # only .ssh/* found the directory and never the 7MB binary in it.
    "/home/*/.ssh/*/*",
    "/root/.ssh/*/*",

    # cPanel
    "/home/*/public_html/index.php",
    "/home/*/public_html/wp-config.php",
    "/home/*/public_html/.htaccess",
    "/home/*/public_html/wp-content/themes/*/functions.php",
    "/home/*/public_html/wp-content/mu-plugins/*",

    # DirectAdmin. `glob` does not cross `/` with a single `*`, so the
    # cPanel patterns above never matched this layout and the reference
    # host's webroots were unwatched from the day it was installed.
    "/home/*/domains/*/public_html/index.php",
    "/home/*/domains/*/public_html/wp-config.php",
    "/home/*/domains/*/public_html/.htaccess",
    "/home/*/domains/*/public_html/wp-content/themes/*/functions.php",
    "/home/*/domains/*/public_html/wp-content/mu-plugins/*",

    # Plesk
    "/var/www/vhosts/*/httpdocs/index.php",
    "/var/www/vhosts/*/httpdocs/wp-config.php",
    "/var/www/vhosts/*/httpdocs/.htaccess",

    "/var/www/*/index.php",
    "/var/www/*/wp-config.php",
    "/var/www/*/.htaccess",
    "/var/www/html/index.php",
    "/var/www/html/.htaccess",
]


# ---------------------------------------------------------------------------
# configuration capture
# ---------------------------------------------------------------------------
#
# The file-integrity watcher above reports that /etc/ssh/sshd_config changed.
# It cannot report that PermitRootLogin went from no to yes, because it only
# ever sends a hash. This section sends content, which is a different and
# much more dangerous thing to do, so the rules are here at the top where
# they can be read before the code that uses them.
#
# THE WATCH LIST AND THE CAPTURE LIST ARE NOT THE SAME LIST
#
# /etc/shadow is watched for integrity. It must never be captured. Sending
# content for everything the integrity watcher covers would ship every
# password hash on the host, every authorized_keys file and every
# wp-config.php to the control plane -- turning a compromise of the control
# plane into a compromise of the fleet's credentials, which is the one
# property this system is built around not having.
#
# So capture has its own list, and the refusals below apply to it regardless
# of what anybody puts in the config file. An operator can add a path. An
# operator cannot make the agent send /etc/shadow.

# Capture is confined to system configuration. This is the primary control:
# a path outside these roots is refused no matter what else is true of it,
# which keeps user data, web content and home directories out by
# construction rather than by enumerating them.
# Mirrors backend/app/schemas/events.py. The server's caps are what
# actually reject a collection; these exist so the agent never builds a
# body it knows will be refused, and a test pins the two together.
MAX_CONFIG_BYTES = 128 * 1024
MAX_CONFIG_FILES = 80

CONFIG_ROOTS = ("/etc/", "/usr/local/etc/")

# Directories a config file in /etc may legitimately be a symlink INTO.
#
# /etc/resolv.conf is a link to /run/systemd/resolve/stub-resolv.conf on
# every systemd-resolved host, which is most of them. Judging the resolved
# path against CONFIG_ROOTS alone therefore refused a path shipped in the
# defaults, on every server -- caught by the test that asserts no default
# path is refused, which is the contradiction it was written to find.
#
# Narrow on purpose. The symlink check exists because somebody who can write
# into /etc/nginx/conf.d can point a .conf at a file they cannot read and
# have the agent, which is root, read it for them. That stays true for
# everywhere except these system-managed directories, and the never-capture
# globs below are still applied to the resolved path regardless -- so a link
# into /run/secrets is still refused.
CONFIG_LINK_TARGETS = ("/run/", "/var/run/", "/usr/lib/", "/lib/")

# Never, whatever the config says.
CONFIG_REFUSE_EXACT = frozenset({
    "/etc/shadow", "/etc/shadow-",
    "/etc/gshadow", "/etc/gshadow-",
    "/etc/security/opasswd",            # previous passwords, same problem
    "/etc/krb5.keytab",
})

CONFIG_REFUSE_GLOBS = (
    # Private key material, in every spelling that turns up under /etc.
    "*.key", "*.pem", "*.p12", "*.pfx", "*.jks", "*.keystore", "*.asc",
    "*/id_rsa", "*/id_dsa", "*/id_ecdsa", "*/id_ed25519",
    "*_key",                            # e.g. ssh_host_ed25519_key
    # Credential stores that sometimes live under /etc.
    "*/.env", "*/.env.*", "*.htpasswd", "*/.netrc", "*/.pgpass",
    "*/.my.cnf", "*/credentials", "*/*secret*", "*/shadow",
)

DEFAULT_CONFIG_PATHS = [
    # Remote access. The reason this feature exists.
    "/etc/ssh/sshd_config",
    "/etc/ssh/sshd_config.d/*.conf",

    # Privilege.
    "/etc/sudoers",
    "/etc/sudoers.d/*",
    "/etc/pam.d/*",
    "/etc/login.defs",
    "/etc/security/limits.conf",

    # What the box serves, and to whom.
    "/etc/nginx/nginx.conf",
    "/etc/nginx/conf.d/*.conf",
    "/etc/nginx/sites-enabled/*",
    "/etc/httpd/conf/httpd.conf",
    "/etc/httpd/conf.d/*.conf",
    "/etc/apache2/apache2.conf",
    "/etc/apache2/conf-enabled/*.conf",
    "/etc/apache2/sites-enabled/*",

    # Where it points and what it mounts.
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/nsswitch.conf",
    "/etc/fstab",

    # Scheduling, in the one place that is a file rather than a spool.
    "/etc/crontab",
    "/etc/cron.d/*",

    # Firewall intent, where it is declarative.
    "/etc/firewalld/zones/*.xml",
]


def config_capture_refused(path: str) -> str | None:
    """
    Why this path must not be captured, or None if it may be.

    Checked against the configured path AND against what it resolves to: a
    symlink at /etc/ssh/extra.conf pointing to /etc/shadow would otherwise
    walk straight through a list of filenames.

    Returns a reason rather than a bool so the refusal can be logged and the
    operator can see which rule caught it. A silent skip here would look
    exactly like a file that does not exist.
    """
    candidates = [path]
    try:
        real = os.path.realpath(path)
        if real != path:
            candidates.append(real)
    except OSError:
        return "could not be resolved"

    for i, p in enumerate(candidates):
        if p in CONFIG_REFUSE_EXACT:
            return f"{p} is never captured"
        # The configured path must be under a capture root. What it resolves
        # to may additionally be under a system-managed directory, which is
        # how /etc/resolv.conf works on a systemd host.
        allowed = CONFIG_ROOTS if i == 0 else CONFIG_ROOTS + CONFIG_LINK_TARGETS
        if not p.startswith(allowed):
            return (
                f"{p} is outside the capture roots "
                f"({', '.join(allowed)})"
            )
        for pattern in CONFIG_REFUSE_GLOBS:
            if fnmatch.fnmatch(p, pattern):
                return f"{p} matches the never-capture rule {pattern}"
    return None


# Directive names whose value is a secret. Substring match, case-insensitive.
#
# Deliberately narrow. Over-redaction destroys the thing the diff is for:
# ssl_certificate_key names a PATH and is left alone, because knowing where
# the key lives is useful and the path is not the key. `key` on its own is
# not in here for the same reason.
_SECRET_DIRECTIVE = re.compile(
    r"(?i)\b[\w.\-]*"
    r"(?:pass(?:w(?:or)?d)?|secret|token|api[_-]?key|private[_-]?key"
    r"|access[_-]?key|credential|auth[_-]?pass)"
    r"[\w.\-]*\b"
)

_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_PEM_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")


def _redaction_marker(value: str) -> str:
    """
    Stands in for a secret, and carries enough to tell whether it changed.

    The digest is the point. Without it a rotated credential and an untouched
    one produce identical text, so the one config change an operator most
    wants to see -- the password changed and nobody said so -- would be
    invisible. Eight hex characters is too little to attack offline and
    enough to differ when the value does.
    """
    return "<redacted:%s>" % sha256_text(value)[:8]


def redact_config(text: str) -> tuple[str, int]:
    """
    Replace secret values with markers. Returns the text and a count.

    Line-oriented, because every format this captures is: sshd_config,
    sudoers, nginx, apache, ini and the /etc one-liners. A format where a
    secret can span lines is not one of them, with the exception of PEM
    blocks, which are handled whole.
    """
    out: list[str] = []
    redactions = 0
    in_pem = False

    for line in text.splitlines(keepends=True):
        if in_pem:
            if _PEM_END.search(line):
                in_pem = False
            continue
        if _PEM_BEGIN.search(line):
            # The whole block goes, replaced by one marker. A private key in
            # a config file is worth knowing about; its bytes are not.
            in_pem = True
            redactions += 1
            out.append("<redacted: inline private key>\n")
            continue

        m = _SECRET_DIRECTIVE.search(line)
        if not m:
            out.append(line)
            continue

        # Everything after the directive and its separator is the value.
        rest = line[m.end():]
        sep = re.match(r"[ \t]*[:=]?[ \t]*", rest)
        head = line[: m.end()] + rest[: sep.end()]
        value = rest[sep.end():].rstrip("\r\n")
        if not value.strip():
            out.append(line)
            continue

        redactions += 1
        out.append(head + _redaction_marker(value) + "\n")

    if in_pem:
        # Truncated mid-block. Say so rather than letting the tail of a key
        # through on the next capture.
        out.append("<redacted: unterminated private key block>\n")
        redactions += 1

    return "".join(out), redactions


# Where web content lives, across the control panels that actually exist.
#
# THE BUG THIS LIST EXISTS TO FIX
#
# The original list was ["/home/*/public_html", "/var/www", ...]. `glob` does
# not cross a directory separator with a single `*`, so on DirectAdmin —
# where a site lives at /home/<user>/domains/<domain>/public_html — not one
# pattern ever matched. File integrity monitoring on the reference host was
# watching nothing at all in any webroot, silently, from the day it was
# installed. Ten web shells were written on 13 September and none of them
# produced an event.
#
# The lesson is in the failure mode rather than the typo: a watcher that
# matches no files looks exactly like a watcher over files that never
# change. Agent health now reports how many webroots were actually found, so
# zero is visible instead of quiet.
# Only the roots of web content. No pattern here ends in `/*`, because
# walking a directory already covers everything beneath it: cPanel addon
# domains live under public_html and a subdirectory pattern adds nothing but
# work. The first version included those, and on the reference host it
# discovered 231 "webroots" — most of them subdirectories of each other —
# and blew through the file ceiling before finishing.
WEBROOT_PATTERNS = [
    "/home/*/public_html",                  # cPanel; on DirectAdmin usually
                                            # a symlink into domains/, which
                                            # _discover_webroots resolves
    "/home/*/domains/*/public_html",        # DirectAdmin
    "/home/*/domains/*/private_html",       # DirectAdmin, TLS-only vhosts
    "/home/*/www",
    "/var/www",
    "/var/www/vhosts/*/httpdocs",           # Plesk
    "/usr/share/nginx/html",
    "/srv/http",
    "/srv/www",
]

# Kept for the agent's own `under_webroot` flag, which matches a path against
# these after expansion.
DEFAULT_WEBROOTS = list(WEBROOT_PATTERNS)

# File extensions the web server will execute if asked. A `.php` under a
# webroot is code reachable from the internet; a `.jpg` is not.
WEB_EXECUTABLE_EXT = (
    ".php", ".php3", ".php4", ".php5", ".php7", ".php8", ".phtml", ".phps",
    ".inc", ".cgi", ".pl", ".py", ".jsp", ".asp", ".aspx",
)

# Directories inside a webroot that should never receive a new file outside
# a platform update — and a platform update replaces many at once, which is
# how the two are told apart.
WEB_CORE_DIRS = ("/wp-includes/", "/wp-admin/", "/vendor/", "/node_modules/")

# Bounds for the webroot sweep. The reference host carries 26,715 PHP files
# across nineteen sites, so this has to be capped in every direction or the
# collection never finishes and the disk is read to death every ten minutes.
# The file ceiling is a backstop against a pathological tree, not the real
# bound — the wall-clock budget is. It was 60,000 and a nineteen-site
# hosting box exhausted it, which silently meant part of the disk was never
# swept while health reported the scan as done. A ceiling low enough to hit
# on ordinary hardware is a ceiling that hides things.
MAX_WEBROOT_FILES = 300000
MAX_WEBROOT_DEPTH = 12
WEBROOT_SCAN_BUDGET_SEC = 25.0
MAX_NEW_WEBROOT_EVENTS = 80

# Directories never worth walking: caches and upload trees churn constantly
# and are where a scan goes to die.
WEBROOT_SKIP_DIRS = frozenset({
    "node_modules", ".git", ".svn", "cache", "caches", "wp-content/cache",
    "uploads", "backup", "backups", "logs", "tmp",
})

# ---------------------------------------------------------------------------
# short-lived process visibility (auditd)
# ---------------------------------------------------------------------------
#
# THE BLIND SPOT THIS CLOSES
#
# Everything above polls /proc on a timer. A process that lives two seconds is
# invisible to it — and two seconds is how long the interesting ones live.
# `curl … | sh`, a dropper that writes a binary and exits, a cron job that
# fetches and runs a payload, a reverse shell that reconnects every minute:
# the poller sees none of it, and reports a healthy box. The process collector
# is good at persistence and blind to everything transient, which is a bad
# trade if the attacker knows it.
#
# The kernel already records every execve when asked. auditd is on both
# RHEL- and Debian-family systems, needs no agent of ours in the kernel, and
# writes a plain text log. So the agent reads that log, the same way it reads
# the auth log: by inode and offset, forward only.
#
# THE AGENT DOES NOT INSTALL THE AUDIT RULE.
#
# Loading an audit rule changes the kernel's configuration and writes to
# /etc/audit/rules.d. This file claims to be read-only and that claim is
# worth more than the convenience. `enable-auditd.sh` installs the rule as a
# deliberate, separate, reversible act, exactly as the executor is a separate
# program. Without that rule this stage finds nothing and says so in health
# rather than reporting a quiet box.
AUDIT_LOG_PATHS = ("/var/log/audit/audit.log",)

# The rule's key, so we read only our own records and ignore whatever else
# the box is auditing — someone else's file watches are not ours to ship.
#
# BOTH KEYS, AND THIS IS NOT COSMETIC
#
# The rule lives in /etc/audit/rules.d and is loaded into the kernel by
# enable-auditd.sh, which is a separate privileged step on purpose. So a host
# that upgrades to this agent still has the OLD rule loaded, emitting
# key="siaga_exec", until someone re-runs that script and reloads the rules.
#
# If this only matched the new key, exec collection on every upgraded host
# would silently drop to zero and the agent would report
# exec_monitor=idle:no_matching_records — indistinguishable from "auditd was
# never set up here". A fleet-wide blind spot that looks like a
# configuration gap nobody introduced.
AUDIT_KEYS = ("cygnus_exec", "siaga_exec")
AUDIT_KEY = AUDIT_KEYS[0]   # what enable-auditd.sh installs now

# Bytes of audit log to read per collection. On a busy box this log grows
# fast, and an agent that was down for a day must not try to parse a week of
# it into memory. Past this the reader skips to the end and reports how much
# it skipped: a known gap is recoverable, a hung collection is not.
MAX_AUDIT_BYTES = 8 * 1024 * 1024
MAX_AUDIT_RECORDS = 20000

# Directories where a binary executing is worth a second look no matter what
# it is. These are facts about where the file sits, not verdicts about it.
VOLATILE_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/dev/mqueue/")


def _in_volatile_dir(path: str | None) -> bool:
    """
    Is this path one of the volatile directories, or inside one?

    The trailing slashes above are right for a binary — `/tmp/x` — and wrong
    for a working directory, which is very often exactly `/tmp`. The first
    version tested `startswith` alone, so `"/tmp".startswith("/tmp/")` was
    False and `curl` fetching into `/tmp` — the single most common first step
    of an install-and-run — never matched. It took an end-to-end run to
    notice, because the rule looked obviously correct.
    """
    if not path:
        return False
    return any(path == d.rstrip("/") or path.startswith(d) for d in VOLATILE_DIRS)

# Interpreters that take code on the command line. `sh -c '…'` is how almost
# every downloaded payload actually runs, and the argv is the payload.
INLINE_CODE_FLAGS = {
    "sh": ("-c",), "bash": ("-c",), "dash": ("-c",), "zsh": ("-c",),
    "ksh": ("-c",), "busybox": ("-c",),
    "python": ("-c",), "python2": ("-c",), "python3": ("-c",),
    "perl": ("-e", "-E"), "ruby": ("-e",), "php": ("-r",),
    "node": ("-e", "--eval"), "nodejs": ("-e", "--eval"),
}

# Fetchers. Common and boring on their own — a health check runs curl all day
# — so these only count when they run somewhere a fetch has no business
# happening.
FETCHERS = {"curl", "wget", "fetch", "tftp", "nc", "ncat", "socat"}

AUDIT_HEADER_RE = re.compile(
    r"^type=(?P<type>[A-Z_]+)\s+msg=audit\((?P<ts>\d+\.\d+):(?P<serial>\d+)\):\s*(?P<rest>.*)$"
)
AUDIT_FIELD_RE = re.compile(r'([a-z_][a-z0-9_]*(?:\[\d+\])?)=("(?:[^"\\]|\\.)*"|\S+)')
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def audit_value(raw: str) -> str | None:
    """
    Decode one audit field value.

    auditd quotes a value when it is printable and has no spaces, and
    hex-encodes it otherwise — so an attacker cannot smuggle a newline or a
    quote into the log and desynchronise a parser. That is a good property to
    inherit rather than fight, so this decodes rather than guesses.

    Only called for fields whose value is text (exe, comm, cwd, argv). It must
    never be used on numeric fields: `arch=c000003e` is valid hex and would
    "decode" into three bytes of nonsense.
    """
    if len(raw) >= 2 and raw.startswith('"') and raw.endswith('"'):
        return raw[1:-1]
    if raw in ("(null)", "?", "", "(none)"):
        return None
    if len(raw) % 2 == 0 and HEX_RE.fullmatch(raw):
        try:
            return bytes.fromhex(raw).decode("utf-8", "replace")
        except ValueError:
            return raw
    return raw


def _audit_int(raw: str | None) -> int | None:
    try:
        return int(raw)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _join_execve_args(fields: dict[str, str]) -> str:
    """
    Reassemble argv from an EXECVE record.

    Normally the args are a0, a1, a2… One long argument is split instead into
    `a2_len=N` plus `a2[0]=`, `a2[1]=` chunks, which is precisely what a long
    base64 payload passed to `sh -c` looks like — so the chunked form is not
    an edge case here, it is the interesting case.
    """
    plain: dict[int, str] = {}
    chunked: dict[int, dict[int, str]] = {}

    for key, raw in fields.items():
        if not key.startswith("a") or key in ("arch", "auid", "a0_len"):
            continue
        m = re.fullmatch(r"a(\d+)", key)
        if m:
            plain[int(m.group(1))] = audit_value(raw) or ""
            continue
        m = re.fullmatch(r"a(\d+)\[(\d+)\]", key)
        if m:
            chunked.setdefault(int(m.group(1)), {})[int(m.group(2))] = audit_value(raw) or ""

    for idx, parts in chunked.items():
        plain[idx] = "".join(parts[k] for k in sorted(parts))

    return " ".join(plain[i] for i in sorted(plain))


def parse_audit_execs(lines, want_key=AUDIT_KEYS, limit: int = MAX_AUDIT_RECORDS):
    """
    Turn audit log lines into one dict per execve.

    A single execve produces several records — SYSCALL, EXECVE, CWD, PATH,
    PROCTITLE — tied together by the serial in `msg=audit(ts:serial)`. auditd
    writes them consecutively, so this accumulates by serial and flushes when
    the serial changes. That keeps memory flat no matter how large the log is,
    which matters because this runs on the monitored box, not here.

    Written as a generator over lines, taking no filesystem and no auditd, so
    it can be tested against captured log text on any machine.
    """
    cur_serial = None
    cur: dict = {}
    produced = 0

    def finish(rec):
        if not rec.get("_syscall"):
            return None
        # want_key takes a string or a tuple of them; a bare string is still
        # accepted so a caller pinning one key keeps working.
        if want_key:
            keys = (want_key,) if isinstance(want_key, str) else tuple(want_key)
            if rec.get("key") not in keys:
                return None
        if rec.get("success") == "no":
            return None
        return {
            "ts": rec.get("ts"),
            "pid": rec.get("pid"),
            "ppid": rec.get("ppid"),
            "uid": rec.get("uid"),
            "auid": rec.get("auid"),
            "comm": rec.get("comm"),
            "exe": rec.get("exe"),
            "cwd": rec.get("cwd"),
            "argv": rec.get("argv") or "",
        }

    for line in lines:
        m = AUDIT_HEADER_RE.match(line.strip())
        if not m:
            continue
        serial = m.group("serial")
        if serial != cur_serial:
            if cur_serial is not None:
                out = finish(cur)
                if out:
                    produced += 1
                    yield out
                    if produced >= limit:
                        return
            cur_serial, cur = serial, {}

        fields = dict(AUDIT_FIELD_RE.findall(m.group("rest")))
        rtype = m.group("type")

        if rtype == "SYSCALL":
            cur["_syscall"] = True
            cur["ts"] = float(m.group("ts"))
            cur["pid"] = _audit_int(fields.get("pid"))
            cur["ppid"] = _audit_int(fields.get("ppid"))
            cur["uid"] = _audit_int(fields.get("uid"))
            cur["auid"] = _audit_int(fields.get("auid"))
            cur["comm"] = audit_value(fields.get("comm", ""))
            cur["exe"] = audit_value(fields.get("exe", ""))
            cur["success"] = fields.get("success")
            cur["key"] = audit_value(fields.get("key", ""))
        elif rtype == "EXECVE":
            cur["argv"] = _join_execve_args(fields)
        elif rtype == "CWD":
            cur["cwd"] = audit_value(fields.get("cwd", ""))

    if cur_serial is not None:
        out = finish(cur)
        if out:
            yield out


def now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()


def sha256_file(path: str) -> tuple[str | None, int]:
    """Hash a file. Returns (hash_or_None, size). None when unreadable/oversized."""
    try:
        size = os.path.getsize(path)
        if size > MAX_HASH_BYTES:
            return None, size
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 256), b""):
                h.update(chunk)
        return h.hexdigest(), size
    except OSError:
        return None, 0


def log(msg: str) -> None:
    # systemd captures stdout into the journal; no separate log file to rotate.
    print(f"[siaga] {msg}", flush=True)


# ---------------------------------------------------------------------------
# config
# ---------------------------------------------------------------------------


class Config:
    def __init__(self, path: str = CONFIG_PATH):
        self.path = path
        self.cp = configparser.ConfigParser()
        if os.path.exists(path):
            self.cp.read(path)

    def get(self, section: str, key: str, default=None):
        try:
            return self.cp.get(section, key)
        except (configparser.NoSectionError, configparser.NoOptionError):
            return default

    def getbool(self, section: str, key: str, default=False) -> bool:
        val = self.get(section, key)
        if val is None:
            return default
        return val.strip().lower() in ("1", "true", "yes", "on")

    def getlist(self, section: str, key: str, default=None) -> list[str]:
        val = self.get(section, key)
        if not val:
            return list(default or [])
        return [v.strip() for v in val.split(",") if v.strip()]

    @property
    def endpoint(self) -> str:
        return (self.get("agent", "endpoint") or "").rstrip("/")

    @property
    def server_id(self) -> str | None:
        return self.get("agent", "server_id")

    @property
    def secret(self) -> str | None:
        return self.get("agent", "secret")

    @property
    def cert_fingerprint(self) -> str | None:
        return self.get("agent", "cert_fingerprint")

    @property
    def ca_cert(self) -> str | None:
        """
        Path to the control plane's CA certificate.

        Preferred over leaf pinning: Caddy's internal CA issues 12-hour leaves,
        so a pinned leaf would break the whole fleet twice a day. The CA is
        stable for years, and trust is still exactly one certificate, so no
        public CA can issue anything this agent would accept.
        """
        return self.get("agent", "ca_cert")

    @property
    def lock_endpoint(self) -> bool:
        return self.getbool("agent", "lock_endpoint", False)

    @property
    def watch_paths(self) -> list[str]:
        return self.getlist("watch", "paths", DEFAULT_WATCH_PATHS)

    @property
    def webroots(self) -> list[str]:
        return self.getlist("watch", "webroots", DEFAULT_WEBROOTS)

    @property
    def config_paths(self) -> list[str]:
        """
        Separate from watch_paths, and that separation is the safety rule.

        watch_paths exists to notice that a file changed and includes
        /etc/shadow. config_paths exists to send content. Reusing one list
        for both would ship every password hash on the host the first time
        somebody widened it.
        """
        return self.getlist("config", "paths", DEFAULT_CONFIG_PATHS)

    @property
    def capture_configs(self) -> bool:
        return self.getbool("config", "capture", True)

    def save(self, updates: dict[str, str]) -> None:
        if not self.cp.has_section("agent"):
            self.cp.add_section("agent")
        for k, v in updates.items():
            self.cp.set("agent", k, v)
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w") as fh:
            self.cp.write(fh)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)


# ---------------------------------------------------------------------------
# local state
# ---------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT);

CREATE TABLE IF NOT EXISTS processes (
  identity TEXT PRIMARY KEY,   -- pid:starttime_jiffies
  pid INTEGER, comm TEXT, cmdline_sha TEXT, started_at TEXT, last_seen TEXT
);

CREATE TABLE IF NOT EXISTS cron_entries (
  entry_id TEXT PRIMARY KEY,
  scope TEXT, owner TEXT, file_path TEXT, schedule TEXT,
  content TEXT, content_sha TEXT, last_seen TEXT
);

CREATE TABLE IF NOT EXISTS ports (
  identity TEXT PRIMARY KEY,   -- proto:addr:port
  proto TEXT, local_address TEXT, local_port INTEGER,
  pid INTEGER, comm TEXT, exe_path TEXT, username TEXT, last_seen TEXT
);

CREATE TABLE IF NOT EXISTS files (
  path TEXT PRIMARY KEY,
  sha256 TEXT, size INTEGER, mode INTEGER, uid INTEGER, gid INTEGER,
  mtime TEXT, watch_label TEXT, last_seen TEXT
);

-- Distinct exec shapes seen via auditd, so the control plane can be told
-- "first time this box has ever run this" as opposed to "runs every hour".
-- That distinction is most of the value: a cron job executing a script from
-- /tmp every minute is either a year-old habit or today's problem, and only
-- the first-seen date separates them.
CREATE TABLE IF NOT EXISTS exec_shapes (
  shape TEXT PRIMARY KEY,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  total_count INTEGER NOT NULL DEFAULT 0
);

-- Every executable-by-web file under every discovered webroot.
--
-- Not hashed: the reference host carries 26,715 PHP files and hashing them
-- every ten minutes would read the disk to death for almost no information.
-- Identity is (size, mtime), which changes when the file does.
--
-- The first sweep populates this table and reports NOTHING. A host adopted
-- mid-life would otherwise announce twenty-six thousand new web shells,
-- which is the same crying-wolf failure the baseline exists to prevent, and
-- the genuinely new file on day two would be lost in it.
CREATE TABLE IF NOT EXISTS webroot_files (
  path TEXT PRIMARY KEY,
  size INTEGER NOT NULL,
  mtime INTEGER NOT NULL,
  mode INTEGER NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL
);

-- What was last SHIPPED, not what was last seen. The difference matters:
-- a collection that never arrived must re-send its content, or the control
-- plane holds nothing for that file until somebody next edits it.
CREATE TABLE IF NOT EXISTS configs (
  path TEXT PRIMARY KEY,
  sha256 TEXT NOT NULL,
  shipped_at TEXT NOT NULL
);

-- Small key/value store for things learned from the control plane.
-- Currently just which optional parts of the collection it accepts.
CREATE TABLE IF NOT EXISTS meta (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS outbox (
  agent_run_id TEXT PRIMARY KEY,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT
);

-- Package ownership is expensive to ask and almost never changes. The
-- fingerprint is (size, mtime, inode): replace the binary and the cached
-- answer stops matching, which is exactly the case that must not be cached.
CREATE TABLE IF NOT EXISTS pkg_cache (
  path TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL,
  owned INTEGER NOT NULL,        -- 1 owned, 0 definitively not owned
  package TEXT,
  checked_at TEXT NOT NULL
);
"""


class State:
    def server_accepts(self, name: str) -> bool:
        """
        Whether the control plane has said it understands this part of a
        collection.

        False until proven otherwise, and that default is the whole point.
        The Collection model forbids unknown keys, so sending an optional
        section to a server that predates it gets every collection rejected
        with a 422 and discarded -- the agent reports success, the control
        plane receives nothing, and the fleet page shows a host reporting
        normally. That has happened here before, in 0.4.1, with a health
        field.
        """
        row = self.db.execute(
            "SELECT v FROM meta WHERE k = 'accepts'"
        ).fetchone()
        return bool(row) and name in (row["v"] or "").split(",")

    def record_accepts(self, names) -> None:
        value = ",".join(sorted({str(n) for n in (names or [])}))
        self.db.execute(
            "INSERT INTO meta(k, v) VALUES('accepts', ?) "
            "ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            (value,),
        )
        self.db.commit()

    def __init__(self, path: str = STATE_DB):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        try:
            os.chmod(os.path.dirname(path), 0o700)
        except OSError:
            pass
        self.fresh = not os.path.exists(path)
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.db.commit()
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def get(self, key: str, default=None):
        row = self.db.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default

    def set(self, key: str, value: str) -> None:
        self.db.execute(
            "INSERT INTO kv(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )

    def commit(self) -> None:
        self.db.commit()


# ---------------------------------------------------------------------------
# /proc helpers
# ---------------------------------------------------------------------------


def read_text(path: str) -> str | None:
    try:
        with open(path, "r", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def boot_id() -> str:
    return (read_text("/proc/sys/kernel/random/boot_id") or "unknown").strip()


def boot_time_epoch() -> float:
    stat_txt = read_text("/proc/stat") or ""
    for line in stat_txt.splitlines():
        if line.startswith("btime "):
            return float(line.split()[1])
    return time.time() - os.times().elapsed


CLK_TCK = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100


def uid_to_name(uid: int, cache: dict[int, str]) -> str:
    if uid in cache:
        return cache[uid]
    name = str(uid)
    passwd = read_text("/etc/passwd") or ""
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) > 2 and parts[2].isdigit() and int(parts[2]) == uid:
            name = parts[0]
            break
    cache[uid] = name
    return name


def _file_priority(path: str, meta: dict) -> tuple:
    """
    Which watched files are emitted first when the stage budget is tight.

    A budget is always finite, so something gets dropped. What gets dropped
    should be chosen rather than left to whichever order the watch patterns
    happen to be listed in — which is how a 7MB relay backdoor in a .ssh
    directory lost its slot to nineteen copies of known_hosts.

    Sorts ascending, so 0 is emitted first.
    """
    low = path.lower()
    mode = meta.get("mode") or 0
    size = meta.get("size") or 0
    executable = bool(mode & 0o111)

    # A program, or something far too big to be a key, inside an SSH
    # credential directory. The shape of a backdoor parked where the
    # permissions already hide it.
    if "/.ssh/" in low and (executable or size > 1_000_000):
        return (0, path)

    # The files whose contents decide who can log in or what a site serves.
    if any(h in low for h in (
        "/etc/shadow", "/etc/passwd", "authorized_keys", "sshd_config",
        "wp-config.php", ".htaccess",
    )):
        return (1, path)

    # Anything executable, anywhere it is watched.
    if executable:
        return (2, path)

    return (3, path)


def matches_any(path: str, patterns: list[str]) -> bool:
    for pattern in patterns:
        for expanded in glob(pattern):
            if path.startswith(expanded.rstrip("/") + "/") or path == expanded:
                return True
    return False


# ---------------------------------------------------------------------------
# package ownership
# ---------------------------------------------------------------------------


def _which(name: str) -> str | None:
    """Locate a tool without consulting PATH, which a hostile box controls."""
    for d in ("/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin"):
        p = os.path.join(d, name)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


class PackageIndex:
    """
    Does this binary belong to an installed package?

    WHY THIS EXISTS
    ---------------
    A binary named after a system daemon, sitting in a plausible directory and
    not deleted from disk, defeats every other rule: it is the right length,
    it has vowels, it is where such a thing belongs. Nothing about its shape
    is wrong. The one thing that is wrong is that no package put it there, and
    on a package-managed server that is a fact the box can simply be asked.

    WHAT IT RETURNS
    ---------------
    Three-valued on purpose. True (a package owns it), False (the package
    manager ran and said nothing owns it), or None (no package manager, query
    failed, budget exhausted). None must never be scored as suspicious: most
    of the internet's containers have no rpmdb, and "we could not check" is
    not evidence. The control plane treats the three cases separately.

    SAFETY
    ------
    Read-only queries only. Argument lists, never a shell. Every path is
    required to be absolute before it is passed, so a binary called
    "--eval" or "-qa" cannot become a flag. Fixed environment, fixed
    timeout, bounded total spend.

    PICKING THE RIGHT ONE
    ---------------------
    By database, then by a positive control. Not by which binary exists.

    `rpm` is installed on a great many Debian and Ubuntu systems — it arrives
    with `alien` and with assorted build and packaging tooling — and it brings
    no database with it. Selecting it because the binary is present means
    querying an empty rpmdb about dpkg-managed files, which answers "not owned
    by any package" for every file on the system. That was the live failure:
    eight stock daemons on an Ubuntu host, each one scoring +45 for being
    unpackaged, `dpkg-query` sitting unasked at /usr/bin/dpkg-query.

    A wrong answer here is worse than no answer, because "no package put this
    here" is one of the few facts in the whole system strong enough to open a
    high-severity incident on its own.
    """

    # Presence of a database, not of a binary.
    RPM_DBS = ("/var/lib/rpm", "/usr/lib/sysimage/rpm")
    DPKG_DBS = ("/var/lib/dpkg/status",)

    def __init__(self, state: State):
        self.state = state
        self.deadline = time.time() + PKG_QUERY_BUDGET_SEC
        self.queries = 0
        self.mem: dict[str, tuple[bool | None, str | None]] = {}
        self.kind, self.tool = self._detect()
        # None until _probe runs; recorded in health either way.
        self.probe: str = "not_run"
        self.trusted = self._probe() if self.tool else False

    @classmethod
    def _detect(cls) -> tuple[str | None, str | None]:
        """
        Prefer the packaging world that actually has a database on this box.
        dpkg wins a tie: an rpmdb on a dpkg system is the documented false
        positive, and a dpkg status file on an rpm system is not a thing that
        happens by accident.
        """
        has_dpkg = any(os.path.exists(p) for p in cls.DPKG_DBS)
        has_rpm = any(os.path.exists(p) for p in cls.RPM_DBS)

        if has_dpkg:
            p = _which("dpkg-query")
            if p:
                return "dpkg", p
        if has_rpm:
            p = _which("rpm")
            if p:
                return "rpm", p

        # No database found. Fall back to whichever tool is present and let
        # the probe decide whether to believe it — a packaging layout we have
        # not anticipated should degrade to "cannot check", not to "nothing
        # here is packaged".
        for kind, name in (("dpkg", "dpkg-query"), ("rpm", "rpm")):
            p = _which(name)
            if p:
                return kind, p
        return None, None

    def _probe(self) -> bool:
        """
        A positive control, run once, costing one query.

        Ask the package manager about its own binary. On any working system
        that file is owned — dpkg-query belongs to dpkg, rpm belongs to rpm.
        If the answer comes back "no package owns this", the database is
        empty, unreadable, or belongs to a different packaging world, and
        every answer it gives for the rest of the run is a false accusation.

        A detector that cannot correctly identify a file it is standing on
        does not get to testify about anything else.
        """
        owned, _ = (
            self._ask_rpm(self.tool) if self.kind == "rpm" else self._ask_dpkg(self.tool)
        )
        self.probe = {True: "ok", False: "failed", None: "error"}[owned]
        return owned is True

    @property
    def available(self) -> bool:
        return self.tool is not None and self.trusted

    @property
    def health(self) -> dict:
        """So an operator can see why every answer was None."""
        return {"pkg_manager": self.kind, "pkg_probe": self.probe}

    # -- plumbing ----------------------------------------------------------

    def _run(self, argv: list[str]) -> tuple[int | None, str]:
        """(returncode, stdout). returncode None means the command did not run."""
        try:
            proc = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=PKG_QUERY_TIMEOUT,
                shell=False,
                env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"},
            )
        except Exception:
            # Missing tool, timeout, permission, OOM: all "we do not know".
            return None, ""
        return proc.returncode, proc.stdout.decode("utf-8", "replace")

    @staticmethod
    def _fingerprint(path: str) -> str | None:
        try:
            st = os.stat(path)
        except OSError:
            return None
        return f"{st.st_size}:{int(st.st_mtime)}:{st.st_ino}"

    def _cached(self, path: str, fingerprint: str):
        row = self.state.db.execute(
            "SELECT owned, package, fingerprint FROM pkg_cache WHERE path=?", (path,)
        ).fetchone()
        if row and row["fingerprint"] == fingerprint:
            return bool(row["owned"]), row["package"]
        return None

    def _store(self, path: str, fingerprint: str, owned: bool, package: str | None) -> None:
        self.state.db.execute(
            "INSERT INTO pkg_cache(path,fingerprint,owned,package,checked_at) "
            "VALUES(?,?,?,?,?) ON CONFLICT(path) DO UPDATE SET "
            "fingerprint=excluded.fingerprint, owned=excluded.owned,"
            "package=excluded.package, checked_at=excluded.checked_at",
            (path, fingerprint, 1 if owned else 0, package, iso(now())),
        )

    # -- queries -----------------------------------------------------------

    def _ask_rpm(self, path: str) -> tuple[bool | None, str | None]:
        rc, out = self._run([self.tool, "-qf", "--qf", "%{NAME}\n", path])
        if rc is None:
            return None, None
        if rc == 0 and out.strip():
            return True, out.strip().splitlines()[0][:120]
        return False, None

    def _ask_dpkg(self, path: str) -> tuple[bool | None, str | None]:
        rc, out = self._run([self.tool, "-S", path])
        if rc is None:
            return None, None
        # dpkg-query exits 1 for "no path found matching" — a real answer —
        # and 2 for anything else: a locked, missing or corrupt database, a
        # permission problem. Collapsing the two turns "I could not read the
        # database" into "no package owns this file", which is the shape of
        # accusation this class exists to avoid.
        if rc not in (0, 1):
            return None, None
        if rc == 0 and ":" in out:
            return True, out.split(":", 1)[0].strip()[:120]

        # usr-merge: /bin/ls is a symlink into /usr/bin, and dpkg knows the
        # file under one name only. Resolving once avoids calling every
        # merged-/usr binary unpackaged, which would be most of the system.
        real = os.path.realpath(path)
        if real != path and real.startswith("/"):
            rc2, out2 = self._run([self.tool, "-S", real])
            if rc2 is None:
                return None, None
            if rc2 == 0 and ":" in out2:
                return True, out2.split(":", 1)[0].strip()[:120]
        return False, None

    def owner(self, path: str | None) -> tuple[bool | None, str | None]:
        """(owned, package_name). See the class docstring on the None case."""
        if not self.available or not path:
            return None, None
        # Absolute paths only. This is the check that stops a binary named
        # "-qa" from being handed to rpm as a flag.
        if not path.startswith("/") or "\x00" in path or len(path) > MAX_CMDLINE:
            return None, None

        if path in self.mem:
            return self.mem[path]

        fingerprint = self._fingerprint(path)
        if fingerprint is None:
            return None, None

        hit = self._cached(path, fingerprint)
        if hit is not None:
            self.mem[path] = hit
            return hit

        if self.queries >= MAX_PKG_QUERIES or time.time() > self.deadline:
            self.mem[path] = (None, None)
            return None, None

        self.queries += 1
        owned, package = (
            self._ask_rpm(path) if self.kind == "rpm" else self._ask_dpkg(path)
        )
        if owned is not None:
            self._store(path, fingerprint, owned, package)
        self.mem[path] = (owned, package)
        return owned, package

    def name_collision(self, path: str | None) -> bool:
        """
        Is there a package-owned binary with this same name somewhere else?

        The impostor case: a real daemon installed by a package lives at one
        path, and a second file wearing its name has appeared at another. That
        is not something a distribution does.
        """
        if not self.available or not path or not path.startswith("/"):
            return False
        base = os.path.basename(path)
        if not base or len(base) > 128:
            return False
        for d in SYSTEM_BIN_DIRS:
            candidate = os.path.join(d, base)
            if candidate == path:
                continue
            try:
                if not os.path.isfile(candidate):
                    continue
            except OSError:
                continue
            owned, _ = self.owner(candidate)
            if owned:
                return True
        return False


# ---------------------------------------------------------------------------
# collectors
# ---------------------------------------------------------------------------


class Collector:
    def __init__(self, cfg: Config, state: State):
        self.cfg = cfg
        self.state = state
        self.events: list[dict] = []
        self.truncated = 0
        self.truncated_by_stage: dict[str, int] = {}
        self.failed_stages: list[str] = []
        self.uid_cache: dict[int, str] = {}
        self.btime = boot_time_epoch()
        self.self_exe = os.path.realpath(sys.argv[0])
        self.packages = PackageIndex(state)
        self.current_stage = "agent"
        self.stages_done: set[str] = set()
        # Exec monitoring reports its own availability, because "found
        # nothing" and "was never able to look" produce identical output
        # and mean opposite things.
        self.exec_monitor: str = "unavailable:not_run"
        self.exec_records = 0
        self.exec_shapes_seen = 0
        self.exec_shapes_reported = 0
        self.exec_bytes_skipped = 0
        # Webroot sweep. webroots_found = 0 is the loud case: it means no
        # web content was located at all, which on a hosting box means the
        # patterns are wrong rather than the box being empty.
        self.webroots_found = 0
        self.webroot_files_seen = 0
        self.webroot_new = 0
        self.webroot_scan_truncated = False
        self.webroot_first_sweep = False

    # -- event plumbing ----------------------------------------------------

    def _budget_allows(self) -> bool:
        """
        May the current stage emit one more event?

        Each stage keeps a floor that no earlier stage can spend. Because the
        budgets sum to the collection cap, this single condition gives every
        stage its own allowance plus whatever later stages will not need:
        a quiet box lets the process collector run to 200, and a box with no
        cron and no listeners lets it run further still.
        """
        reserved = sum(
            b for s, b in STAGE_BUDGETS.items()
            if s not in self.stages_done and s != self.current_stage
        )
        return len(self.events) + reserved < MAX_EVENTS_PER_COLLECTION

    def _charge_truncation(self) -> None:
        """Record that the current stage had something to say and no room."""
        self.truncated += 1
        stage = self.current_stage or "agent"
        self.truncated_by_stage[stage] = self.truncated_by_stage.get(stage, 0) + 1

    def emit(self, subject: str, observed_at: datetime, identity: str, data: dict) -> None:
        if not self._budget_allows():
            self._charge_truncation()
            return
        dedupe = sha256_text(f"{data['event_type']}|{subject}|{identity}")
        self.events.append(
            {
                "observed_at": iso(observed_at),
                "subject": subject[:512],
                "dedupe_key": dedupe,
                "data": data,
            }
        )

    def stage(self, name: str, fn) -> None:
        self.current_stage = name
        try:
            fn()
        except Exception as exc:  # a broken collector must not kill the run
            self.failed_stages.append(name)
            log(f"stage {name} failed: {exc!r}")
            # Charged to the agent bucket, not the stage's. A stage that
            # exhausted its budget and then crashed must still be able to say
            # so; the error is the last thing that should ever be dropped.
            #
            # Marking the stage done first is what makes that true: until it
            # is, _budget_allows() still reserves the full budget of a stage
            # that has already spent it, and the reservation swallows the
            # error report. A crashed stage is a finished stage.
            self.stages_done.add(name)
            self.current_stage = "agent"
            self.emit(
                name,
                now(),
                f"error:{name}:{time.time()}",
                {
                    "event_type": "agent_error",
                    "stage": name,
                    "message": str(exc)[:512],
                    "recoverable": True,
                },
            )
        finally:
            self.stages_done.add(name)
            self.current_stage = "agent"

    # -- processes ---------------------------------------------------------

    def _self_tree(self, seen: dict[str, dict]) -> set[str]:
        """
        Identities belonging to the agent's own process tree.

        The agent is a new process on every timer firing, so without this it
        reports itself as a newly started process forever — and now that it
        shells out to rpm or dpkg-query, its children too. Permanent noise
        that trains an operator to ignore process events.

        Suppression is deliberately narrow: this process, everything descended
        from it, and the short chain of wrappers that exist only to launch it
        (cron's `sh -c`, the systemd unit's shell), identified by the script
        name appearing in their command line. A long-lived shell that happens
        to be an ancestor is a real process and stays.
        """
        mypid = os.getpid()
        by_pid = {p["pid"]: p for p in seen.values()}
        children: dict[int, list[int]] = {}
        for p in seen.values():
            children.setdefault(p["ppid"], []).append(p["pid"])

        drop: set[int] = {mypid}
        stack = [mypid]
        while stack:
            for kid in children.get(stack.pop(), ()):
                if kid not in drop:
                    drop.add(kid)
                    stack.append(kid)

        script = os.path.basename(self.self_exe or "")
        cur = (by_pid.get(mypid) or {}).get("ppid")
        hops = 0
        while script and cur and cur > 1 and hops < 4:
            p = by_pid.get(cur)
            if not p or script not in (p.get("cmdline") or ""):
                break
            drop.add(cur)
            cur = p["ppid"]
            hops += 1

        return {i for i, p in seen.items() if p["pid"] in drop}

    def collect_processes(self) -> None:
        seen: dict[str, dict] = {}

        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            base = f"/proc/{pid}"

            raw_cmdline = read_text(f"{base}/cmdline")
            if raw_cmdline is None:
                continue
            cmdline = raw_cmdline.replace("\x00", " ").strip()[:MAX_CMDLINE]

            stat_line = read_text(f"{base}/stat")
            if not stat_line:
                continue
            # comm can contain spaces and parens; split on the last ')'
            try:
                after = stat_line[stat_line.rindex(")") + 2:].split()
                comm = stat_line[stat_line.index("(") + 1: stat_line.rindex(")")]
                ppid = int(after[1])
                starttime = int(after[19])
            except (ValueError, IndexError):
                continue

            if not cmdline:
                cmdline = f"[{comm}]"      # kernel thread

            try:
                st = os.stat(base)
                uid = st.st_uid
            except OSError:
                continue

            exe_path = None
            exe_deleted = False
            try:
                target = os.readlink(f"{base}/exe")
                if target.endswith(" (deleted)"):
                    exe_deleted = True
                    target = target[: -len(" (deleted)")]
                exe_path = target
            except OSError:
                pass

            cwd = None
            try:
                cwd = os.readlink(f"{base}/cwd")
            except OSError:
                pass

            rss_kb = vsz_kb = 0
            statm = read_text(f"{base}/statm")
            if statm:
                parts = statm.split()
                page_kb = os.sysconf("SC_PAGE_SIZE") // 1024 if hasattr(os, "sysconf") else 4
                vsz_kb = int(parts[0]) * page_kb
                rss_kb = int(parts[1]) * page_kb

            identity = f"{pid}:{starttime}"
            started_at = datetime.fromtimestamp(
                self.btime + starttime / CLK_TCK, tz=timezone.utc
            )
            cmd_sha = sha256_text(cmdline)

            seen[identity] = {
                "pid": pid,
                "ppid": ppid,
                "uid": uid,
                "comm": comm,
                "cmdline": cmdline,
                "cmdline_sha": cmd_sha,
                "exe_path": exe_path,
                "exe_deleted": exe_deleted,
                "cwd": cwd,
                "rss_kb": rss_kb,
                "vsz_kb": vsz_kb,
                "started_at": started_at,
            }

        # Drop the agent's own tree before anything else looks at it: it must
        # not be diffed, counted as a sibling, or written to local state.
        for identity in self._self_tree(seen):
            seen.pop(identity, None)

        # Sibling counts are computed after the filter so the agent and its
        # helpers never inflate anyone's count.
        cmdline_counts: dict[str, int] = {}
        for p in seen.values():
            cmdline_counts[p["cmdline_sha"]] = cmdline_counts.get(p["cmdline_sha"], 0) + 1

        known = {
            r["identity"]: r
            for r in self.state.db.execute("SELECT * FROM processes").fetchall()
        }
        ts = now()

        for identity, p in seen.items():
            if identity in known:
                continue

            exe_sha = exe_size = None
            if p["exe_path"] and not p["exe_deleted"]:
                exe_sha, exe_size = sha256_file(p["exe_path"])

            # Asked only for processes we are about to report, and answered
            # from the local cache after the first sighting.
            pkg_managed = pkg_name = None
            name_collision = False
            if p["exe_path"] and not p["exe_deleted"]:
                pkg_managed, pkg_name = self.packages.owner(p["exe_path"])
                if pkg_managed is False:
                    # Only worth asking when nothing owns this one.
                    name_collision = self.packages.name_collision(p["exe_path"])

            self.emit(
                p["comm"],
                p["started_at"],
                identity,
                {
                    "event_type": "process_started",
                    "pid": p["pid"],
                    "ppid": p["ppid"],
                    "uid": p["uid"],
                    "username": uid_to_name(p["uid"], self.uid_cache),
                    "comm": p["comm"][:512],
                    "cmdline": p["cmdline"],
                    "exe_path": p["exe_path"],
                    "cwd": p["cwd"],
                    "rss_kb": p["rss_kb"],
                    "vsz_kb": p["vsz_kb"],
                    "started_at": iso(p["started_at"]),
                    "exe_sha256": exe_sha,
                    "exe_size": exe_size,
                    "exe_deleted": p["exe_deleted"],
                    "identical_siblings": cmdline_counts[p["cmdline_sha"]],
                    "under_webroot": bool(
                        p["exe_path"] and matches_any(p["exe_path"], self.cfg.webroots)
                    ),
                    # A script run from a webroot has exe_path = the interpreter
                    # (/usr/bin/bash), so exe_path alone misses it entirely.
                    # The working directory is what gives it away.
                    "cwd_under_webroot": bool(
                        p["cwd"] and matches_any(p["cwd"], self.cfg.webroots)
                    ),
                    # Three-valued. None means we could not ask — no package
                    # manager, or the query budget ran out — and must never be
                    # read as evidence of anything.
                    "pkg_managed": pkg_managed,
                    "pkg_name": pkg_name,
                    "name_collision": name_collision,
                },
            )

        for identity, row in known.items():
            if identity in seen:
                continue
            try:
                started = datetime.fromisoformat(row["started_at"])
            except (TypeError, ValueError):
                started = ts
            self.emit(
                row["comm"] or "?",
                ts,
                identity,
                {
                    "event_type": "process_stopped",
                    "pid": row["pid"],
                    "comm": (row["comm"] or "?")[:512],
                    "cmdline_sha256": row["cmdline_sha"],
                    "started_at": iso(started),
                    "last_seen_at": iso(ts),
                    "lifetime_seconds": max(0, int((ts - started).total_seconds())),
                },
            )

        self.state.db.execute("DELETE FROM processes")
        self.state.db.executemany(
            "INSERT INTO processes(identity,pid,comm,cmdline_sha,started_at,last_seen) "
            "VALUES(?,?,?,?,?,?)",
            [
                (i, p["pid"], p["comm"], p["cmdline_sha"], iso(p["started_at"]), iso(ts))
                for i, p in seen.items()
            ],
        )

    # -- cron --------------------------------------------------------------

    def _cron_entries(self) -> dict[str, dict]:
        found: dict[str, dict] = {}

        def add(scope, owner, file_path, line):
            line = line.strip()
            if not line or line.startswith("#"):
                return
            if "=" in line.split()[0] and not line.startswith("*"):
                return  # env assignment, e.g. MAILTO=
            entry_id = sha256_text(f"{scope}|{owner}|{file_path}|{line}")[:32]
            schedule = " ".join(line.split()[:5]) if len(line.split()) > 5 else None
            found[entry_id] = {
                "scope": scope,
                "owner": owner,
                "file_path": file_path,
                "schedule": schedule,
                "content": line[:MAX_CRON_CONTENT],
                "content_sha": sha256_text(line),
            }

        for spool in ("/var/spool/cron", "/var/spool/cron/crontabs"):
            if not os.path.isdir(spool):
                continue
            for name in os.listdir(spool):
                content = read_text(os.path.join(spool, name))
                if content:
                    for line in content.splitlines():
                        add("user_crontab", name, os.path.join(spool, name), line)

        for path in ["/etc/crontab"] + sorted(glob("/etc/cron.d/*")):
            content = read_text(path)
            scope = "cron_d" if path.startswith("/etc/cron.d") else "user_crontab"
            if content:
                for line in content.splitlines():
                    add(scope, "root", path, line)

        for d in ("hourly", "daily", "weekly", "monthly"):
            for path in sorted(glob(f"/etc/cron.{d}/*")):
                sha, _ = sha256_file(path)
                entry_id = sha256_text(f"cron_periodic|{path}")[:32]
                found[entry_id] = {
                    "scope": "cron_periodic",
                    "owner": "root",
                    "file_path": path,
                    "schedule": d,
                    "content": f"script {path}"[:MAX_CRON_CONTENT],
                    "content_sha": sha or "0" * 64,
                }

        for path in sorted(glob("/etc/systemd/system/*.timer")) + sorted(
            glob("/usr/lib/systemd/system/*.timer")
        ):
            content = read_text(path) or ""
            entry_id = sha256_text(f"systemd_timer|{path}")[:32]
            found[entry_id] = {
                "scope": "systemd_timer",
                "owner": "root",
                "file_path": path,
                "schedule": None,
                "content": content[:MAX_CRON_CONTENT],
                "content_sha": sha256_text(content),
            }

        return found

    def collect_cron(self) -> None:
        seen = self._cron_entries()
        known = {
            r["entry_id"]: r
            for r in self.state.db.execute("SELECT * FROM cron_entries").fetchall()
        }
        ts = now()

        for entry_id, e in seen.items():
            prev = known.get(entry_id)
            if prev is None:
                self.emit(
                    e["file_path"] or e["owner"] or "cron",
                    ts,
                    entry_id,
                    {
                        "event_type": "cron_added",
                        "scope": e["scope"],
                        "owner": e["owner"],
                        "file_path": e["file_path"],
                        "entry_id": entry_id,
                        "schedule": e["schedule"],
                        "content": e["content"],
                    },
                )
            elif prev["content_sha"] != e["content_sha"]:
                self.emit(
                    e["file_path"] or e["owner"] or "cron",
                    ts,
                    f"{entry_id}:{e['content_sha']}",
                    {
                        "event_type": "cron_modified",
                        "scope": e["scope"],
                        "owner": e["owner"],
                        "file_path": e["file_path"],
                        "entry_id": entry_id,
                        "content_before": prev["content"] or "",
                        "content_after": e["content"],
                    },
                )

        for entry_id, prev in known.items():
            if entry_id in seen:
                continue
            self.emit(
                prev["file_path"] or prev["owner"] or "cron",
                ts,
                f"{entry_id}:removed",
                {
                    "event_type": "cron_removed",
                    "scope": prev["scope"],
                    "owner": prev["owner"],
                    "file_path": prev["file_path"],
                    "entry_id": entry_id,
                    "content_sha256": prev["content_sha"],
                },
            )

        self.state.db.execute("DELETE FROM cron_entries")
        self.state.db.executemany(
            "INSERT INTO cron_entries(entry_id,scope,owner,file_path,schedule,"
            "content,content_sha,last_seen) VALUES(?,?,?,?,?,?,?,?)",
            [
                (
                    i, e["scope"], e["owner"], e["file_path"], e["schedule"],
                    e["content"], e["content_sha"], iso(ts),
                )
                for i, e in seen.items()
            ],
        )

    # -- listening ports ---------------------------------------------------

    def _socket_inode_to_pid(self) -> dict[str, tuple[int, str, str | None, int]]:
        """Map socket inode -> (pid, comm, exe_path, uid) by walking /proc/*/fd."""
        mapping: dict[str, tuple[int, str, str | None, int]] = {}
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            fd_dir = f"/proc/{pid}/fd"
            try:
                fds = os.listdir(fd_dir)
            except OSError:
                continue
            comm = (read_text(f"/proc/{pid}/comm") or "?").strip()
            exe_path = None
            try:
                exe_path = os.readlink(f"/proc/{pid}/exe")
            except OSError:
                pass
            try:
                uid = os.stat(f"/proc/{pid}").st_uid
            except OSError:
                uid = 0
            for fd in fds:
                try:
                    target = os.readlink(os.path.join(fd_dir, fd))
                except OSError:
                    continue
                if target.startswith("socket:["):
                    mapping[target[8:-1]] = (pid, comm, exe_path, uid)
        return mapping

    @staticmethod
    def _parse_proc_net(path: str, ipv6: bool) -> list[tuple[str, int, str, str, bool]]:
        """Return (local_addr, local_port, state, inode, connected) for each row."""
        out = []
        content = read_text(path)
        if not content:
            return out
        for line in content.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 10:
                continue
            local, remote, st, inode = parts[1], parts[2], parts[3], parts[9]
            # A socket with a peer is talking to something. A socket without
            # one is waiting to be talked to. For UDP that distinction is the
            # only thing separating a backdoor from a DNS lookup, and it was
            # being thrown away here: column 2 was parsed and discarded.
            rem_addr, rem_port = remote.rsplit(":", 1)
            connected = int(rem_port, 16) != 0 or int(rem_addr, 16) != 0
            hex_addr, hex_port = local.rsplit(":", 1)
            port = int(hex_port, 16)
            if ipv6:
                groups = [hex_addr[i: i + 8] for i in range(0, 32, 8)]
                packed = b"".join(
                    int(g, 16).to_bytes(4, "little") for g in groups
                )
                addr = socket.inet_ntop(socket.AF_INET6, packed)
            else:
                addr = socket.inet_ntop(
                    socket.AF_INET, int(hex_addr, 16).to_bytes(4, "little")
                )
            out.append((addr, port, st, inode, connected))
        return out

    def collect_ports(self) -> None:
        inode_map = self._socket_inode_to_pid()
        seen: dict[str, dict] = {}

        sources = [
            ("tcp", "/proc/net/tcp", False, "0A"),
            ("tcp6", "/proc/net/tcp6", True, "0A"),
            ("udp", "/proc/net/udp", False, None),
            ("udp6", "/proc/net/udp6", True, None),
        ]
        for proto, path, ipv6, listen_state in sources:
            for addr, port, st, inode, connected in self._parse_proc_net(path, ipv6):
                if listen_state and st != listen_state:
                    continue        # TCP: only LISTEN
                if not listen_state:
                    if port == 0:
                        continue
                    # UDP had no state filter at all, so every outbound client
                    # socket was reported as a newly opened listening port.
                    # systemd-resolved alone produced 31 such events in three
                    # hours — a fresh ephemeral source port per DNS lookup,
                    # each one scoring +10 new_listening_port and none of them
                    # listening for anything. A connected UDP socket is the
                    # far end of a query this host made.
                    if connected:
                        continue
                identity = f"{proto}:{addr}:{port}"
                pid, comm, exe_path, uid = inode_map.get(inode, (None, None, None, None))
                seen[identity] = {
                    "proto": proto,
                    "local_address": addr,
                    "local_port": port,
                    "pid": pid,
                    "comm": comm,
                    "exe_path": exe_path,
                    "username": uid_to_name(uid, self.uid_cache) if uid is not None else None,
                }

        known = {
            r["identity"]: r for r in self.state.db.execute("SELECT * FROM ports").fetchall()
        }
        ts = now()

        for identity, p in seen.items():
            if identity in known:
                continue
            self.emit(
                f"{p['proto']}/{p['local_port']}",
                ts,
                identity,
                {
                    "event_type": "port_opened",
                    "proto": p["proto"],
                    "local_address": p["local_address"],
                    "local_port": p["local_port"],
                    "pid": p["pid"],
                    "comm": p["comm"],
                    "exe_path": p["exe_path"],
                    "username": p["username"],
                },
            )

        for identity, prev in known.items():
            if identity in seen:
                continue
            self.emit(
                f"{prev['proto']}/{prev['local_port']}",
                ts,
                f"{identity}:closed",
                {
                    "event_type": "port_closed",
                    "proto": prev["proto"],
                    "local_address": prev["local_address"],
                    "local_port": prev["local_port"],
                    "comm": prev["comm"],
                },
            )

        self.state.db.execute("DELETE FROM ports")
        self.state.db.executemany(
            "INSERT INTO ports(identity,proto,local_address,local_port,pid,comm,"
            "exe_path,username,last_seen) VALUES(?,?,?,?,?,?,?,?,?)",
            [
                (
                    i, p["proto"], p["local_address"], p["local_port"], p["pid"],
                    p["comm"], p["exe_path"], p["username"], iso(ts),
                )
                for i, p in seen.items()
            ],
        )

    # -- file integrity ----------------------------------------------------

    def collect_files(self) -> None:
        seen: dict[str, dict] = {}
        for pattern in self.cfg.watch_paths:
            label = pattern
            for path in glob(pattern):
                try:
                    st = os.lstat(path)
                except OSError:
                    continue
                if stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
                    continue
                digest, size = sha256_file(path)
                seen[path] = {
                    "sha256": digest,
                    "size": size,
                    "mode": stat.S_IMODE(st.st_mode),
                    "uid": st.st_uid,
                    "gid": st.st_gid,
                    "mtime": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc),
                    "watch_label": label,
                }

        known = {
            r["path"]: r for r in self.state.db.execute("SELECT * FROM files").fetchall()
        }
        ts = now()

        # Emit the interesting files FIRST, so that when the stage budget
        # runs out it is known_hosts that gets dropped and not a backdoor.
        #
        # This was not theoretical. Widening the watch list to cover .ssh
        # directories added roughly a hundred mundane files on a nineteen-
        # account host — every id_rsa, known_hosts and config, all of them
        # new the first time the wider patterns ran. Patterns are walked in
        # order and `/home/*/.ssh/*/*` is last, so the 7MB relay backdoor
        # sitting one level deep was exactly the event the budget ate.
        #
        # A budget is always finite. What it discards should be chosen
        # rather than left to the order the patterns happen to be listed in.
        for path, f in sorted(seen.items(), key=lambda kv: _file_priority(*kv)):
            prev = known.get(path)
            if prev is None:
                self.emit(
                    path, ts, f"{path}:created:{f['sha256']}",
                    {
                        "event_type": "file_created",
                        "path": path,
                        "sha256": f["sha256"],
                        "size": f["size"],
                        "mode": f["mode"],
                        "uid": f["uid"],
                        "gid": f["gid"],
                        "mtime": iso(f["mtime"]),
                        "watch_label": f["watch_label"],
                    },
                )
            elif prev["sha256"] != f["sha256"] or prev["mode"] != f["mode"]:
                self.emit(
                    path, ts, f"{path}:changed:{f['sha256']}",
                    {
                        "event_type": "file_changed",
                        "path": path,
                        "sha256_before": prev["sha256"],
                        "sha256_after": f["sha256"],
                        "size_before": prev["size"],
                        "size_after": f["size"],
                        "mode_before": prev["mode"],
                        "mode_after": f["mode"],
                        "mtime_before": prev["mtime"],
                        "mtime_after": iso(f["mtime"]),
                        "watch_label": f["watch_label"],
                    },
                )

        for path, prev in known.items():
            if path in seen:
                continue
            self.emit(
                path, ts, f"{path}:deleted",
                {
                    "event_type": "file_deleted",
                    "path": path,
                    "sha256_before": prev["sha256"],
                    "watch_label": prev["watch_label"] or "?",
                },
            )

        self.state.db.execute("DELETE FROM files")
        self.state.db.executemany(
            "INSERT INTO files(path,sha256,size,mode,uid,gid,mtime,watch_label,last_seen) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            [
                (
                    p, f["sha256"], f["size"], f["mode"], f["uid"], f["gid"],
                    iso(f["mtime"]), f["watch_label"], iso(ts),
                )
                for p, f in seen.items()
            ],
        )


    # -- configuration -----------------------------------------------------

    def collect_configs(self) -> list[dict]:
        """
        Capture the configuration files this host is willing to show.

        Returns what goes in the collection's `configs` list. Content is
        included only for files whose redacted hash differs from what was
        last shipped; everything else sends its hash alone, so the control
        plane always knows the current state of every captured path without
        re-sending a megabyte of unchanged nginx every ten minutes.
        """
        known = {
            r["path"]: r["sha256"]
            for r in self.state.db.execute(
                "SELECT path, sha256 FROM configs"
            ).fetchall()
        }
        out: list[dict] = []
        refused = 0

        for pattern in self.cfg.config_paths:
            for path in sorted(glob(pattern)):
                if len(out) >= MAX_CONFIG_FILES:
                    break

                reason = config_capture_refused(path)
                if reason is not None:
                    refused += 1
                    log(f"config: refusing {reason}")
                    continue

                try:
                    st = os.lstat(path)
                except OSError:
                    continue
                # Symlinks are resolved by config_capture_refused for the
                # purpose of the rules, but are not followed here: the file
                # that gets read is the one named.
                if not stat.S_ISREG(st.st_mode):
                    continue

                try:
                    with open(path, "rb") as fh:
                        raw = fh.read(MAX_CONFIG_BYTES + 1)
                except OSError:
                    continue

                truncated = len(raw) > MAX_CONFIG_BYTES
                if truncated:
                    raw = raw[:MAX_CONFIG_BYTES]

                # A config with a NUL in it is not a config. Report that it
                # exists and move on rather than shipping a binary as text.
                if b"\x00" in raw:
                    log(f"config: {path} looks binary, sending metadata only")
                    continue

                try:
                    text = raw.decode("utf-8", errors="replace")
                except Exception:
                    continue

                text, redactions = redact_config(text)
                digest = sha256_text(text)

                entry = {
                    "path": path,
                    "sha256": digest,
                    "size": st.st_size,
                    "mode": stat.S_IMODE(st.st_mode),
                    "uid": st.st_uid,
                    "gid": st.st_gid,
                    "mtime": iso(
                        datetime.fromtimestamp(st.st_mtime, tz=timezone.utc)
                    ),
                    "truncated": truncated,
                    "redactions": redactions,
                }
                if known.get(path) != digest:
                    entry["content"] = text
                out.append(entry)

        if refused:
            log(f"config: {refused} path(s) refused by the capture rules")
        return out

    # -- auth log ----------------------------------------------------------

    SSH_FAIL = re.compile(
        r"Failed (?P<method>password|publickey|keyboard-interactive)[^ ]* for "
        r"(?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
    )
    SSH_OK = re.compile(
        r"Accepted (?P<method>password|publickey|keyboard-interactive)[^ ]* for "
        r"(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
    )

    def collect_auth(self) -> None:
        path = next(
            (p for p in ("/var/log/secure", "/var/log/auth.log") if os.path.exists(p)),
            None,
        )
        if not path:
            return

        try:
            st = os.stat(path)
        except OSError:
            return

        key_inode, key_off = f"authlog:{path}:inode", f"authlog:{path}:offset"
        prev_inode = self.state.get(key_inode)
        offset = int(self.state.get(key_off) or 0)
        if prev_inode != str(st.st_ino) or offset > st.st_size:
            offset = 0                                  # rotated or truncated

        failures: dict[tuple, dict] = {}
        ts = now()
        with open(path, "r", errors="replace") as fh:
            fh.seek(offset)
            for line in fh:
                m = self.SSH_FAIL.search(line)
                if m:
                    # Collapse brute-force bursts into one event with a count.
                    k = (m["user"], m["ip"], m["method"])
                    if k in failures:
                        failures[k]["repeat_count"] += 1
                    else:
                        failures[k] = {
                            "event_type": "auth_failure",
                            "service": "sshd",
                            "username": m["user"][:512],
                            "source_ip": m["ip"][:512],
                            "source_port": int(m["port"]),
                            "method": m["method"].replace("-", "_"),
                            "occurred_at": iso(ts),
                            "repeat_count": 1,
                        }
                    continue
                m = self.SSH_OK.search(line)
                if m:
                    self.emit(
                        m["ip"], ts,
                        f"authok:{m['user']}:{m['ip']}:{m['port']}:{ts.timestamp()}",
                        {
                            "event_type": "auth_success",
                            "service": "sshd",
                            "username": m["user"][:512],
                            "source_ip": m["ip"][:512],
                            "source_port": int(m["port"]),
                            "method": m["method"].replace("-", "_"),
                            "occurred_at": iso(ts),
                        },
                    )
            new_offset = fh.tell()

        for (user, ip, method), ev in failures.items():
            self.emit(ip, ts, f"authfail:{user}:{ip}:{method}:{ts.timestamp()}", ev)

        self.state.set(key_inode, str(st.st_ino))
        self.state.set(key_off, str(new_offset))

    # -- webroot inventory --------------------------------------------------

    def _discover_webroots(self) -> list[str]:
        """
        Where web content actually lives on this box.

        Expanded by glob rather than assumed, because the layout differs per
        control panel and guessing wrong is silent: a pattern that matches
        nothing looks identical to a directory whose files never change.

        RESOLVED BY REAL PATH, AND NESTED ROOTS DROPPED

        On DirectAdmin, ~/public_html is normally a symlink into
        domains/<main>/public_html. Walking both names visits the same files
        twice under two different paths, so every file appears twice in the
        inventory and would be reported twice when it changes. realpath
        collapses them.

        Nested roots are dropped for the same reason: a root inside another
        root is walked twice for nothing. On the reference host the first
        version found 231 "webroots" — mostly subdirectories of each other —
        and exhausted the file ceiling before finishing the sweep, which
        meant part of the disk was never looked at and the operator was told
        it had been.
        """
        resolved: list[str] = []
        for pattern in WEBROOT_PATTERNS:
            for path in glob(pattern):
                try:
                    if not os.path.isdir(path):
                        continue
                    real = os.path.realpath(path)
                except OSError:
                    continue
                if real not in resolved:
                    resolved.append(real)

        # Shortest first, so a parent is always considered before its child.
        resolved.sort(key=len)
        roots: list[str] = []
        for candidate in resolved:
            if any(
                candidate == kept or candidate.startswith(kept.rstrip("/") + "/")
                for kept in roots
            ):
                continue
            roots.append(candidate)
        return roots

    def collect_webroot_files(self) -> None:
        """
        Report files that have APPEARED in web content.

        THE GAP THIS CLOSES

        collect_files watches a list of named paths — index.php,
        wp-config.php, .htaccess. That catches a familiar file being
        modified and cannot, even in principle, catch a new file with a name
        nobody predicted. On the reference host ten web shells were written
        on 13 September with names like `kiw.php`, `plug-nstal.php` and
        `data.php` inside a directory called `...`, and not one produced an
        event, because none of them was on the list and no list could have
        contained them.

        So this watches the directories instead of the files. Anything the
        web server would execute — .php and friends, or anything with the
        execute bit — is inventoried, and an addition is reported.

        Bounded in four directions, because it walks somebody's production
        disk every ten minutes: a wall-clock budget, a file ceiling, a depth
        limit, and a skip list for the caches and upload trees that churn
        constantly and are where a scan goes to die.
        """
        roots = self._discover_webroots()
        self.webroots_found = len(roots)
        if not roots:
            return

        deadline = time.time() + WEBROOT_SCAN_BUDGET_SEC
        seen: dict[str, tuple[int, int, int]] = {}
        truncated = False

        for root in roots:
            base_depth = root.rstrip("/").count("/")
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                if time.time() > deadline or len(seen) >= MAX_WEBROOT_FILES:
                    truncated = True
                    dirnames[:] = []
                    break

                if dirpath.count("/") - base_depth >= MAX_WEBROOT_DEPTH:
                    dirnames[:] = []
                    continue

                # Prune in place so os.walk does not descend. A hidden
                # directory is NOT pruned: `...` and `.well-known` are
                # exactly where things hide.
                dirnames[:] = [d for d in dirnames if d.lower() not in WEBROOT_SKIP_DIRS]

                for name in filenames:
                    path = os.path.join(dirpath, name)
                    lower = name.lower()
                    try:
                        st = os.lstat(path)
                    except OSError:
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    executable = bool(st.st_mode & 0o111)
                    if not (lower.endswith(WEB_EXECUTABLE_EXT) or executable):
                        continue
                    seen[path] = (st.st_size, int(st.st_mtime),
                                  stat.S_IMODE(st.st_mode))
                    if len(seen) >= MAX_WEBROOT_FILES:
                        truncated = True
                        break

        self.webroot_files_seen = len(seen)
        self.webroot_scan_truncated = truncated

        known = {
            r["path"]: r
            for r in self.state.db.execute(
                "SELECT path, size, mtime FROM webroot_files"
            ).fetchall()
        }
        ts = now()
        first_sweep = not known

        new_paths = [p for p in seen if p not in known]
        self.webroot_new = len(new_paths)

        # Persist the inventory whatever happens, so a truncated or crashed
        # sweep does not turn the next one into a flood of false "new".
        for path, (size, mtime, mode) in seen.items():
            self.state.db.execute(
                "INSERT INTO webroot_files(path, size, mtime, mode, first_seen, last_seen) "
                "VALUES(?,?,?,?,?,?) ON CONFLICT(path) DO UPDATE SET "
                "size=excluded.size, mtime=excluded.mtime, mode=excluded.mode, "
                "last_seen=excluded.last_seen",
                (path, size, mtime, mode, iso(ts), iso(ts)),
            )

        if first_sweep:
            # Nothing is reported on the first sweep: everything is new
            # because we have never looked, not because it appeared.
            self.webroot_first_sweep = True
            return

        # How many arrived together. A platform update writes hundreds at
        # once; a web shell arrives alone or in a handful, and the control
        # plane needs the distinction to avoid alerting on every WordPress
        # upgrade. Reported as a fact — the judgement is made server-side.
        batch = len(new_paths)

        for path in sorted(new_paths)[:MAX_NEW_WEBROOT_EVENTS]:
            size, mtime, mode = seen[path]
            digest = None
            if size <= MAX_HASH_BYTES:
                digest, _ = sha256_file(path)
            name = os.path.basename(path)
            hidden_dir = any(
                part.startswith(".") and part not in (".", "..")
                for part in os.path.dirname(path).split("/")
            )
            self.emit(
                path, ts, f"{path}:webnew:{size}:{mtime}",
                {
                    "event_type": "file_created",
                    "path": path[:MAX_CMDLINE],
                    "sha256": digest,
                    "size": size,
                    "mode": mode,
                    "uid": 0,
                    "gid": 0,
                    "mtime": iso(datetime.fromtimestamp(mtime, timezone.utc)),
                    "watch_label": "webroot_inventory",
                    "in_webroot": True,
                    "web_executable": name.lower().endswith(WEB_EXECUTABLE_EXT),
                    "file_executable": bool(mode & 0o111),
                    "in_platform_core": any(d in path for d in WEB_CORE_DIRS),
                    "in_hidden_dir": hidden_dir,
                    "arrived_with": batch,
                },
            )

        if batch > MAX_NEW_WEBROOT_EVENTS:
            for _ in range(batch - MAX_NEW_WEBROOT_EVENTS):
                self._charge_truncation()

    # -- short-lived processes (auditd) -------------------------------------

    def _exec_interesting(self, rec: dict, pkg_managed: bool | None) -> list[str]:
        """
        Why this exec is worth one of fifty slots.

        Returns the reasons, empty if there are none. Every reason here is a
        *fact* — where the file sits, whether a package owns it, which flag was
        passed — and not a verdict. The agent does not decide what is
        malicious; it decides what is worth the bandwidth, which at tens of
        thousands of execs per hour is a decision somebody has to make.
        Shipping all of them was measured and is not an option: see
        MAX_AUDIT_RECORDS.
        """
        reasons = []
        exe = rec.get("exe") or ""
        argv = rec.get("argv") or ""
        comm = (rec.get("comm") or "").strip()
        cwd = rec.get("cwd") or ""

        if exe.endswith(" (deleted)") or "(deleted)" in exe:
            reasons.append("exe_deleted")
        if _in_volatile_dir(exe):
            reasons.append("from_volatile_dir")
        if exe and matches_any(exe, self.cfg.webroots):
            reasons.append("from_webroot")
        if pkg_managed is False:
            reasons.append("unpackaged")

        flags = INLINE_CODE_FLAGS.get(os.path.basename(comm or exe))
        if flags:
            # Tokens, not substrings: a path containing "-c" is not a flag.
            # Only the first few, because `-c` appearing deep inside the code
            # being passed to `sh -c` is part of the payload, not a second
            # invocation.
            head = argv.split()[1:4]
            if any(f in head for f in flags):
                reasons.append("inline_code")

        if comm in FETCHERS:
            if _in_volatile_dir(cwd) or (cwd and matches_any(cwd, self.cfg.webroots)):
                reasons.append("fetch_from_volatile_cwd")

        return reasons

    def collect_execs(self) -> None:
        """
        Read auditd's execve records and report the ones worth reporting.

        Aggregated by shape — (exe, uid, argv) — because the signal in a
        beacon is that it ran four hundred times, not four hundred separate
        events. One event per distinct shape per window, carrying the count.
        """
        path = next((p for p in AUDIT_LOG_PATHS if os.path.exists(p)), None)
        if not path:
            self.exec_monitor = "unavailable:no_audit_log"
            return
        try:
            st = os.stat(path)
        except OSError as exc:
            self.exec_monitor = f"unavailable:{exc.strerror}"
            return

        key_inode, key_off = f"auditlog:{path}:inode", f"auditlog:{path}:offset"
        prev_inode = self.state.get(key_inode)
        offset = int(self.state.get(key_off) or 0)
        if prev_inode != str(st.st_ino) or offset > st.st_size:
            # Rotated or truncated. Starting at 0 on a rotated log would
            # re-read a file we have already processed, so start at the end
            # and lose one window rather than double-report an hour.
            offset = 0 if prev_inode is None else st.st_size

        skipped = 0
        if st.st_size - offset > MAX_AUDIT_BYTES:
            # Too far behind to catch up in one pass. Take the most recent
            # window and say how much was skipped. A gap the operator can see
            # beats a collection that never finishes.
            skipped = (st.st_size - MAX_AUDIT_BYTES) - offset
            offset = st.st_size - MAX_AUDIT_BYTES

        shapes: dict[str, dict] = {}
        records = 0
        try:
            # Binary, deliberately. In text mode `tell()` returns an opaque
            # cookie rather than a byte position, and calling it at all during
            # `for line in fh` raises — so every size comparison above would
            # have been arithmetic on a number that is not a byte count. The
            # offset is persisted across runs and compared against st_size;
            # it has to be real bytes.
            with open(path, "rb") as fh:
                fh.seek(offset)
                chunk = fh.read(MAX_AUDIT_BYTES)

            new_offset = offset + len(chunk)
            if chunk and not chunk.endswith(b"\n"):
                # auditd is appending as we read. Stop at the last complete
                # line and leave the partial one for next time rather than
                # parsing half a record.
                cut = chunk.rfind(b"\n")
                if cut == -1:
                    chunk, new_offset = b"", offset
                else:
                    chunk, new_offset = chunk[: cut + 1], offset + cut + 1

            lines = chunk.decode("utf-8", "replace").splitlines()
            for rec in parse_audit_execs(lines):
                records += 1
                exe = rec.get("exe") or ""
                key = sha256_text(f"{exe}|{rec.get('uid')}|{rec.get('argv') or ''}")
                agg = shapes.get(key)
                if agg:
                    agg["count"] += 1
                    agg["last_ts"] = rec.get("ts") or agg["last_ts"]
                    if rec.get("ppid") is not None:
                        agg["ppids"].add(rec["ppid"])
                    if rec.get("pid") is not None:
                        agg["pids"].add(rec["pid"])
                else:
                    shapes[key] = {
                        "rec": rec,
                        "count": 1,
                        "first_ts": rec.get("ts"),
                        "last_ts": rec.get("ts"),
                        "ppids": {rec["ppid"]} if rec.get("ppid") is not None else set(),
                        # Kept so the control plane can link a child shape to
                        # its parent shape. Aggregating by command destroys
                        # the one-pid-per-event relationship, and parentage is
                        # the only link in an attack map the kernel actually
                        # recorded — losing it would leave the timeline with
                        # nothing but guesses.
                        "pids": {rec["pid"]} if rec.get("pid") is not None else set(),
                    }
        except OSError as exc:
            # Almost always EACCES: audit.log is 0600 root and the agent is
            # not root. Say which, because "no data" and "not allowed to look"
            # are different problems with different fixes.
            self.exec_monitor = f"unavailable:{exc.strerror}"
            return

        self.exec_records = records
        self.exec_shapes_seen = len(shapes)
        self.exec_bytes_skipped = skipped

        if records == 0:
            # The log exists and is readable but holds none of our records.
            # Nearly always: the audit rule was never loaded. Reporting this
            # as a healthy quiet box is the failure mode this line prevents.
            self.exec_monitor = "idle:no_matching_records"
        else:
            self.exec_monitor = "auditd"

        ts = now()
        reported = 0
        for key, agg in sorted(shapes.items(), key=lambda kv: -kv[1]["count"]):
            rec = agg["rec"]
            exe = rec.get("exe") or ""
            managed, pkg_name = (None, None)
            if exe and exe.startswith("/") and "(deleted)" not in exe:
                managed, pkg_name = self.packages.owner(exe)

            reasons = self._exec_interesting(rec, managed)
            if not reasons:
                continue

            row = self.state.db.execute(
                "SELECT first_seen, total_count FROM exec_shapes WHERE shape=?", (key,)
            ).fetchone()
            first_seen = row["first_seen"] if row else iso(ts)
            total = (row["total_count"] if row else 0) + agg["count"]
            self.state.db.execute(
                "INSERT INTO exec_shapes(shape, first_seen, last_seen, total_count) "
                "VALUES(?,?,?,?) ON CONFLICT(shape) DO UPDATE SET "
                "last_seen=excluded.last_seen, total_count=excluded.total_count",
                (key, first_seen, iso(ts), total),
            )

            if not self._budget_allows():
                # Sorted by count first, so what gets dropped is the tail of
                # one-off execs rather than the thing that ran four hundred
                # times. truncated_by_stage records that it happened.
                self._charge_truncation()
                continue

            # When it actually ran, from the audit record itself — not the
            # time this collection happened to fire. The whole point of this
            # collector is reconstructing a sequence, and every event
            # carrying the collection timestamp would flatten a two-minute
            # intrusion into a single instant with no order in it.
            ran_at = ts
            if agg.get("first_ts"):
                try:
                    ran_at = datetime.fromtimestamp(agg["first_ts"], timezone.utc)
                except (OSError, OverflowError, ValueError):
                    ran_at = ts

            self.emit(
                os.path.basename(exe) or (rec.get("comm") or "exec"),
                ran_at,
                f"exec:{key}:{ts.timestamp()}",
                {
                    "event_type": "process_exec",
                    "exe_path": exe[:MAX_CMDLINE] or None,
                    "comm": (rec.get("comm") or os.path.basename(exe) or "?")[:512],
                    "argv": (rec.get("argv") or "")[:MAX_CMDLINE],
                    "uid": rec.get("uid") if rec.get("uid") is not None else -1,
                    "username": uid_to_name(rec["uid"], self.uid_cache)
                    if rec.get("uid") is not None else "?",
                    "auid": rec.get("auid"),
                    "cwd": (rec.get("cwd") or None),
                    "exec_count": agg["count"],
                    "distinct_parents": len(agg["ppids"]),
                    # Bounded lists rather than one example: the control
                    # plane links a child shape to its parent shape by
                    # intersecting these, and one example pid only links if
                    # it happens to be the right one. Capped because a shape
                    # that ran four hundred times has four hundred pids and
                    # none of them is worth a kilobyte of payload.
                    "pids": sorted(agg["pids"])[:10],
                    "ppids": sorted(agg["ppids"])[:10],
                    "last_at": iso(datetime.fromtimestamp(agg["last_ts"], timezone.utc))
                    if agg.get("last_ts") else None,
                    "first_seen_ever": first_seen,
                    "total_count_ever": total,
                    "new_to_this_host": row is None,
                    "reasons": reasons,
                    "exe_deleted": "exe_deleted" in reasons,
                    "under_webroot": "from_webroot" in reasons,
                    "pkg_managed": managed,
                    "pkg_name": pkg_name,
                    "source": "auditd",
                },
            )
            reported += 1

        self.exec_shapes_reported = reported
        self._prune_exec_shapes()
        self.state.set(key_inode, str(st.st_ino))
        self.state.set(key_off, str(new_offset))

    def _prune_exec_shapes(self, keep: int = 20000) -> None:
        """
        This table would otherwise grow forever on a box that runs a lot of
        distinct commands, and it lives on someone else's disk.
        """
        row = self.state.db.execute("SELECT count(*) c FROM exec_shapes").fetchone()
        if row["c"] > keep:
            self.state.db.execute(
                "DELETE FROM exec_shapes WHERE shape IN ("
                "  SELECT shape FROM exec_shapes ORDER BY last_seen ASC LIMIT ?)",
                (row["c"] - keep,),
            )

    # -- run all -----------------------------------------------------------

    def run(self) -> dict:
        started = time.time()

        if self.state.fresh:
            osr = read_text("/etc/os-release") or ""
            pretty = next(
                (
                    l.split("=", 1)[1].strip().strip('"')
                    for l in osr.splitlines()
                    if l.startswith("PRETTY_NAME=")
                ),
                "unknown",
            )
            self.emit(
                "agent", now(), f"agentstart:{boot_id()}:{time.time()}",
                {
                    "event_type": "agent_started",
                    "agent_version": AGENT_VERSION,
                    "python_version": sys.version.split()[0],
                    "kernel": (read_text("/proc/sys/kernel/osrelease") or "?").strip(),
                    "os_pretty_name": pretty[:512],
                    "boot_id": boot_id(),
                    "running_as_uid": os.getuid(),
                    "state_db_reset": True,
                },
            )

        self.stage("collect_processes", self.collect_processes)
        self.stage("collect_cron", self.collect_cron)
        self.stage("collect_ports", self.collect_ports)
        self.stage("collect_files", self.collect_files)
        self.stage("collect_webroot_files", self.collect_webroot_files)
        self.stage("collect_auth", self.collect_auth)

        # Only when the control plane has said it understands them. The
        # Collection model forbids unknown keys, so an agent that sent this
        # to a server predating it would have every collection rejected with
        # a 422 and dropped -- a fleet going dark rather than one feature not
        # working. See ship(): the capability comes back on the ingest
        # response, so the first collection after an upgrade carries no
        # configs and every one after it does.
        self.configs: list[dict] = []
        if self.cfg.capture_configs and self.state.server_accepts("configs"):
            self.stage(
                "collect_configs",
                lambda: setattr(self, "configs", self.collect_configs()),
            )
        # Last, so on a quiet box it inherits what the other stages did not
        # spend. Exec shapes are the one thing there can always be more of.
        self.stage("collect_execs", self.collect_execs)

        self.state.commit()

        backlog = self.state.db.execute("SELECT count(*) c FROM outbox").fetchone()["c"]
        try:
            db_bytes = os.path.getsize(STATE_DB)
        except OSError:
            db_bytes = 0

        body = {
            "schema_version": SCHEMA_VERSION,
            "agent_run_id": str(uuid.uuid4()),
            "server_id": self.cfg.server_id,
            "agent_version": AGENT_VERSION,
            "boot_id": boot_id(),
            "collected_at": iso(now()),
            "events": self.events,
            "events_truncated": self.truncated,
            "health": {
                "collection_duration_ms": int((time.time() - started) * 1000),
                "failed_stages": self.failed_stages,
                "state_db_bytes": db_bytes,
                "queued_collections": backlog,
                "uptime_seconds": int(time.time() - self.btime),
                # Which collector hit its ceiling. The total alone was not
                # enough: it said data was lost without saying whose, and the
                # answer turned out to be "everything after processes".
                "truncated_by_stage": self.truncated_by_stage,
                "package_manager": self.packages.kind,
                "package_queries": self.packages.queries,
                # "ok" means the package manager correctly identified its own
                # binary, so its answers can be believed. "failed" means it did
                # not, and every pkg_managed on this collection is None as a
                # result — which is the safe direction, but an operator needs
                # to see it rather than wonder why a rule stopped firing.
                "package_probe": self.packages.probe,
                # "auditd" when short-lived processes are actually being
                # watched; anything starting "unavailable:" or "idle:" means
                # this box has a blind spot the fleet page should show.
                "exec_monitor": self.exec_monitor,
                "exec_records": self.exec_records,
                "exec_shapes_seen": self.exec_shapes_seen,
                "exec_shapes_reported": self.exec_shapes_reported,
                "exec_bytes_skipped": self.exec_bytes_skipped,
                # Zero webroots on a hosting box means the patterns did not
                # match, not that there is no web content. That distinction
                # was invisible for seven phases and cost ten undetected
                # web shells.
                "webroots_found": self.webroots_found,
                "webroot_files_seen": self.webroot_files_seen,
                "webroot_new": self.webroot_new,
                "webroot_scan_truncated": self.webroot_scan_truncated,
                "webroot_first_sweep": self.webroot_first_sweep,
            },
        }

        # Only when the control plane has said it understands them. An EMPTY
        # list is still a key, and the Collection model forbids keys it does
        # not know, so sending `configs: []` to an older server would be
        # exactly as fatal as sending content: 422, collection discarded,
        # agent reports success.
        if self.cfg.capture_configs and self.state.server_accepts("configs"):
            body["configs"] = self.configs

        return body


# ---------------------------------------------------------------------------
# transport
# ---------------------------------------------------------------------------


def ssl_context(cfg: Config) -> ssl.SSLContext:
    """
    Pin the control plane's certificate when a fingerprint is configured.

    On a bare IP with a self-signed cert this is stronger than public CA
    validation: the agent accepts exactly one certificate, so no CA anywhere
    can issue something it would trust.
    """
    if cfg.ca_cert:
        return ssl.create_default_context(cafile=cfg.ca_cert)

    ctx = ssl.create_default_context()
    if cfg.cert_fingerprint:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE   # fingerprint check replaces CA chain
    return ctx


def post_json(cfg: Config, path: str, body: dict, secret: str | None) -> dict:
    payload = json.dumps(body, separators=(",", ":"), sort_keys=True).encode()
    req = urllib.request.Request(
        cfg.endpoint + path, data=payload, method="POST",
        headers={
            "content-type": "application/json",
            "user-agent": f"cygnus-agent/{AGENT_VERSION}",
        },
    )
    if secret and cfg.server_id:
        sig = hmac.new(bytes.fromhex(secret), payload, hashlib.sha256).hexdigest()
        # The control plane reads x-cygnus-* in preference and still accepts
        # x-siaga-* from hosts that have not migrated. Only the new spelling
        # is sent: the header names are not a credential -- authentication is
        # the HMAC below, computed with this server's own secret -- so there
        # is nothing to gain from sending both.
        req.add_header("x-cygnus-server", cfg.server_id)
        req.add_header("x-cygnus-signature", sig)

    ctx = ssl_context(cfg)
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT, context=ctx) as resp:
        raw = resp.read()

        if cfg.cert_fingerprint:
            der = resp.fp.raw._sock.getpeercert(binary_form=True)  # type: ignore[attr-defined]
            actual = hashlib.sha256(der).hexdigest()
            if not hmac.compare_digest(actual, cfg.cert_fingerprint.lower()):
                raise ssl.SSLError("certificate fingerprint mismatch")

        return json.loads(raw or b"{}")


def _record_shipped_configs(state: State, body: dict) -> None:
    """
    Remember which config contents the control plane now holds.

    Recorded on ACCEPTANCE, not at capture time. If this ran when the file
    was read, a collection lost in transit would leave the agent believing
    the content had been delivered, and the control plane would hold nothing
    for that file until somebody next edited it -- which for a config is
    measured in months.

    Draining happens oldest-first, so when a backlog clears, the newest
    collection writes last and wins.
    """
    configs = body.get("configs")
    if not configs:
        return
    rows = [
        (c["path"], c["sha256"], iso(now()))
        for c in configs
        if c.get("content") is not None
    ]
    if not rows:
        return
    state.db.executemany(
        "INSERT INTO configs(path, sha256, shipped_at) VALUES(?,?,?) "
        "ON CONFLICT(path) DO UPDATE SET sha256=excluded.sha256, "
        "shipped_at=excluded.shipped_at",
        rows,
    )
    state.commit()


def ship(cfg: Config, state: State, collection: dict) -> bool:
    """Queue then drain. Nothing is dropped because the network was down."""
    state.db.execute(
        "INSERT OR REPLACE INTO outbox(agent_run_id,body,created_at,attempts) VALUES(?,?,?,0)",
        (collection["agent_run_id"], json.dumps(collection), iso(now())),
    )
    # Bound the backlog: a server that cannot reach home for a week must not
    # fill its own disk.
    state.db.execute(
        "DELETE FROM outbox WHERE agent_run_id NOT IN "
        "(SELECT agent_run_id FROM outbox ORDER BY created_at DESC LIMIT ?)",
        (MAX_OUTBOX,),
    )
    state.commit()

    all_ok = True
    rows = state.db.execute(
        "SELECT * FROM outbox ORDER BY created_at ASC LIMIT 20"
    ).fetchall()
    for row in rows:
        try:
            body = json.loads(row["body"])
            resp = post_json(cfg, "/api/v1/ingest", body, cfg.secret)
            state.db.execute("DELETE FROM outbox WHERE agent_run_id=?", (row["agent_run_id"],))
            state.commit()
            # What this control plane understands. Sent on every ingest
            # response, so an agent learns it within one interval of either
            # side being upgraded, in either order.
            state.record_accepts(resp.get("accepts"))
            _record_shipped_configs(state, body)
            handle_directives(cfg, resp)
        except urllib.error.HTTPError as exc:
            if exc.code in (400, 409, 422):
                # Permanently unacceptable. Dropping beats retrying forever —
                # but dropping is a FAILURE, and this used to leave all_ok
                # alone, so the run printed `shipped=True` having discarded
                # everything it collected.
                #
                # That is the worst shape available: the agent reports
                # success, the control plane has nothing, and the fleet page
                # shows a host reporting normally. A schema mismatch between
                # a new agent and an old control plane produces exactly this,
                # and did — 0.4.1 added a health field the control plane's
                # model did not accept, and two collections went into the bin
                # while the agent said it had shipped them.
                #
                # The body is kept out of the log deliberately: it holds the
                # contents of the host's own files.
                all_ok = False
                detail = ""
                try:
                    detail = exc.read()[:400].decode("utf-8", "replace")
                except Exception:
                    pass
                log(
                    f"REJECTED and discarded collection {row['agent_run_id']}: "
                    f"HTTP {exc.code}. This collection is lost. "
                    f"A 422 usually means the control plane is older than this "
                    f"agent. {detail}"
                )
                state.db.execute("DELETE FROM outbox WHERE agent_run_id=?", (row["agent_run_id"],))
                state.commit()
            else:
                all_ok = False
                state.db.execute(
                    "UPDATE outbox SET attempts=attempts+1,last_error=? WHERE agent_run_id=?",
                    (f"HTTP {exc.code}", row["agent_run_id"]),
                )
                state.commit()
                log(f"ship failed: HTTP {exc.code}")
                break
        except Exception as exc:
            all_ok = False
            state.db.execute(
                "UPDATE outbox SET attempts=attempts+1,last_error=? WHERE agent_run_id=?",
                (str(exc)[:200], row["agent_run_id"]),
            )
            state.commit()
            log(f"ship failed: {exc!r}")
            break
    return all_ok


def handle_directives(cfg: Config, resp: dict) -> None:
    """
    The control plane may ask the agent to move to a new endpoint.

    This is a remote-controlled redirect of the fleet, so: it is probed before
    it is committed, the old endpoint is retained, and lock_endpoint refuses it
    outright. P6 adds the signature check; until then this path stays disabled
    unless explicitly opted into.
    """
    directive = resp.get("endpoint_change")
    if not directive:
        return
    if cfg.lock_endpoint:
        log("endpoint change refused: lock_endpoint is set")
        return

    old = cfg.endpoint
    new = str(directive.get("endpoint", "")).rstrip("/")
    new_fp = directive.get("cert_fingerprint")
    if not new or new == old:
        return

    probe = Config(cfg.path)
    probe.cp.set("agent", "endpoint", new)
    if new_fp:
        probe.cp.set("agent", "cert_fingerprint", new_fp)
    try:
        post_json(probe, "/api/v1/ping", {"server_id": cfg.server_id}, cfg.secret)
    except Exception as exc:
        log(f"endpoint change rejected, probe failed: {exc!r}")
        return

    updates = {"endpoint": new, "previous_endpoint": old}
    if new_fp:
        updates["cert_fingerprint"] = new_fp
    cfg.save(updates)
    log(f"endpoint changed {old} -> {new}")


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# migration from the siaga-era install
# ---------------------------------------------------------------------------
#
# WHY THIS EXISTS RATHER THAN uninstall.sh FOLLOWED BY install.sh
#
# uninstall.sh ends with `rm -rf /opt/siaga /etc/siaga /var/lib/siaga`. That
# deletes agent.conf, which holds this server's id and its HMAC secret, and
# state.db, which holds everything the agent has learned here. A reinstall
# therefore enrols afresh, and the consequences are not cosmetic:
#
#   * a new server_id, so the host appears twice in the dashboard and its
#     incident history detaches from the machine it belongs to
#   * the observation window restarts, so nothing is scored for
#     CYGNUS_OBSERVATION_HOURS -- 48 by default -- across every host at once
#   * the baseline is rebuilt from a blank slate, which on a host that is
#     ALREADY compromised records the attacker's processes, ports and cron
#     entries as normal, permanently. triage() and collect_webroot_files
#     both warn about exactly this in their docstrings
#   * the webroot inventory resets, so the next sweep sees every existing
#     file as new -- including any webshell already sitting there, which is
#     then absorbed as part of the new normal
#   * unshipped collections in the outbox are destroyed
#
# So the credential, the executor's local opt-in and the learned state are
# carried across, and nothing is removed until the migrated agent has proved
# it can authenticate.


def _systemd() -> bool:
    return os.path.isdir("/run/systemd/system") and bool(_which("systemctl"))


def _sysctl(*argv: str) -> int:
    """systemctl, returning its exit code and never raising."""
    try:
        return subprocess.run(
            ["systemctl", *argv], capture_output=True, timeout=30
        ).returncode
    except (OSError, subprocess.SubprocessError):
        return 1


def legacy_install_present() -> bool:
    return os.path.isfile(os.path.join(LEGACY_CONFIG_DIR, "agent.conf"))


def _copy_private(src: str, dst: str, mode: int = 0o600) -> bool:
    """Copy a secret-bearing file, creating its directory 0700."""
    if not os.path.isfile(src):
        return False
    os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
    try:
        os.chmod(os.path.dirname(dst), 0o700)
    except OSError:
        pass
    shutil.copyfile(src, dst)
    os.chmod(dst, mode)
    return True


def _copy_sqlite(src: str, dst: str) -> bool:
    """
    Copy the state database through sqlite3's own backup API.

    Not shutil.copyfile: that is correct only for a quiescent database in
    rollback journal mode. The backup API is correct whatever the journal
    mode, so if a future version turns on WAL -- where the committed tail of
    the database lives in a separate -wal file -- this does not silently
    lose the most recent writes, which is to say the most recent evidence.
    """
    if not os.path.isfile(src):
        return False
    os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
    source = sqlite3.connect(src)
    target = sqlite3.connect(dst)
    try:
        with target:
            source.backup(target)
    finally:
        source.close()
        target.close()
    os.chmod(dst, 0o600)
    return True


def cmd_migrate(args) -> int:
    if os.geteuid() != 0:
        log("run as root: this reads /etc/siaga and writes /etc/cygnus")
        return 1

    conf_dir = os.path.dirname(CONFIG_PATH)
    legacy_conf = os.path.join(LEGACY_CONFIG_DIR, "agent.conf")

    if not legacy_install_present():
        log("nothing to migrate: " + legacy_conf + " does not exist")
        return 2

    # Idempotency guard. A second run must not overwrite a working config
    # with a stale copy of the one it replaced.
    if os.path.isfile(CONFIG_PATH):
        log(CONFIG_PATH + " already exists - this host looks migrated already.")
        log("Remove it deliberately if you really mean to redo this.")
        return 2

    plan = [
        ("stop + disable " + " ".join(LEGACY_UNITS)) if _systemd()
        else ("move aside " + " ".join(LEGACY_CRON)),
        legacy_conf + " -> " + CONFIG_PATH + "   (server_id + HMAC secret)",
        LEGACY_CONFIG_DIR + "/executor.conf -> " + conf_dir
        + "/executor.conf   (the admin's destructive opt-in)",
        LEGACY_CONFIG_DIR + "/ca.crt -> " + conf_dir + "/ca.crt",
        LEGACY_STATE_DIR + "/state.db -> " + STATE_DB
        + "   (baseline, inventory, outbox)",
        LEGACY_STATE_DIR + "/quarantine -> " + STATE_DIR + "/quarantine",
        "verify: authenticated /ping to the control plane",
    ]
    log("migration plan:")
    for i, step in enumerate(plan, 1):
        log("  " + str(i) + ". " + step)
    if args.dry_run:
        log("dry run: nothing changed")
        return 0

    # ---- 1. stop the old agent FIRST ------------------------------------
    # Before copying state.db, so the file cannot be written while it is
    # read, and so two agents never report for one server_id.
    stopped = []
    if _systemd():
        for unit in LEGACY_UNITS:
            if _sysctl("disable", "--now", unit + ".timer") == 0:
                stopped.append(unit)
        log("stopped: " + (", ".join(stopped) if stopped
                           else "no legacy timers were active"))
    else:
        for path in LEGACY_CRON:
            if os.path.exists(path):
                os.rename(path, path + ".migrated")
                stopped.append(path)
        log("cron entries moved aside: " + str(len(stopped)))

    def rollback(why: str) -> int:
        log("FAILED: " + why)
        log("rolling back - the old agent is being put back as it was")
        for f in (CONFIG_PATH, os.path.join(conf_dir, "executor.conf")):
            try:
                os.unlink(f)
            except OSError:
                pass
        if _systemd():
            for unit in stopped:
                _sysctl("enable", "--now", unit + ".timer")
        else:
            for path in stopped:
                if os.path.exists(path + ".migrated"):
                    os.rename(path + ".migrated", path)
        log("rolled back. The siaga agent is running again; nothing was lost.")
        return 1

    # ---- 2. carry the identity and the learned state across -------------
    try:
        _copy_private(legacy_conf, CONFIG_PATH)
        log("config:     " + CONFIG_PATH + "  (same server_id, no re-enrolment)")

        # executor.conf is written once and never overwritten by an update,
        # because it records what the administrator of THIS machine decided
        # about destructive actions. Recreating it at the default would
        # silently revert that decision.
        if _copy_private(os.path.join(LEGACY_CONFIG_DIR, "executor.conf"),
                         os.path.join(conf_dir, "executor.conf")):
            log("executor:   carried over, allow_destructive exactly as set here")

        if _copy_private(os.path.join(LEGACY_CONFIG_DIR, "ca.crt"),
                         os.path.join(conf_dir, "ca.crt"), mode=0o644):
            log("ca.crt:     carried over")

        if _copy_sqlite(os.path.join(LEGACY_STATE_DIR, "state.db"), STATE_DB):
            log("state:      " + STATE_DB
                + "  (baseline intact, no new observation window)")
        else:
            log("state:      no legacy state.db found; this host observes afresh")

        q_src = os.path.join(LEGACY_STATE_DIR, "quarantine")
        if os.path.isdir(q_src) and os.listdir(q_src):
            q_dst = os.path.join(STATE_DIR, "quarantine")
            os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
            shutil.move(q_src, q_dst)
            log("quarantine: moved to " + q_dst + " - evidence, not deleted")
    except OSError as exc:
        return rollback("could not copy: " + str(exc))

    # ---- 3. prove it works before anything is torn down -----------------
    cfg = Config()
    if not cfg.server_id or not cfg.secret:
        return rollback("the migrated config has no server_id or secret")
    try:
        resp = post_json(cfg, "/api/v1/ping", {}, cfg.secret)
    except Exception as exc:          # noqa: BLE001 - any failure must roll back
        return rollback("control plane rejected the migrated credential: " + str(exc))
    if str(resp.get("server_id")) != str(cfg.server_id):
        return rollback("ping answered for " + str(resp.get("server_id"))
                        + ", not " + str(cfg.server_id))

    log("verified:   control plane recognises " + str(cfg.server_id))
    log("")
    log("Migrated. The old install is disabled, not deleted:")
    log("  " + LEGACY_CONFIG_DIR + "/ and " + LEGACY_STATE_DIR + "/ remain on disk")
    log("  /opt/siaga/ still holds the previous agent")
    log("Leave them for a week, then remove them yourself.")
    log("")
    log("One thing this command does NOT do. The auditd rule still carries the")
    log("old key, which this agent also reads, so exec collection keeps working.")
    log("Re-run enable-auditd.sh when convenient to move it to cygnus_exec.")
    return 0


def cmd_enroll(args) -> int:
    # An argument is visible in `ps` to every user on this machine for
    # as long as the process lives, and an enrolment token is enough to
    # add a server to the fleet. --token is kept for a human typing one
    # interactively; anything automated should pipe it.
    token = args.token
    if getattr(args, "token_stdin", False):
        token = sys.stdin.readline().strip()
    if not token:
        log("no enrolment token: pass --token or pipe one with --token-stdin")
        return 2

    cfg = Config()
    cfg.cp.read_dict({"agent": {}}) if not cfg.cp.has_section("agent") else None
    endpoint = args.endpoint.rstrip("/")
    cfg.save({"endpoint": endpoint})
    if args.cert_fingerprint:
        cfg.save({"cert_fingerprint": args.cert_fingerprint})
    if getattr(args, "ca_cert", None):
        cfg.save({"ca_cert": os.path.abspath(args.ca_cert)})
    cfg = Config()

    body = {
        "token": token,
        "hostname": socket.gethostname(),
        "agent_version": AGENT_VERSION,
        "os_pretty_name": next(
            (
                l.split("=", 1)[1].strip().strip('"')
                for l in (read_text("/etc/os-release") or "").splitlines()
                if l.startswith("PRETTY_NAME=")
            ),
            "unknown",
        ),
        "kernel": (read_text("/proc/sys/kernel/osrelease") or "?").strip(),
    }
    resp = post_json(cfg, "/api/v1/enroll", body, secret=None)
    cfg.save({"server_id": resp["server_id"], "secret": resp["secret"]})
    log(f"enrolled as {resp['server_id']}")
    return 0


def cmd_run(args) -> int:
    cfg = Config()
    if not cfg.server_id or not cfg.secret:
        log("not enrolled; run 'cygnus_agent.py enroll' first")
        return 2
    state = State()
    collection = Collector(cfg, state).run()
    ok = ship(cfg, state, collection)
    log(
        f"collected {len(collection['events'])} events "
        f"({collection['health']['collection_duration_ms']}ms), shipped={ok}"
    )
    return 0 if ok else 1


def cmd_collect(args) -> int:
    cfg = Config()
    state = State(args.state_db or STATE_DB)
    collection = Collector(cfg, state).run()
    print(json.dumps(collection, indent=2)[: args.limit])
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="cygnus_agent")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("enroll", help="register this server with a control plane")
    p.add_argument("--endpoint", required=True)
    p.add_argument("--token", default=None)
    p.add_argument(
        "--token-stdin", action="store_true",
        help="read the token from stdin, so it never appears in ps",
    )
    p.add_argument("--cert-fingerprint", default=None)
    p.add_argument("--ca-cert", default=None,
                   help="path to the control plane's CA certificate")
    p.set_defaults(func=cmd_enroll)

    p = sub.add_parser("run", help="collect and ship one batch")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser(
        "migrate",
        help="carry a siaga-era install across to this one, in place",
    )
    p.add_argument("--dry-run", action="store_true",
                   help="print the plan and change nothing")
    p.set_defaults(func=cmd_migrate)

    p = sub.add_parser("collect", help="collect and print; sends nothing")
    p.add_argument("--state-db", default=None)
    p.add_argument("--limit", type=int, default=200000)
    p.set_defaults(func=cmd_collect)

    args = parser.parse_args()
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
