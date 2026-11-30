"""
What changed in a config file, and whether it matters.

WHY THIS IS A SEPARATE MODULE

score_file currently gives every change to /etc/ssh/sshd_config the same 30
points, because a hash is all it has. That is wrong in both directions at
once: a package upgrade that reflows comments in four files opens four
incidents that mean nothing, and `PermitRootLogin yes` is buried among them
at the same weight.

So this reads the two texts and says which *directives* moved. It is
deliberately pure -- two strings in, a list of dicts out, no database, no
imports beyond the standard library -- because it is used from three places
that must not grow a dependency on each other: the diff endpoint, the triage
enrichment step, and the tests, which have to be able to assert on a rule
without standing up Postgres.

WHAT IT IS NOT

Not a parser. nginx and sudoers and pam.d do not share a grammar and writing
three parsers to catch four directives would be a worse trade than reading
lines. Everything here is line-oriented and keyed on the first token, which
is how all of these formats happen to be shaped, and it will miss a
directive written across a line continuation. The honest consequence is a
missed signal rather than a wrong one, and the full diff is always shown
beside the verdict so a person can see what the rules did not.
"""
from __future__ import annotations

import difflib
import re

# ---------------------------------------------------------------------------
# what counts
# ---------------------------------------------------------------------------
#
# Direction matters, and most "config change detection" ignores it.
# PasswordAuthentication going yes -> no is somebody doing the right thing.
# The same directive going no -> yes at 03:00 is the finding. A rule that
# fires on both is a rule that gets switched off.

# directive -> (bad value, weight, what it means)
_SSHD_DANGEROUS = {
    "permitrootlogin": ("yes", 45, "root may now log in over SSH"),
    "permitemptypasswords": ("yes", 60, "accounts with no password may log in"),
    "passwordauthentication": ("yes", 25, "passwords accepted again, not just keys"),
    "pubkeyauthentication": ("no", 20, "key authentication turned off"),
    "usepam": ("no", 25, "PAM bypassed, so account restrictions stop applying"),
    "permittunnel": ("yes", 20, "SSH may now carry a network tunnel"),
    "gatewayports": ("yes", 15, "forwarded ports exposed beyond localhost"),
    "strictmodes": ("no", 20, "ownership checks on key files turned off"),
}

# Directives where any change is worth seeing, whatever it changed to.
_SSHD_WATCHED = {
    "authorizedkeysfile": (30, "where SSH looks for authorised keys"),
    "authorizedkeyscommand": (45, "a program now decides which keys are valid"),
    "allowusers": (25, "who may log in"),
    "denyusers": (25, "who may log in"),
    "allowgroups": (25, "who may log in"),
    "subsystem": (30, "what SSH will execute for a named subsystem"),
    "forcecommand": (35, "every session now runs this instead"),
    "port": (15, "the port sshd listens on"),
    "listenaddress": (15, "the addresses sshd listens on"),
}

_SUDO_PATTERNS = (
    (re.compile(r"(?i)\bNOPASSWD\s*:"), 40,
     "sudo without a password"),
    (re.compile(r"(?i)^\s*[^#\s]+\s+ALL\s*=\s*\(\s*ALL(\s*:\s*ALL)?\s*\)\s*ALL\s*$"), 30,
     "unrestricted sudo"),
    (re.compile(r"(?i)!\s*authenticate"), 40,
     "authentication disabled for this sudo rule"),
)

_PAM_PATTERNS = (
    (re.compile(r"(?i)\bpam_permit\.so"), 55,
     "a PAM rule that accepts everything"),
    (re.compile(r"(?i)\bnullok"), 35,
     "empty passwords accepted by PAM"),
    (re.compile(r"(?i)\bpam_rootok\.so"), 25,
     "root exempted from this PAM stack"),
)

_WEB_PATTERNS = (
    (re.compile(r"(?i)^\s*autoindex\s+on\b"), 20,
     "directory listing turned on"),
    (re.compile(r"(?i)^\s*Options\s+.*\bIndexes\b"), 20,
     "directory listing turned on"),
    (re.compile(r"(?i)^\s*proxy_pass\s+"), 25,
     "traffic forwarded somewhere new"),
    (re.compile(r"(?i)^\s*(root|DocumentRoot)\s+"), 25,
     "the directory being served"),
    (re.compile(r"(?i)\b(php_admin_value|php_value)\b"), 20,
     "PHP settings overridden in the web config"),
)

# Any new command in a system crontab is worth a look; this is the one place
# where the whole line is the finding.
_CRON_LINE = re.compile(r"^\s*([-\d*/,]+\s+){5}\S")


def _strip(line: str) -> str:
    """The line without comments or surrounding space, for comparison."""
    body = line.split("#", 1)[0]
    return " ".join(body.split())


def _directive(line: str) -> tuple[str, str] | None:
    parts = _strip(line).split(None, 1)
    if not parts:
        return None
    return parts[0].lower(), (parts[1] if len(parts) > 1 else "")


def _kind_for(path: str) -> str:
    low = path.lower()
    if "sshd_config" in low:
        return "sshd"
    if "sudoers" in low:
        return "sudo"
    if "/pam.d/" in low:
        return "pam"
    if "nginx" in low or "httpd" in low or "apache" in low:
        return "web"
    if "cron" in low:
        return "cron"
    return "other"


def meaningful_lines(text: str) -> list[str]:
    """
    Lines with comments and whitespace removed, blanks dropped.

    The comparison this module makes is between these, not between the raw
    texts, which is what stops a package upgrade's reflowed comment block
    from reading as a change to anything.
    """
    out = []
    for line in text.splitlines():
        stripped = _strip(line)
        if stripped:
            out.append(stripped)
    return out


def notable_config_changes(
    before: str | None, after: str | None, path: str
) -> list[dict]:
    """
    The directives that moved, with a weight and a plain-English reason.

    `before` None means the file is newly captured -- which is not the same
    as newly created, and is the common case the first time an agent reports
    after an upgrade. Nothing is scored then: treating a first capture as
    "sudo without a password was just added" would open an incident on every
    host in the fleet at once, which is the same crying-wolf failure the
    baseline exists to prevent.
    """
    if before is None or after is None:
        return []

    kind = _kind_for(path)
    old = set(meaningful_lines(before))
    new = set(meaningful_lines(after))
    added = [l for l in meaningful_lines(after) if l not in old]
    removed = [l for l in meaningful_lines(before) if l not in new]

    if not added and not removed:
        # Comments, blank lines or whitespace only. This is the case that
        # currently scores 30 points and wastes somebody's morning.
        return []

    out: list[dict] = []

    def note(code, weight, detail, line):
        out.append({
            "code": code,
            "weight": weight,
            "detail": detail,
            "line": line[:300],
        })

    if kind == "sshd":
        before_d = dict(
            d for d in (_directive(l) for l in meaningful_lines(before)) if d
        )
        after_d = dict(
            d for d in (_directive(l) for l in meaningful_lines(after)) if d
        )
        for name, (bad, weight, why) in _SSHD_DANGEROUS.items():
            was, is_ = before_d.get(name), after_d.get(name)
            if is_ is None or was == is_:
                continue
            if is_.split()[0].lower() == bad:
                note("sshd_weakened", weight, f"{why} ({name} {was} -> {is_})",
                     f"{name} {is_}")
            else:
                # Hardening. Recorded with no weight so it shows in the
                # summary without opening anything: "somebody turned this
                # off" is useful context next week.
                note("sshd_hardened", 0, f"{name} {was} -> {is_}",
                     f"{name} {is_}")
        for name, (weight, why) in _SSHD_WATCHED.items():
            was, is_ = before_d.get(name), after_d.get(name)
            if was != is_:
                note("sshd_changed", weight, f"{why} ({name} {was} -> {is_})",
                     f"{name} {is_ or ''}")

    elif kind == "sudo":
        for line in added:
            for pattern, weight, why in _SUDO_PATTERNS:
                if pattern.search(line):
                    note("sudo_weakened", weight, why, line)
                    break

    elif kind == "pam":
        for line in added:
            for pattern, weight, why in _PAM_PATTERNS:
                if pattern.search(line):
                    note("pam_weakened", weight, why, line)
                    break

    elif kind == "web":
        for line in added:
            for pattern, weight, why in _WEB_PATTERNS:
                if pattern.search(line):
                    note("web_config_changed", weight, why, line)
                    break

    elif kind == "cron":
        for line in added:
            if _CRON_LINE.match(line):
                note("cron_added_in_config", 30,
                     "a new scheduled command", line)

    if not out:
        # Something changed and no rule recognised it. Said explicitly and
        # weighted low: a change nobody has a rule for is worth one line on
        # a timeline, not an incident, and not silence either.
        note("config_changed", 5,
             f"{len(added)} line(s) added, {len(removed)} removed", "")

    return out


def unified(before: str, after: str, path: str, context: int = 3) -> str:
    """
    A standard unified diff.

    The text on both sides came off a monitored host and a monitored host
    may be owned, so this is data for a <pre>, never markup. React escapes
    it; nothing here should ever reach dangerouslySetInnerHTML.
    """
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a{path}",
            tofile=f"b{path}",
            n=context,
        )
    )
