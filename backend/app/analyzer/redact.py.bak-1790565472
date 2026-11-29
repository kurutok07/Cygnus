"""
Redaction, applied before any data reaches a model provider.

Design constraint 4.7. The telemetry contains hostnames, hosting account names,
client domains and absolute paths belonging to other people's businesses. A
university's site names should not end up in a third party's logs because you
wanted a second opinion on a process.

The hard part is redacting without destroying the signal. The model needs to
know a binary sits under wp-content; it does not need to know whose site that
is. So structure is preserved and identity is replaced:

    /home/kabaruntan/domains/kabar.untan.ac.id/public_html/wp-includes/x64_nc
    /home/ACCT_a3f1/domains/SITE_7c20/public_html/wp-includes/x64_nc

Directory names that carry meaning (public_html, wp-includes, tmp) survive.
Account and domain names do not.

The mapping is stored with the analysis so the dashboard can expand it back for
you locally. It never leaves this machine.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field

# Path segments that carry detection meaning and must survive redaction.
MEANINGFUL_SEGMENTS = {
    "home", "var", "www", "tmp", "etc", "usr", "bin", "sbin", "opt", "srv",
    "dev", "shm", "run", "root", "public_html", "html", "htdocs", "web",
    "wp-content", "wp-includes", "wp-admin", "themes", "plugins", "mu-plugins",
    "uploads", "cache", "logs", "log", "cgi-bin", "domains", "spool", "cron",
    "lib", "local", "share", "proc", "mnt", "media", "assets", "fonts", "images",
    "js", "css", "vendor", "node_modules", "static", "data", "conf", "config",
    "ssh", "systemd", "system", "init.d", "cron.d", "cron.daily",
}

# Filenames that are themselves the finding.
MEANINGFUL_FILES = {
    "index.php", "wp-config.php", ".htaccess", "functions.php", "passwd",
    "shadow", "authorized_keys", "sshd_config", "crontab", "php.ini",
}

# Roots under which no customer identity lives, and every directory name is
# part of how the operating system is laid out.
#
# THE BUG THIS FIXES
#
# MEANINGFUL_SEGMENTS above is an allowlist, and an allowlist of directory
# names cannot be completed. It has "systemd" and "lib" but not "libexec",
# "polkit-1" or "dbus-1", so a stock Ubuntu host produced these:
#
#     /usr/libexec/packagekitd     ->  /usr/DIR_feb1/packagekitd
#     /usr/lib/polkit-1/polkitd    ->  /usr/lib/DIR_4d24/polkitd
#
# and the model, reasoning correctly from what it could see, concluded that
# the binary "sits in /usr/DIR_feb1/, which is not a normal system location"
# and called it "a classic pattern for a trojanised or dropped daemon".
#
# The redactor had turned "exactly where this belongs" into "somewhere
# unnameable", and an anonymous path IS suspicious — so the analysis layer
# was handed manufactured evidence and produced articulate, specific,
# entirely fictional malice about correctly installed software.
#
# Privacy is not what forced that trade. Customer identity does not appear
# under /usr or /lib; it appears under /home, /var/www, /srv and /opt. So
# the default inverts below these roots: keep the segment, and redact only
# what still looks like identity — a domain, or a name under home/domains.
SYSTEM_ROOTS = (
    "/usr/", "/etc/", "/lib/", "/lib64/", "/bin/", "/sbin/", "/boot/",
    "/proc/", "/sys/", "/dev/", "/run/", "/snap/",
    "/var/lib/", "/var/log/", "/var/cache/", "/var/spool/",
)


def in_system_root(path: str) -> bool:
    return any(path.startswith(r) for r in SYSTEM_ROOTS)


# Suffixes that make a dotted name a file rather than a host.
#
# `_DOMAIN` matches "shell.php" as readily as "kabar.untan.ac.id", and the
# domain branch was tested before the keep-the-filename branch — so every
# PHP filename in the estate reached the model as SITE_9582. Ten webshells
# were analysed by a model that was never shown one of their names.
_FILE_SUFFIXES = frozenset("""
php php3 php4 php5 php7 phtml phar html htm js mjs css json xml yml yaml
sh bash zsh py pyc pl rb lua go rs c cc cpp h hpp java jar class
so ko a o bin exe dll elf out
txt log conf cfg ini cnf toml env lock pid sock service socket timer
tar gz tgz bz2 xz zip rar 7z deb rpm img iso
png jpg jpeg gif svg ico webp woff woff2 ttf eot pdf
sql db sqlite bak old orig swp tmp dist sample example md rst
""".split())

_DOMAIN = re.compile(r"\b([a-z0-9][a-z0-9-]*\.)+[a-z]{2,}\b", re.I)


# Directories whose children are site names rather than file names.
_SITE_PARENTS = frozenset({
    "domains", "www", "vhosts", "sites", "sites-enabled", "sites-available",
    "htdocs", "webroot", "web",
})


def looks_like_domain(seg: str) -> bool:
    """A dotted segment that is a hostname and not a filename."""
    if not _DOMAIN.fullmatch(seg):
        return False
    return seg.rsplit(".", 1)[-1].lower() not in _FILE_SUFFIXES
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Long opaque strings: keys, tokens, wallet addresses, hashes in arguments.
# No "/" in the class: with it, this matched whole paths and collapsed
# /home/x/public_html/wp-includes/x64_nc into a single opaque token, deleting
# exactly the directory structure the model needs.
_SECRETISH = re.compile(r"\b[A-Za-z0-9+=_-]{32,}\b")


@dataclass
class Redactor:
    """
    Stable within one analysis, so the model can see that two paths belong to
    the same account. Randomised across analyses, so nothing correlates between
    them at the provider.
    """

    salt: str
    enabled: bool = True
    _map: dict[str, str] = field(default_factory=dict)

    def _token(self, kind: str, value: str) -> str:
        if not self.enabled:
            return value
        if value in self._map:
            return self._map[value]
        digest = hashlib.sha256(f"{self.salt}:{value}".encode()).hexdigest()[:4]
        token = f"{kind}_{digest}"
        self._map[value] = token
        return token

    @property
    def mapping(self) -> dict[str, str]:
        """token -> original. Stored locally; never sent anywhere."""
        return {v: k for k, v in self._map.items()}

    # -- individual values ------------------------------------------------

    def hostname(self, value: str | None) -> str | None:
        return self._token("HOST", value) if value else value

    def username(self, value: str | None) -> str | None:
        if not value:
            return value
        # System accounts are not identifying and are meaningful to keep.
        if value in {
            "root", "nobody", "daemon", "bin", "sys", "www-data", "apache",
            "nginx", "mysql", "postgres", "systemd-network", "systemd-resolve",
            "sshd", "chrony", "named", "mail", "ftp",
        }:
            return value
        return self._token("ACCT", value)

    def path(self, value: str | None) -> str | None:
        if not value:
            return value
        parts = value.split("/")
        system = in_system_root(value)
        out = []
        for i, seg in enumerate(parts):
            if not seg:
                out.append(seg)
                continue
            low = seg.lower()
            # `.ssh` did not match "ssh" in the allowlist, so the single most
            # load-bearing directory name in the product — the one the whole
            # executable_in_ssh_dir rule is about — was reaching the model as
            # DIR_d36e. Leading dots are stripped for the lookup only.
            bare = low.lstrip(".")
            if low in MEANINGFUL_SEGMENTS or low in MEANINGFUL_FILES:
                out.append(seg)
            elif bare in MEANINGFUL_SEGMENTS or bare in MEANINGFUL_FILES:
                out.append(seg)
            elif set(seg) == {"."}:
                # "..." and friends: not a name, a hiding place. Pure signal,
                # no identity, and two of the ten webshells were found in one.
                out.append(seg)
            elif i == len(parts) - 1 and not (
                i >= 1 and parts[i - 1].lower() in _SITE_PARENTS
            ):
                # The final component is the thing being judged — the binary
                # or file the whole finding is about — so it is kept, and
                # kept ahead of the domain test rather than after it. A file
                # extension list can never be complete ("crashed.dump" was
                # not on it), and every name that slips through the gap
                # reaches the model as SITE_8d51.
                #
                # The exception is a final segment sitting directly under a
                # directory that holds sites, where a domain-shaped name is a
                # site and not a file.
                out.append(seg)
            elif "." in seg and looks_like_domain(seg):
                # Checked before the system-root rule, deliberately: a site
                # name can appear under /etc/nginx/sites-enabled/ and is
                # still a site name there.
                out.append(self._token("SITE", seg))
            elif i >= 1 and parts[i - 1].lower() in ("home", "domains"):
                # Likewise before it. /var/lib/php/sessions is a system path;
                # nothing under an account name is.
                out.append(self._token("ACCT", seg))
            elif system:
                # Under a system root, having ruled out the two identity
                # shapes above, the segment is operating-system layout.
                # Keeping it is what lets the model tell /usr/libexec from
                # /tmp — which is the entire question it is being asked.
                out.append(seg)
            elif i == len(parts) - 1:
                # Final component is the binary or file name: the thing being
                # judged. Kept, because "x64_nc" is the whole point.
                out.append(seg)
            elif seg.startswith("."):
                # The name is identity; being hidden is not. Keep the dot so
                # "a binary in a dot-directory" survives redaction even when
                # the directory's name cannot.
                out.append("." + self._token("DIR", seg))
            else:
                out.append(self._token("DIR", seg))
        return "/".join(out)

    def ip(self, value: str | None) -> str | None:
        if not value:
            return value
        try:
            addr = ipaddress.ip_address(value)
        except ValueError:
            return self._token("IP", value)
        # Whether a source is internal or external changes the reading, so the
        # distinction survives while the address does not.
        kind = "PRIVATEIP" if addr.is_private or addr.is_loopback else "IP"
        return self._token(kind, value)

    def text(self, value: str | None) -> str | None:
        """Free text: command lines, cron bodies. Attacker-authored."""
        if not value:
            return value
        s = _EMAIL.sub(lambda m: self._token("EMAIL", m.group(0)), value)
        s = _IPV4.sub(lambda m: self.ip(m.group(0)) or m.group(0), s)
        # Paths FIRST. They contain domains and long segments that the later
        # patterns would otherwise consume whole, taking the structure with them.
        # Paths FIRST, and then held out of reach of the later passes.
        #
        # Redacting a path is a decision that depends on position — which
        # segment is last, what the parent directory is — and path() makes
        # those decisions correctly. The later patterns see only a flat
        # string, so they re-examine the finished result and overrule it:
        # path() keeps "crashed.dump" as the filename it is, and then the
        # bare domain sweep, which cannot tell a filename from a hostname,
        # replaces it with SITE_8d51. So each path is set aside as it is
        # redacted and put back at the end.
        held: list[str] = []

        def _hold(m: re.Match) -> str:
            held.append(self.path(m.group(0)) or m.group(0))
            return f"\x00{len(held) - 1}\x00"

        s = re.sub(r"(/[\w.\-@+]+){2,}", _hold, s)
        s = _DOMAIN.sub(
            lambda m: self._token("SITE", m.group(0))
            if looks_like_domain(m.group(0)) else m.group(0),
            s,
        )
        # Wallet addresses and API keys in a miner's arguments: sensitive, and
        # useless to the model.
        s = _SECRETISH.sub(lambda m: self._token("OPAQUE", m.group(0)), s)
        return re.sub(r"\x00(\d+)\x00", lambda m: held[int(m.group(1))], s)

    # -- whole payloads ----------------------------------------------------

    PATH_KEYS = {"exe_path", "cwd", "path", "file_path", "target"}
    TEXT_KEYS = {"cmdline", "content", "content_before", "content_after", "detail",
                 "summary", "schedule"}
    USER_KEYS = {"username", "owner", "user"}
    IP_KEYS = {"source_ip", "local_address"}

    def payload(self, data: dict) -> dict:
        out: dict = {}
        for k, v in data.items():
            if v is None or isinstance(v, (bool, int, float)):
                out[k] = v
            elif k in self.PATH_KEYS and isinstance(v, str):
                out[k] = self.path(v)
            elif k in self.USER_KEYS and isinstance(v, str):
                out[k] = self.username(v)
            elif k in self.IP_KEYS and isinstance(v, str):
                out[k] = self.ip(v)
            elif k in self.TEXT_KEYS and isinstance(v, str):
                out[k] = self.text(v)
            elif k in ("hostname", "host"):
                out[k] = self.hostname(v)
            elif isinstance(v, str):
                out[k] = self.text(v)
            elif isinstance(v, dict):
                out[k] = self.payload(v)
            elif isinstance(v, list):
                out[k] = [self.payload(x) if isinstance(x, dict) else self.text(str(x))
                          for x in v[:20]]
            else:
                out[k] = v
        return out


    # -- interface used by prompt.py and engine.py -------------------------

    @property
    def map(self) -> dict[str, str]:
        return dict(self._map)

    def account(self, value: str | None) -> str:
        return self.username(value) or "unknown"

    def value(self, v):
        """Redact any JSON-ish value, dispatching by type."""
        if isinstance(v, str):
            return self.text(v)
        if isinstance(v, dict):
            return self.payload(v)
        if isinstance(v, list):
            return [self.value(x) for x in v]
        return v


def expand(text: str, mapping: dict[str, str]) -> str:
    """Put the real values back, for display on your own dashboard."""
    for token, original in sorted(mapping.items(), key=lambda kv: -len(kv[0])):
        text = text.replace(token, original)
    return text
