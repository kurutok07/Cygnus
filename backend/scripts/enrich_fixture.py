#!/usr/bin/env python3
"""
Derive a package-ownership fixture from a recorded snapshot.

WHY THIS EXISTS
---------------
The recorded snapshot from the compromised host predates agent 0.2.0, so no
event in it carries pkg_managed. That makes it useless for testing the
package-ownership rules: they are inert on missing data by design, so the
snapshot proves only that they do not regress, never that they work.

This script replays the real snapshot and answers, for each real binary on it,
the question the 0.2.0 agent would have asked the package manager. The answers
are not invented — they follow how these packages are actually installed on
the reference AlmaLinux/DirectAdmin host:

  * /usr/bin, /usr/sbin, /bin, /sbin, /usr/libexec, /usr/lib/systemd
        distribution RPMs. Owned.
  * /opt/alt/**
        CloudLinux alt-python and friends ship as RPMs. Owned.
  * /usr/local/**
        DirectAdmin, OpenLiteSpeed and every cPanel/DA PHP build install
        outside rpm entirely. NOT owned — and there are over a hundred of
        them in the snapshot, which is what makes this a false-positive test
        rather than a demonstration.
  * /home/**, /tmp/**
        not owned.

Four synthetic processes are then appended: two impostors that must be caught,
and two controls that must not open an incident on their own.

    python3 scripts/enrich_fixture.py ../local-fixtures/compromised-snapshot.json \
        -o ../local-fixtures/compromised-snapshot-pkg.json
"""
from __future__ import annotations

import argparse
import hashlib
import json

PACKAGED_PREFIXES = (
    "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/",
    "/usr/libexec/", "/usr/lib/systemd/", "/usr/lib64/", "/opt/alt/",
)
UNPACKAGED_PREFIXES = ("/usr/local/", "/home/", "/tmp/", "/var/tmp/", "/dev/shm/")

# Plausible owning package, for the report text. Cosmetic only.
PACKAGE_GUESS = {
    "crond": "cronie", "sshd-session": "openssh-server", "sshd": "openssh-server",
    "systemd": "systemd", "systemd-userwork": "systemd", "bash": "bash",
    "sudo": "sudo", "sleep": "coreutils", "python3.12": "python3",
    "python3.11": "alt-python311", "imunify360-webshield": "imunify360-webshield",
}


def ownership(exe_path: str | None, deleted: bool) -> tuple[bool | None, str | None]:
    # The agent never asks about a binary it cannot see on disk, so a deleted
    # or unknown exe stays three-valued-unknown. exe_deleted already covers it.
    if not exe_path or deleted:
        return None, None
    for prefix in PACKAGED_PREFIXES:
        if exe_path.startswith(prefix):
            return True, PACKAGE_GUESS.get(exe_path.rsplit("/", 1)[-1], "base-system")
    for prefix in UNPACKAGED_PREFIXES:
        if exe_path.startswith(prefix):
            return False, None
    return None, None


def synthetic(events: list[dict]) -> list[dict]:
    """Impostors that must fire, and controls that must not."""
    base = dict(events[0]) if events else {}
    when = base.get("observed_at") or "2026-09-15T06:00:00+00:00"

    def proc(**data) -> dict:
        payload = {
            "event_type": "process_started",
            "ppid": 1, "cwd": "/", "rss_kb": 8000, "vsz_kb": 120000,
            "started_at": when, "exe_sha256": None, "exe_size": None,
            "exe_deleted": False, "identical_siblings": 1,
            "under_webroot": False, "cwd_under_webroot": False,
            "pkg_managed": False, "pkg_name": None, "name_collision": False,
            **data,
        }
        key = f"{payload['event_type']}|{payload['comm']}|{payload['pid']}"
        return {
            "observed_at": when,
            "subject": payload["comm"],
            "dedupe_key": hashlib.sha256(key.encode()).hexdigest(),
            "data": payload,
        }

    return [
        # 1. THE MISS THIS CLOSES. A real system-daemon name, a plausible
        #    directory, binary present on disk, running as root, nothing
        #    unusual about its shape. Before 0.2.0 this scored exactly zero.
        proc(pid=900001, uid=0, username="root", comm="syslogd",
             cmdline="/usr/local/sbin/syslogd -n",
             exe_path="/usr/local/sbin/syslogd"),

        # 2. The same technique, worse hidden: wrong directory for a daemon,
        #    and the real packaged crond is installed at the same time.
        proc(pid=900002, uid=0, username="root", comm="crond",
             cmdline="/home/kabaruntan/.cache/crond",
             exe_path="/home/kabaruntan/.cache/crond", name_collision=True),

        # 3. CONTROL. A source-built Redis in /usr/local, unpackaged, entirely
        #    legitimate and extremely common. Must produce no finding at all.
        proc(pid=900003, uid=996, username="redis", comm="redis-server",
             cmdline="/usr/local/bin/redis-server 127.0.0.1:6379",
             exe_path="/usr/local/bin/redis-server"),

        # 4. CONTROL. Unpackaged AND deleted: the corroboration case. Should
        #    be caught by exe_deleted, with unpackaged adding weight — not
        #    caught by the daemon-name rule, since it wears no daemon name.
        proc(pid=900004, uid=1001, username="admin", comm="updater",
             cmdline="/usr/local/bin/updater --daemon",
             exe_path="/usr/local/bin/updater", exe_deleted=True),
    ]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("snapshot")
    ap.add_argument("-o", "--out", required=True)
    args = ap.parse_args()

    raw = json.load(open(args.snapshot))
    enriched = unknown = 0

    for ev in raw["events"]:
        d = ev["data"]
        if d.get("event_type") != "process_started":
            continue
        owned, package = ownership(d.get("exe_path"), bool(d.get("exe_deleted")))
        d["pkg_managed"] = owned
        d["pkg_name"] = package
        d["name_collision"] = False
        if owned is None:
            unknown += 1
        else:
            enriched += 1

    raw["events"].extend(synthetic(raw["events"]))
    raw["agent_version"] = "0.2.0"
    raw.setdefault("health", {})["package_manager"] = "rpm"

    with open(args.out, "w") as fh:
        json.dump(raw, fh, indent=1)

    print(f"{enriched} processes given a package answer, {unknown} left unknown")
    print(f"4 synthetic processes appended -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
