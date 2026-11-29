#!/usr/bin/env python3
"""
Siaga action executor.

THIS IS THE PROGRAM THAT CAN CHANGE THINGS
------------------------------------------
cygnus_agent.py observes and never modifies anything outside its own state
directory. That claim is auditable precisely because actions are not in it.
This file is the other half, kept separate so a reviewer can read the
collector and be done.

If you are reviewing this file, the questions worth asking are:

  * Is there any path from a network response to a shell? (No. There is no
    shell invocation anywhere in this file, and no action takes a command.)
  * Can the control plane make this run something not listed below? (No. The
    allow-list is in this file and is checked before dispatch.)
  * Can it run something destructive I did not agree to? (No. Destructive
    actions require allow_destructive in /etc/cygnus/executor.conf, set on
    THIS machine. A compromised control plane cannot set it.)

THE SIX CHECKS ON EVERY JOB
---------------------------
 1. HMAC signature verifies against this server's own enrolment secret
 2. the job's server_id is this server
 3. the job has not expired
 4. the nonce has not been seen before (recorded locally, forever)
 5. the action and its parameters validate against the copy below
 6. destructive actions additionally require the local opt-in

Checks 4, 5 and 6 hold even if the control plane is fully compromised, which
is the case they exist for. Everything else in this system assumes a
monitored server might be hostile; this file assumes the control plane might
be, which is the same discipline pointed the other way.

Usage:
    cygnus_executor.py run            # pull, execute, report; then exit
    cygnus_executor.py list-actions   # print the allow-list and exit
    cygnus_executor.py selftest       # verify config without contacting anyone
"""

from __future__ import annotations

import argparse
import configparser
import hashlib
import hmac
import json
import os
import pwd
import shutil
import signal
import socket
import sqlite3
import ssl
import stat
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

EXECUTOR_VERSION = "0.1.0"

# CYGNUS_* wins; SIAGA_* is still read so a host part-way through
# `cygnus_agent.py migrate` does not lose its config because a unit
# file was replaced before the environment was.
CONFIG_PATH = os.environ.get("CYGNUS_CONFIG") or os.environ.get(
    "SIAGA_CONFIG", "/etc/cygnus/agent.conf"
)
EXEC_CONFIG_PATH = os.environ.get("CYGNUS_EXEC_CONFIG") or os.environ.get(
    "SIAGA_EXEC_CONFIG", "/etc/cygnus/executor.conf"
)
STATE_DIR = os.environ.get("CYGNUS_STATE_DIR") or os.environ.get(
    "SIAGA_STATE_DIR", "/var/lib/cygnus"
)
STATE_DB = os.path.join(STATE_DIR, "executor.db")
QUARANTINE_DIR = os.path.join(STATE_DIR, "quarantine")

HTTP_TIMEOUT = 30
MAX_JOBS_PER_RUN = 10
MAX_RESULT_BYTES = 200 * 1024
MAX_OUTPUT_ITEMS = 500


# ---------------------------------------------------------------------------
# the allow-list — this file's copy, checked independently
# ---------------------------------------------------------------------------
# Deliberately duplicated from backend/app/actions/registry.py rather than
# shared. A shared definition would be fetched from the control plane, and
# then the control plane would decide what this program is willing to do,
# which is the thing this duplication exists to prevent. A test in the backend
# asserts the two stay in step.

ACTIONS = {
    "collect_process_tree": {"kind": "investigative", "params": {"pid": "int"}},
    "hash_file":            {"kind": "investigative", "params": {"path": "path"}},
    "stat_path":            {"kind": "investigative", "params": {"path": "path"}},
    "read_cron":            {"kind": "investigative", "params": {"user": "string"}},
    "list_open_files":      {"kind": "investigative", "params": {"pid": "int"}},
    "set_owner_note":       {"kind": "investigative", "params": {"text": "string"}},
    "kill_process":         {"kind": "destructive",   "params": {"pid": "int"}},
    "quarantine_file":      {"kind": "destructive",   "params": {"path": "path"}},
    "disable_cron_entry":   {"kind": "destructive",   "params": {"entry_id": "string"}},
}

# Paths that must never be quarantined. Moving any of these bricks the machine
# and would turn a containment action into an outage — which is a far more
# reliable way to lose a server than most malware.
PROTECTED_PREFIXES = (
    "/bin/", "/sbin/", "/usr/", "/lib/", "/lib64/", "/etc/", "/boot/",
    "/proc/", "/sys/", "/dev/", "/run/",
    "/var/lib/cygnus/", "/opt/cygnus/", "/etc/cygnus/",
    # The install this one replaced. `migrate` disables it but leaves
    # it on disk, holding the previous state database and any
    # quarantined files, so it stays as untouchable as the new one.
    "/var/lib/siaga/", "/opt/siaga/", "/etc/siaga/",
)

# Processes that must never be killed regardless of what anyone approved.
PROTECTED_COMMS = {
    "systemd", "init", "kthreadd", "sshd",
    "cygnus_executor.py", "cygnus_agent.py",
    # A migrated host can still have the old process briefly alive.
    "siaga_executor.py", "siaga_agent.py",
}

# Where user crontabs live. A constant so a test can point the scan at a
# temporary directory instead of the real one.
SPOOL_DIRS = ("/var/spool/cron", "/var/spool/cron/crontabs")


def log(msg: str) -> None:
    print(f"[siaga-exec] {msg}", flush=True)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def read_text(path: str) -> str | None:
    try:
        with open(path, "r", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


# ---------------------------------------------------------------------------
# validation — this file's own, not the control plane's
# ---------------------------------------------------------------------------


class Refused(Exception):
    """A job this executor will not run. Reported back, never silently dropped."""


def validate(action_id: str, params: dict) -> dict:
    spec = ACTIONS.get(action_id)
    if spec is None:
        raise Refused(f"action not in this executor's allow-list: {action_id!r}")

    expected = set(spec["params"])
    if set(params) != expected:
        raise Refused(
            f"{action_id}: expected {sorted(expected)}, got {sorted(params)}"
        )

    clean: dict = {}
    for name, kind in spec["params"].items():
        value = params[name]
        if kind == "int":
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                raise Refused(f"{name} must be a positive integer")
            clean[name] = value
        elif kind == "path":
            if not isinstance(value, str) or not value.startswith("/"):
                raise Refused(f"{name} must be an absolute path")
            if ".." in value or "\x00" in value:
                raise Refused(f"{name} contains a forbidden sequence")
            # Nothing here reaches a shell, but a path that looks like shell
            # is a path worth refusing on principle.
            if any(ch in value for ch in ";|&$`\n<>"):
                raise Refused(f"{name} contains shell metacharacters")
            clean[name] = value[:4096]
        else:
            if not isinstance(value, str):
                raise Refused(f"{name} must be a string")
            if "\x00" in value:
                raise Refused(f"{name} contains a NUL byte")
            clean[name] = value[:2000]
    return clean


# ---------------------------------------------------------------------------
# config and local state
# ---------------------------------------------------------------------------


class Config:
    def __init__(self):
        self.cp = configparser.ConfigParser()
        self.cp.read([CONFIG_PATH])
        self.exec_cp = configparser.ConfigParser()
        self.exec_cp.read([EXEC_CONFIG_PATH])

    def _get(self, cp, section, key, default=None):
        try:
            return cp.get(section, key)
        except (configparser.NoSectionError, configparser.NoOptionError):
            return default

    @property
    def endpoint(self) -> str:
        return (self._get(self.cp, "agent", "endpoint") or "").rstrip("/")

    @property
    def server_id(self) -> str | None:
        return self._get(self.cp, "agent", "server_id")

    @property
    def secret(self) -> str | None:
        return self._get(self.cp, "agent", "secret")

    @property
    def ca_cert(self) -> str | None:
        return self._get(self.cp, "agent", "ca_cert")

    @property
    def cert_fingerprint(self) -> str | None:
        return self._get(self.cp, "agent", "cert_fingerprint")

    @property
    def allow_destructive(self) -> bool:
        """
        The local opt-in, and the only gate a compromised control plane cannot
        reach. Absent means no, which is why it is read this way round.
        """
        val = self._get(self.exec_cp, "executor", "allow_destructive", "false")
        return str(val).strip().lower() in ("1", "true", "yes", "on")


SCHEMA = """
CREATE TABLE IF NOT EXISTS seen_nonces (
  nonce      TEXT PRIMARY KEY,
  job_id     TEXT,
  action_id  TEXT,
  seen_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS job_log (
  job_id     TEXT PRIMARY KEY,
  action_id  TEXT NOT NULL,
  kind       TEXT NOT NULL,
  ok         INTEGER NOT NULL,
  error      TEXT,
  ran_at     TEXT NOT NULL
);
"""


class State:
    def __init__(self, path: str = STATE_DB):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.db.commit()
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def nonce_seen(self, nonce: str) -> bool:
        return self.db.execute(
            "SELECT 1 FROM seen_nonces WHERE nonce = ?", (nonce,)
        ).fetchone() is not None

    def remember(self, nonce: str, job_id: str, action_id: str) -> None:
        # Never pruned. A nonce table that forgets is a replay window, and one
        # row per executed job is not a storage problem.
        self.db.execute(
            "INSERT OR IGNORE INTO seen_nonces(nonce, job_id, action_id, seen_at) "
            "VALUES(?,?,?,?)",
            (nonce, job_id, action_id, now_iso()),
        )
        self.db.commit()

    def record(self, job_id: str, action_id: str, kind: str, ok: bool, error) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO job_log(job_id, action_id, kind, ok, error, ran_at) "
            "VALUES(?,?,?,?,?,?)",
            (job_id, action_id, kind, 1 if ok else 0,
             str(error)[:500] if error else None, now_iso()),
        )
        self.db.commit()


# ---------------------------------------------------------------------------
# actions
# ---------------------------------------------------------------------------


def _proc_name(pid: int) -> str:
    return (read_text(f"/proc/{pid}/comm") or "").strip()


def _owner(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OSError):
        return str(uid)


def act_collect_process_tree(pid: int) -> dict:
    if not os.path.isdir(f"/proc/{pid}"):
        raise Refused(f"no such process: {pid}")

    procs = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        p = int(entry)
        stat_line = read_text(f"/proc/{p}/stat")
        if not stat_line:
            continue
        try:
            after = stat_line[stat_line.rindex(")") + 2:].split()
            comm = stat_line[stat_line.index("(") + 1: stat_line.rindex(")")]
            ppid = int(after[1])
        except (ValueError, IndexError):
            continue
        procs[p] = {
            "pid": p,
            "ppid": ppid,
            "comm": comm,
            "cmdline": (read_text(f"/proc/{p}/cmdline") or "")
            .replace("\x00", " ").strip()[:512],
        }

    # Ancestors up to init, then all descendants.
    chain, cur, hops = [], pid, 0
    while cur in procs and cur > 1 and hops < 32:
        chain.append(procs[cur])
        cur = procs[cur]["ppid"]
        hops += 1

    kids, stack = [], [pid]
    while stack and len(kids) < MAX_OUTPUT_ITEMS:
        current = stack.pop()
        for p, info in procs.items():
            if info["ppid"] == current and p != pid:
                kids.append(info)
                stack.append(p)

    return {"target": procs.get(pid), "ancestors": chain, "descendants": kids}


def act_hash_file(path: str) -> dict:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise Refused(f"cannot stat {path}: {exc.strerror}")
    if stat.S_ISDIR(st.st_mode):
        raise Refused("that is a directory")
    if st.st_size > 512 * 1024 * 1024:
        raise Refused(f"file is {st.st_size} bytes; refusing to hash it")

    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 256), b""):
            h.update(chunk)

    return {
        "path": path, "sha256": h.hexdigest(), "size": st.st_size,
        "mode": oct(stat.S_IMODE(st.st_mode)), "uid": st.st_uid,
        "owner": _owner(st.st_uid),
        "mtime": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
    }


def act_stat_path(path: str) -> dict:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise Refused(f"cannot stat {path}: {exc.strerror}")

    kind = ("directory" if stat.S_ISDIR(st.st_mode)
            else "symlink" if stat.S_ISLNK(st.st_mode)
            else "file" if stat.S_ISREG(st.st_mode) else "other")
    out = {
        "path": path, "type": kind, "size": st.st_size,
        "mode": oct(stat.S_IMODE(st.st_mode)),
        "setuid": bool(st.st_mode & stat.S_ISUID),
        "setgid": bool(st.st_mode & stat.S_ISGID),
        "uid": st.st_uid, "owner": _owner(st.st_uid), "gid": st.st_gid,
        "mtime": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
        "ctime": datetime.fromtimestamp(st.st_ctime, tz=timezone.utc).isoformat(),
    }
    if kind == "symlink":
        try:
            out["target"] = os.readlink(path)
        except OSError:
            pass
    if kind == "directory":
        try:
            names = sorted(os.listdir(path))
            out["entry_count"] = len(names)
            out["entries"] = names[:MAX_OUTPUT_ITEMS]
        except OSError as exc:
            out["listing_error"] = exc.strerror
    return out


def act_read_cron(user: str) -> dict:
    if not user or "/" in user or "\x00" in user or len(user) > 64:
        raise Refused("that is not a plausible username")

    found = []
    for spool in ("/var/spool/cron", "/var/spool/cron/crontabs"):
        candidate = os.path.join(spool, user)
        # The username is validated above and joined, never interpolated.
        if os.path.isfile(candidate):
            content = read_text(candidate)
            if content is not None:
                found.append({"path": candidate, "lines": content.splitlines()[:400]})
    if not found:
        return {"user": user, "crontabs": [], "note": "no crontab for that user"}
    return {"user": user, "crontabs": found}


def act_list_open_files(pid: int) -> dict:
    fd_dir = f"/proc/{pid}/fd"
    if not os.path.isdir(fd_dir):
        raise Refused(f"no such process: {pid}")

    files, sockets = [], []
    try:
        entries = sorted(os.listdir(fd_dir), key=lambda x: int(x) if x.isdigit() else 0)
    except OSError as exc:
        raise Refused(f"cannot read {fd_dir}: {exc.strerror}")

    for fd in entries[:MAX_OUTPUT_ITEMS]:
        try:
            target = os.readlink(os.path.join(fd_dir, fd))
        except OSError:
            continue
        (sockets if target.startswith(("socket:", "pipe:", "anon_inode:")) else files
         ).append({"fd": fd, "target": target[:512]})

    return {"pid": pid, "comm": _proc_name(pid), "files": files, "sockets": sockets}


def act_set_owner_note(text: str) -> dict:
    """
    The only investigative action that writes, and it writes one file inside
    the executor's own directory: the note a server's owner reads to find out
    what this software is and who installed it.
    """
    target = "/opt/cygnus/OWNER-NOTE.txt"
    os.makedirs("/opt/cygnus", exist_ok=True)
    body = (
        "This server is monitored by Siaga.\n"
        f"Note last set {now_iso()}.\n\n"
        f"{text[:2000]}\n\n"
        "The collector is read-only. Actions are listed in "
        "/opt/cygnus/cygnus_executor.py and run only when a human approves them.\n"
    )
    tmp = target + ".tmp"
    with open(tmp, "w") as fh:
        fh.write(body)
    os.chmod(tmp, 0o644)
    os.replace(tmp, target)
    return {"path": target, "bytes": len(body)}


def act_kill_process(pid: int) -> dict:
    """
    SIGKILL one process, with refusals this executor applies on its own.

    The control plane approved killing a PID. It cannot know what that PID
    became between the approval and this moment, and PIDs are reused. These
    checks are here because the decision was made elsewhere and a moment ago.
    """
    if pid <= 1:
        raise Refused("refusing to signal pid 1 or lower")
    if pid == os.getpid() or pid == os.getppid():
        raise Refused("refusing to kill myself")

    comm = _proc_name(pid)
    if not comm:
        raise Refused(f"no such process: {pid}")
    if comm in PROTECTED_COMMS:
        raise Refused(f"refusing to kill a protected process: {comm}")

    cmdline = (read_text(f"/proc/{pid}/cmdline") or "").replace("\x00", " ").strip()
    exe = None
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        pass

    # Recorded before the kill: afterwards /proc is gone and this is the only
    # description of what was destroyed that will ever exist.
    before = {"pid": pid, "comm": comm, "cmdline": cmdline[:512], "exe": exe}

    os.kill(pid, signal.SIGKILL)

    time.sleep(0.4)
    still = os.path.isdir(f"/proc/{pid}") and _proc_name(pid) == comm
    return {"killed": before, "gone": not still}


def act_quarantine_file(path: str) -> dict:
    """
    Move a file somewhere it cannot execute, without destroying it.

    Not deletion. The file is evidence, and an incident where the evidence was
    thrown away is an incident nobody can explain afterwards.
    """
    real = os.path.realpath(path)
    for prefix in PROTECTED_PREFIXES:
        if real.startswith(prefix):
            raise Refused(f"refusing to quarantine a system path: {real}")
    if not os.path.isfile(real):
        raise Refused(f"not a regular file: {real}")

    try:
        st = os.lstat(real)
    except OSError as exc:
        raise Refused(f"cannot stat {real}: {exc.strerror}")

    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    os.chmod(QUARANTINE_DIR, 0o700)

    h = hashlib.sha256()
    with open(real, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 256), b""):
            h.update(chunk)
    digest = h.hexdigest()

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = os.path.join(QUARANTINE_DIR, f"{stamp}-{digest[:12]}-{os.path.basename(real)[:80]}")

    shutil.move(real, dest)
    os.chmod(dest, 0o400)          # readable by root, executable by nobody

    meta = {
        "original_path": real, "quarantined_to": dest, "sha256": digest,
        "size": st.st_size, "mode": oct(stat.S_IMODE(st.st_mode)),
        "uid": st.st_uid, "owner": _owner(st.st_uid), "gid": st.st_gid,
        "mtime": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
        "quarantined_at": now_iso(),
    }
    with open(dest + ".json", "w") as fh:
        json.dump(meta, fh, indent=2)
    os.chmod(dest + ".json", 0o400)
    return meta


def act_disable_cron_entry(entry_id: str) -> dict:
    """
    Comment out one cron line, identified by the same stable id the collector
    reports. Never deletes, and keeps a copy of the file as it was.

    The id is recomputed here from the file's own contents rather than trusted
    from the job, so a wrong id disables nothing instead of the wrong line.
    """
    if not entry_id or len(entry_id) > 64 or not entry_id.isalnum():
        raise Refused("that is not a cron entry id")

    candidates = []
    for spool in SPOOL_DIRS:
        if os.path.isdir(spool):
            for name in os.listdir(spool):
                candidates.append(("user_crontab", name, os.path.join(spool, name)))
    if os.path.isfile("/etc/crontab"):
        candidates.append(("user_crontab", "root", "/etc/crontab"))
    if os.path.isdir("/etc/cron.d"):
        for name in sorted(os.listdir("/etc/cron.d")):
            candidates.append(("cron_d", "root", os.path.join("/etc/cron.d", name)))

    for scope, owner, path in candidates:
        content = read_text(path)
        if content is None:
            continue
        lines = content.splitlines()
        for index, line in enumerate(lines):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            ident = hashlib.sha256(
                f"{scope}|{owner}|{path}|{stripped}".encode("utf-8", "replace")
            ).hexdigest()[:32]
            if ident != entry_id:
                continue

            backup = f"{path}.siaga-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.bak"
            shutil.copy2(path, backup)
            os.chmod(backup, 0o600)

            lines[index] = f"# disabled by cygnus {now_iso()}: {line}"
            tmp = path + ".siaga.tmp"
            with open(tmp, "w") as fh:
                fh.write("\n".join(lines) + "\n")
            shutil.copystat(path, tmp)
            os.replace(tmp, path)

            return {
                "entry_id": entry_id, "file": path, "line_number": index + 1,
                "backup": backup, "disabled_line": stripped[:400],
            }

    raise Refused("no cron entry with that id is present on this server")


HANDLERS = {
    "collect_process_tree": act_collect_process_tree,
    "hash_file": act_hash_file,
    "stat_path": act_stat_path,
    "read_cron": act_read_cron,
    "list_open_files": act_list_open_files,
    "set_owner_note": act_set_owner_note,
    "kill_process": act_kill_process,
    "quarantine_file": act_quarantine_file,
    "disable_cron_entry": act_disable_cron_entry,
}


# ---------------------------------------------------------------------------
# transport
# ---------------------------------------------------------------------------


def ssl_context(cfg: Config) -> ssl.SSLContext:
    if cfg.ca_cert:
        return ssl.create_default_context(cafile=cfg.ca_cert)
    ctx = ssl.create_default_context()
    if cfg.cert_fingerprint:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def canonical(payload: dict) -> bytes:
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()


def post(cfg: Config, path: str, body: dict) -> dict:
    payload = canonical(body)
    sig = hmac.new(bytes.fromhex(cfg.secret), payload, hashlib.sha256).hexdigest()
    req = urllib.request.Request(
        cfg.endpoint + path, data=payload, method="POST",
        headers={
            "content-type": "application/json",
            "user-agent": f"cygnus-executor/{EXECUTOR_VERSION}",
            "x-cygnus-server": cfg.server_id,
            "x-cygnus-signature": sig,
        },
    )
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT, context=ssl_context(cfg)) as resp:
        raw = resp.read()
        if cfg.cert_fingerprint:
            der = resp.fp.raw._sock.getpeercert(binary_form=True)  # type: ignore[attr-defined]
            if not hmac.compare_digest(
                hashlib.sha256(der).hexdigest(), cfg.cert_fingerprint.lower()
            ):
                raise ssl.SSLError("certificate fingerprint mismatch")
        return json.loads(raw or b"{}")


# ---------------------------------------------------------------------------
# the six checks
# ---------------------------------------------------------------------------


def accept(cfg: Config, state: State, item: dict) -> tuple[str, str, dict]:
    """
    Decide whether to run one job. Returns (job_id, action_id, params).

    Raises Refused with a reason that is reported back, because a job this
    executor declined is something the operator needs to see — silently
    dropping it would look identical to the agent being offline.
    """
    job = item.get("job") or {}
    signature = item.get("signature") or ""
    job_id = str(job.get("job_id") or "")

    # 1. signature
    expected = hmac.new(
        bytes.fromhex(cfg.secret), canonical(job), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise Refused("job signature did not verify")

    # 2. addressed to this server
    if str(job.get("server_id")) != str(cfg.server_id):
        raise Refused("job was issued for a different server")

    # 3. not expired
    try:
        expires = datetime.fromisoformat(str(job.get("expires_at")))
    except ValueError:
        raise Refused("job has no usable expiry")
    if expires <= datetime.now(timezone.utc):
        raise Refused("job expired before it was collected")

    # 4. never seen before
    nonce = str(job.get("nonce") or "")
    if not nonce:
        raise Refused("job carries no nonce")
    if state.nonce_seen(nonce):
        raise Refused("job nonce has already been used")

    # 5. in this executor's allow-list, with valid parameters
    action_id = str(job.get("action_id") or "")
    params = validate(action_id, job.get("params") or {})

    # 6. the job's own claims must match our table, and destructive needs the
    #    local opt-in.
    #
    # The consistency check comes first deliberately. A destructive action
    # relabelled "investigative" is a lie about what it does, and it should be
    # reported as one — not as a policy refusal that would disappear the
    # moment an operator enables destructive actions for an unrelated reason.
    kind = ACTIONS[action_id]["kind"]
    if str(job.get("kind")) != kind:
        raise Refused(f"job claims kind {job.get('kind')!r}, allow-list says {kind!r}")

    if kind == "destructive" and not cfg.allow_destructive:
        raise Refused(
            "destructive actions are not enabled on this server. Set "
            "allow_destructive = true in /etc/cygnus/executor.conf to permit "
            "them; the control plane cannot set this."
        )

    return job_id, action_id, params


def run_once(cfg: Config, state: State) -> dict:
    if not cfg.server_id or not cfg.secret:
        log("not enrolled; run cygnus_agent.py enroll first")
        return {"error": "not enrolled"}

    try:
        response = post(cfg, "/api/v1/jobs/pull", {
            "server_id": cfg.server_id,
            "executor_version": EXECUTOR_VERSION,
            "requested_at": now_iso(),
        })
    except urllib.error.HTTPError as exc:
        log(f"pull failed: HTTP {exc.code}")
        return {"error": f"HTTP {exc.code}"}
    except Exception as exc:
        log(f"pull failed: {exc!r}")
        return {"error": str(exc)}

    items = (response.get("jobs") or [])[:MAX_JOBS_PER_RUN]
    if not items:
        return {"jobs": 0}

    ran = refused = 0
    for item in items:
        job_id = str((item.get("job") or {}).get("job_id") or "unknown")
        action_id = kind = "?"
        try:
            job_id, action_id, params = accept(cfg, state, item)
            kind = ACTIONS[action_id]["kind"]

            # The nonce is burned before the action runs, not after. If this
            # process dies mid-action the job cannot be replayed by handing it
            # back — which matters most for the destructive ones, where
            # running twice is worse than not running at all.
            state.remember(item["job"]["nonce"], job_id, action_id)

            log(f"running {action_id} ({kind}) for job {job_id}")
            result = HANDLERS[action_id](**params)
            payload = {"ok": True, "exit_code": 0, "result": result}
            state.record(job_id, action_id, kind, True, None)
            ran += 1

        except Refused as exc:
            log(f"refused job {job_id}: {exc}")
            payload = {"ok": False, "exit_code": 126, "error": str(exc),
                       "result": {"refused_by": "executor"}}
            state.record(job_id, action_id, kind, False, exc)
            refused += 1

        except Exception as exc:
            log(f"job {job_id} failed: {exc!r}")
            payload = {"ok": False, "exit_code": 1, "error": f"{type(exc).__name__}: {exc}",
                       "result": {}}
            state.record(job_id, action_id, kind, False, exc)

        encoded = json.dumps(payload)
        if len(encoded) > MAX_RESULT_BYTES:
            payload = {"ok": payload.get("ok", False), "exit_code": payload.get("exit_code", 0),
                       "error": payload.get("error"),
                       "result": {"truncated": True,
                                  "reason": f"result exceeded {MAX_RESULT_BYTES} bytes"}}
        try:
            post(cfg, f"/api/v1/jobs/{job_id}/result", payload)
        except Exception as exc:
            # The action already happened. Losing the report is bad but not as
            # bad as retrying an action whose nonce is now burned.
            log(f"could not report result for {job_id}: {exc!r}")

    return {"jobs": len(items), "ran": ran, "refused": refused}


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------


def cmd_run(args) -> int:
    cfg = Config()
    state = State()
    result = run_once(cfg, state)
    log(json.dumps(result))
    return 0 if "error" not in result else 1


def cmd_list_actions(args) -> int:
    cfg = Config()
    print(f"siaga executor {EXECUTOR_VERSION} on {socket.gethostname()}")
    print(f"destructive actions locally enabled: {cfg.allow_destructive}")
    print(f"config: {EXEC_CONFIG_PATH}\n")
    for action_id, spec in sorted(ACTIONS.items(), key=lambda kv: (kv[1]["kind"], kv[0])):
        allowed = spec["kind"] == "investigative" or cfg.allow_destructive
        mark = " " if allowed else "x"
        params = ", ".join(f"{n}:{t}" for n, t in spec["params"].items())
        print(f" [{mark}] {action_id:<22} {spec['kind']:<14} ({params})")
    print("\n[x] = present in the allow-list but refused by this server's config")
    return 0


def cmd_selftest(args) -> int:
    cfg = Config()
    problems = []
    if not cfg.server_id or not cfg.secret:
        problems.append("not enrolled: no server_id or secret in " + CONFIG_PATH)
    if not cfg.endpoint:
        problems.append("no endpoint configured")
    if cfg.ca_cert and not os.path.isfile(cfg.ca_cert):
        problems.append(f"ca_cert points at a missing file: {cfg.ca_cert}")
    try:
        State()
    except Exception as exc:
        problems.append(f"cannot open state db: {exc}")
    if os.geteuid() != 0:
        problems.append("not running as root; most actions will fail")

    print(f"executor {EXECUTOR_VERSION}")
    print(f"endpoint:            {cfg.endpoint or '(unset)'}")
    print(f"server_id:           {cfg.server_id or '(unset)'}")
    print(f"allow_destructive:   {cfg.allow_destructive}")
    print(f"actions available:   {len(ACTIONS)}")
    if problems:
        print("\nproblems:")
        for p in problems:
            print(f"  - {p}")
        return 1
    print("\nlooks fine. Nothing was contacted.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="cygnus_executor")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("run", help="pull approved jobs, run them, report back")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("list-actions", help="print the allow-list and exit")
    p.set_defaults(func=cmd_list_actions)

    p = sub.add_parser("selftest", help="check configuration; contacts nobody")
    p.set_defaults(func=cmd_selftest)

    args = parser.parse_args()
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
