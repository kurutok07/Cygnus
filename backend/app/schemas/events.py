"""
Siaga — canonical event contract.

This module is the single source of truth for what an agent may send. The
agent itself is stdlib-only and cannot import pydantic, so it builds plain
dicts; a test suite replays recorded agent output against these models to
prove the two have not drifted. If you change anything here, that test is
what tells you the agent needs updating.

THREAT MODEL FOR THIS FILE
--------------------------
Every string below originates on a monitored server, and a monitored server
may be under attacker control. Process names, command lines, file paths and
cron content are attacker-authored text. Consequences enforced here:

  * every free-text field has a hard length cap, so a hostile agent cannot
    ship 50MB of garbage per field
  * raw log lines are never transmitted; auth events carry parsed fields only,
    because a log line is an injection vector into anything that parses it
  * no field is ever interpolated into a shell command, a SQL string, or an
    LLM instruction block; the analyzer receives these as clearly delimited
    untrusted data
  * the dashboard must escape all of it on render (see the markdown renderer
    in the report viewer, which is the one place React will not save you)
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = 1

# Caps. Generous enough for legitimate data, small enough to bound abuse.
MAX_CMDLINE = 4096
MAX_PATH = 4096
MAX_CRON_CONTENT = 8192
MAX_EVENTS_PER_COLLECTION = 500
MAX_COLLECTION_BYTES = 2 * 1024 * 1024

# Config capture. A single config file over 128 KiB is a generated file or a
# mistake, and either way the diff nobody will read is not worth the bytes on
# a link the agent shares with everything else.
MAX_CONFIG_BYTES = 128 * 1024
MAX_CONFIG_FILES = 80
ConfigText = Annotated[str, Field(max_length=MAX_CONFIG_BYTES)]

Text = Annotated[str, Field(max_length=512)]
Path = Annotated[str, Field(max_length=MAX_PATH)]
Cmdline = Annotated[str, Field(max_length=MAX_CMDLINE)]
Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class Base(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class EventType(StrEnum):
    PROCESS_STARTED = "process_started"
    PROCESS_STOPPED = "process_stopped"
    PROCESS_EXEC = "process_exec"
    CRON_ADDED = "cron_added"
    CRON_REMOVED = "cron_removed"
    CRON_MODIFIED = "cron_modified"
    PORT_OPENED = "port_opened"
    PORT_CLOSED = "port_closed"
    FILE_CREATED = "file_created"
    FILE_CHANGED = "file_changed"
    FILE_DELETED = "file_deleted"
    AUTH_FAILURE = "auth_failure"
    AUTH_SUCCESS = "auth_success"
    AGENT_STARTED = "agent_started"
    AGENT_ERROR = "agent_error"
    ENDPOINT_CHANGED = "endpoint_changed"


# ---------------------------------------------------------------------------
# processes
# ---------------------------------------------------------------------------


class ProcessStarted(Base):
    event_type: Literal[EventType.PROCESS_STARTED]

    pid: int
    ppid: int
    uid: int
    username: Text
    comm: Text                      # /proc/<pid>/comm, the short name
    cmdline: Cmdline                # NUL-joined, attacker-controlled
    exe_path: Path | None           # resolved /proc/<pid>/exe, the real answer
    cwd: Path | None
    rss_kb: int
    vsz_kb: int
    started_at: datetime            # derived from /proc/<pid>/stat + boot time
    exe_sha256: Sha256 | None       # only when readable and under the size cap
    exe_size: int | None
    exe_deleted: bool = False       # /proc/<pid>/exe -> "(deleted)". Loud signal.

    # Count of live processes sharing this exact cmdline, including this one.
    # Computed agent-side because the server only receives diffs and could not
    # otherwise see the fleet-of-identical-processes shape. This is an
    # observation, not a judgement, so it does not violate "dumb agents".
    identical_siblings: int = 1

    # True when exe_path resolves under a web-writable directory known to the
    # agent's configured webroots. Again observation, not scoring.
    under_webroot: bool = False

    # A script executed from a webroot has exe_path = the interpreter, so
    # under_webroot misses it. The working directory catches it.
    cwd_under_webroot: bool = False

    # Does an installed package own this binary?
    #
    # THREE-VALUED, AND THE THIRD VALUE MATTERS. True: a package owns it.
    # False: the package manager ran and said nothing owns it. None: we could
    # not ask — no rpm or dpkg on the box, the query budget ran out, the
    # binary was already gone. Scoring None as suspicious would light up every
    # container image on earth, so the rules require False explicitly.
    #
    # Defaulted so an agent from before 0.2.0 still validates: it simply omits
    # these and the rules that need them stay silent.
    pkg_managed: bool | None = None
    pkg_name: Text | None = None

    # A package-owned binary with this same basename exists somewhere else on
    # the filesystem. The impostor shape: the real daemon is where its package
    # put it, and a second file wearing its name has appeared elsewhere.
    name_collision: bool = False


class ProcessStopped(Base):
    event_type: Literal[EventType.PROCESS_STOPPED]

    pid: int
    comm: Text
    cmdline_sha256: Sha256          # hash, not the text; we already sent it once
    started_at: datetime
    last_seen_at: datetime
    lifetime_seconds: int


class ProcessExec(Base):
    """
    A short-lived process, seen through auditd rather than /proc.

    ProcessStarted comes from polling, so it only ever sees processes that
    were alive when the agent looked. Everything that runs and exits between
    two polls — the dropper, the `curl … | sh`, the beacon that reconnects
    each minute — never appears there at all, and the box reports clean.
    This is that gap, filled from the kernel's own execve records.

    One row per distinct (exe, uid, argv) per collection window, with a
    count, rather than one row per exec: a beacon's signal is that it ran
    four hundred times, and four hundred rows would bury it rather than show
    it.
    """

    event_type: Literal[EventType.PROCESS_EXEC]

    exe_path: Path | None
    comm: Text
    argv: Cmdline                   # attacker-controlled; reassembled from EXECVE
    uid: int
    username: Text

    # The login uid auditd tracks across su and sudo. When this differs from
    # uid, it names the human the privilege came from — the one field here
    # that survives an attacker changing their effective identity.
    auid: int | None = None
    cwd: Path | None = None

    exec_count: int = 1             # times this exact shape ran in the window
    distinct_parents: int = 0

    # Bounded samples of the pids this shape ran as, and of their parents.
    # Aggregating by command destroys the one-pid-per-event relationship, and
    # parentage is the only link in an attack map that the kernel actually
    # recorded rather than the control plane inferring — so it is carried
    # explicitly, as a list, because a single example only links when it
    # happens to be the right one.
    pids: list[int] = Field(default_factory=list, max_length=10)
    ppids: list[int] = Field(default_factory=list, max_length=10)

    # The last exec of this shape in the window. observed_at carries the
    # first, so the pair gives the span.
    last_at: datetime | None = None

    # From the agent's own durable state, not this window. "Runs every hour
    # and has since March" and "first time this host has ever done this" look
    # identical in a single window and are not the same finding.
    first_seen_ever: datetime | None = None
    total_count_ever: int = 0
    new_to_this_host: bool = False

    # Why the agent spent an event slot on this. Facts about where the binary
    # sits and how it was invoked — never a verdict. Scoring happens on this
    # side, where it can be read and argued with.
    reasons: list[Text] = Field(default_factory=list, max_length=12)

    exe_deleted: bool = False
    under_webroot: bool = False
    pkg_managed: bool | None = None  # three-valued; see ProcessStarted
    pkg_name: Text | None = None
    source: Text = "auditd"


# ---------------------------------------------------------------------------
# scheduled tasks
# ---------------------------------------------------------------------------


class CronScope(StrEnum):
    USER_CRONTAB = "user_crontab"
    CRON_D = "cron_d"
    CRON_PERIODIC = "cron_periodic"  # cron.daily / hourly / weekly
    SYSTEMD_TIMER = "systemd_timer"


class CronAdded(Base):
    event_type: Literal[EventType.CRON_ADDED]

    scope: CronScope
    owner: Text | None              # crontab owner, or unit owner
    file_path: Path | None
    entry_id: Text                  # stable id: hash of (scope, owner, schedule, command)
    schedule: Text | None
    content: Annotated[str, Field(max_length=MAX_CRON_CONTENT)]


class CronRemoved(Base):
    event_type: Literal[EventType.CRON_REMOVED]

    scope: CronScope
    owner: Text | None
    file_path: Path | None
    entry_id: Text
    content_sha256: Sha256


class CronModified(Base):
    event_type: Literal[EventType.CRON_MODIFIED]

    scope: CronScope
    owner: Text | None
    file_path: Path | None
    entry_id: Text
    content_before: Annotated[str, Field(max_length=MAX_CRON_CONTENT)]
    content_after: Annotated[str, Field(max_length=MAX_CRON_CONTENT)]


# ---------------------------------------------------------------------------
# network
# ---------------------------------------------------------------------------


class Proto(StrEnum):
    TCP = "tcp"
    UDP = "udp"
    TCP6 = "tcp6"
    UDP6 = "udp6"


class PortOpened(Base):
    event_type: Literal[EventType.PORT_OPENED]

    proto: Proto
    local_address: Text
    local_port: int
    pid: int | None
    comm: Text | None
    exe_path: Path | None
    username: Text | None


class PortClosed(Base):
    event_type: Literal[EventType.PORT_CLOSED]

    proto: Proto
    local_address: Text
    local_port: int
    comm: Text | None


# ---------------------------------------------------------------------------
# file integrity
# ---------------------------------------------------------------------------


class FileCreated(Base):
    event_type: Literal[EventType.FILE_CREATED]

    path: Path
    sha256: Sha256 | None           # None when unreadable or over the cap
    size: int
    mode: int
    uid: int
    gid: int
    mtime: datetime
    watch_label: Text               # which watch rule produced this

    # From the webroot inventory sweep, which watches directories rather
    # than named files — the only way to notice a file whose name nobody
    # predicted. All defaulted, so an agent older than 0.4.0 still validates.
    in_webroot: bool = False
    web_executable: bool = False    # .php and friends: the web server runs it
    file_executable: bool = False   # has the execute bit
    in_platform_core: bool = False  # wp-includes, wp-admin, vendor
    in_hidden_dir: bool = False     # some component starts with '.'

    # How many files appeared together in this collection.
    #
    # The load-bearing field. A WordPress or plugin update writes hundreds
    # of new PHP files at once and is the single most common reason for new
    # files in web content; a web shell arrives alone or in a handful.
    # Without this the rules cannot tell a compromise from a Tuesday
    # afternoon upgrade, and would have to alert on both or neither.
    arrived_with: int = 1


class FileChanged(Base):
    event_type: Literal[EventType.FILE_CHANGED]

    path: Path
    sha256_before: Sha256 | None
    sha256_after: Sha256 | None
    size_before: int | None
    size_after: int
    mode_before: int | None
    mode_after: int
    mtime_before: datetime | None
    mtime_after: datetime
    watch_label: Text


class FileDeleted(Base):
    event_type: Literal[EventType.FILE_DELETED]

    path: Path
    sha256_before: Sha256 | None
    watch_label: Text


# ---------------------------------------------------------------------------
# authentication
# ---------------------------------------------------------------------------
# Parsed fields only. Raw log lines are never transmitted: they contain
# arbitrary remote-supplied text and are a classic injection vector.


class AuthMethod(StrEnum):
    PASSWORD = "password"
    PUBLICKEY = "publickey"
    KEYBOARD_INTERACTIVE = "keyboard_interactive"
    OTHER = "other"


class AuthFailure(Base):
    event_type: Literal[EventType.AUTH_FAILURE]

    service: Text                   # sshd, sudo, su
    username: Text | None
    source_ip: Text | None
    source_port: int | None
    method: AuthMethod
    occurred_at: datetime
    # Repeated identical failures are collapsed agent-side into one event.
    repeat_count: int = 1


class AuthSuccess(Base):
    event_type: Literal[EventType.AUTH_SUCCESS]

    service: Text
    username: Text
    source_ip: Text | None
    source_port: int | None
    method: AuthMethod
    occurred_at: datetime


# ---------------------------------------------------------------------------
# agent self-reporting
# ---------------------------------------------------------------------------


class AgentStarted(Base):
    event_type: Literal[EventType.AGENT_STARTED]

    agent_version: Text
    python_version: Text
    kernel: Text
    os_pretty_name: Text
    boot_id: Text
    running_as_uid: int
    state_db_reset: bool = False    # true if local state was missing/corrupt


class AgentError(Base):
    event_type: Literal[EventType.AGENT_ERROR]

    stage: Text                     # "collect_processes", "hash_files", ...
    message: Text
    recoverable: bool


class EndpointChanged(Base):
    event_type: Literal[EventType.ENDPOINT_CHANGED]

    old_endpoint: Text
    new_endpoint: Text
    rolled_back: bool = False


# ---------------------------------------------------------------------------
# envelope
# ---------------------------------------------------------------------------

EventPayload = Annotated[
    ProcessStarted | ProcessStopped | ProcessExec
    | CronAdded | CronRemoved | CronModified
    | PortOpened | PortClosed
    | FileCreated | FileChanged | FileDeleted
    | AuthFailure | AuthSuccess
    | AgentStarted | AgentError | EndpointChanged,
    Field(discriminator="event_type"),
]


class Event(Base):
    observed_at: datetime
    subject: Text                   # denormalised for indexing and display

    # sha256 of (event_type | subject | natural identity | start time).
    # Identity includes a start timestamp so PID reuse produces a distinct key.
    # Computed agent-side so retries after a network failure collapse to one
    # row rather than duplicating. The DB unique index is the real enforcement.
    dedupe_key: Sha256

    data: EventPayload


class ConfigFile(Base):
    """
    One configuration file, as the agent is willing to describe it.

    WHAT IS AND IS NOT IN HERE

    `content` is REDACTED content, not the file. The agent replaces the value
    of any line that looks like it carries a secret with a marker holding a
    short digest of that value, so a diff can still say "the credential
    changed" without the credential ever leaving the host. `sha256` is the
    hash of what is in `content`, not of the file on disk -- comparing hashes
    across hosts has to compare the thing that was actually sent, or two
    identical configs with different secrets would read as drift.

    `content` is None when this file has not changed since the agent last
    shipped it. The hash still comes every time, so the control plane always
    knows the current state of every captured path even when nothing moved.

    Files the agent refuses to capture never appear here at all. /etc/shadow
    is on the file-integrity watch list and must never be on this one; the
    refusal is in the agent and is not configurable.
    """

    path: Path
    sha256: Sha256                  # of the redacted content, see above
    size: int                       # of the real file on disk
    mode: int
    uid: int
    gid: int
    mtime: datetime

    content: ConfigText | None = None
    truncated: bool = False

    # How many values were replaced. A diff where this changes but the
    # content hash does not is a secret that rotated and nothing else.
    redactions: int = 0


class AgentHealth(Base):
    collection_duration_ms: int
    failed_stages: list[Text] = Field(default_factory=list, max_length=20)
    state_db_bytes: int
    queued_collections: int         # unsent backlog; rising means we can't reach home
    uptime_seconds: int

    # Which collector hit its ceiling, and by how much. The scalar
    # events_truncated below said data had been lost without saying whose;
    # on the first real deployment the answer was "every stage after
    # processes", and it took reading the collector to work that out.
    truncated_by_stage: dict[Text, int] = Field(default_factory=dict, max_length=20)

    # "rpm", "dpkg", or None on a box with neither. Null here is why
    # ProcessStarted.pkg_managed is allowed to be null.
    package_manager: Text | None = None
    package_queries: int = 0

    # Did the package manager correctly identify its own binary?
    #
    # "ok", "failed", "error", or "not_run". P7.6 made the agent ask dpkg
    # about /usr/bin/dpkg-query (and rpm about /usr/bin/rpm) before believing
    # anything either of them says, because an empty rpmdb on a Debian host
    # answers "not owned by any package" for every file on the system and
    # scored +45 on every daemon on kp1.
    #
    # "failed" means every pkg_managed in the collection is null and the
    # package rules are inert on this host — safe, but an operator needs to
    # see it rather than wonder why a rule went quiet.
    #
    # Defaulted, so a 0.4.0 agent still validates and simply reports nothing
    # here. Adding it WITHOUT this default, or without adding it here at all,
    # is a 422 on every collection from a newer agent — which is exactly what
    # shipping 0.4.1 against this file did.
    package_probe: Text | None = None

    # Short-lived process visibility. "auditd" means the kernel's execve
    # records are being read; "unavailable:*" or "idle:*" means this server
    # has a blind spot where its transient processes should be, which the
    # fleet page shows rather than leaving to be discovered during an
    # incident. Defaulted so agents older than 0.3.0 still validate — they
    # simply report nothing here, which is the truth about them.
    exec_monitor: Text | None = None
    exec_records: int = 0
    exec_shapes_seen: int = 0
    exec_shapes_reported: int = 0
    exec_bytes_skipped: int = 0

    # Webroot inventory sweep.
    #
    # `webroots_found == 0` on a hosting box is the loud case: it means the
    # patterns matched nothing, not that there is no web content. That
    # distinction was invisible for seven phases — the agent's webroot globs
    # never matched the DirectAdmin layout, so file monitoring was inert on
    # every site and looked exactly like a set of files that never changed.
    # Ten web shells went unreported because of it.
    webroots_found: int = 0
    webroot_files_seen: int = 0
    webroot_new: int = 0
    webroot_scan_truncated: bool = False
    webroot_first_sweep: bool = False


class Collection(Base):
    """One agent run. Signed with the agent's HMAC secret; see ingest."""

    schema_version: Literal[1] = SCHEMA_VERSION
    agent_run_id: UUID              # agent-generated; makes retries idempotent
    server_id: UUID                 # assigned at enrolment
    agent_version: Text
    boot_id: Text                   # changes on reboot; invalidates PID continuity
    collected_at: datetime

    events: list[Event] = Field(max_length=MAX_EVENTS_PER_COLLECTION)

    # Set when the agent had more than MAX_EVENTS_PER_COLLECTION to report.
    # A non-zero value is itself interesting: mass process churn looks exactly
    # like this. Never silently drop.
    events_truncated: int = 0

    # Captured configuration, when the agent has been told the control plane
    # understands it.
    #
    # Defaulted, because this model forbids extra keys: an agent that sent
    # this to a control plane predating it would have every collection
    # rejected with a 422 and dropped, which is a fleet going dark rather
    # than a feature not working. The agent only sends it after an ingest
    # response has said `accepts: ["configs"]`, so the order of an upgrade
    # cannot break collection in either direction.
    configs: list[ConfigFile] = Field(
        default_factory=list, max_length=MAX_CONFIG_FILES
    )

    health: AgentHealth
