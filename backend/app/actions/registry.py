"""
The allow-listed action library.

In code rather than in a table, deliberately. A table of permitted actions is
a table someone can INSERT into. This is versioned, diffable and reviewable.

The agent carries its own independent copy, so a compromised control plane
still cannot invent a new action. Three checks stand between an LLM suggestion
and something running as root:

  1. the analyzer may only emit an id from this registry
  2. the backend validates parameters against the declared schema
  3. the agent re-validates against its own copy before executing

No action ever takes a free-text command. There is no shell string anywhere in
this path, and there is no action that would let one be constructed.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

Kind = Literal["investigative", "destructive"]


@dataclass(frozen=True)
class Param:
    name: str
    type: Literal["int", "path", "string"]
    description: str


@dataclass(frozen=True)
class Action:
    id: str
    kind: Kind
    summary: str
    params: list[Param] = field(default_factory=list)


REGISTRY: dict[str, Action] = {
    a.id: a
    for a in [
        # ---- investigative: read-only, safe to run on human request -------
        Action("collect_process_tree", "investigative",
               "Capture the full parent/child tree around a PID.",
               [Param("pid", "int", "Process to inspect")]),
        Action("hash_file", "investigative",
               "SHA-256 a single file and report size, mode and owner.",
               [Param("path", "path", "Absolute path")]),
        Action("stat_path", "investigative",
               "Report metadata for a path without reading its contents.",
               [Param("path", "path", "Absolute path")]),
        Action("read_cron", "investigative",
               "Dump a single user's crontab.",
               [Param("user", "string", "Local username")]),
        Action("list_open_files", "investigative",
               "List files and sockets held open by a PID.",
               [Param("pid", "int", "Process to inspect")]),
        Action("set_owner_note", "investigative",
               "Write the operator note shown on the monitored server.",
               [Param("text", "string", "Note contents, 2000 chars max")]),

        # ---- destructive: require MFA + explicit grant + human approval ---
        # Gated by the database triggers in migrations 001-003, not just here.
        Action("kill_process", "destructive",
               "Send SIGKILL to a single PID.",
               [Param("pid", "int", "Process to kill")]),
        Action("quarantine_file", "destructive",
               "Move a file to the quarantine directory, preserving metadata.",
               [Param("path", "path", "Absolute path")]),
        Action("disable_cron_entry", "destructive",
               "Comment out one cron entry by its stable id.",
               [Param("entry_id", "string", "Cron entry id from an event")]),
    ]
}

INVESTIGATIVE = [a.id for a in REGISTRY.values() if a.kind == "investigative"]
DESTRUCTIVE = [a.id for a in REGISTRY.values() if a.kind == "destructive"]


def validate(action_id: str, params: dict) -> dict:
    """Raise unless the action exists and its parameters are exactly right."""
    action = REGISTRY.get(action_id)
    if action is None:
        raise ValueError(f"unknown action: {action_id!r}")

    expected = {p.name for p in action.params}
    got = set(params)
    if got != expected:
        raise ValueError(f"{action_id}: expected params {sorted(expected)}, got {sorted(got)}")

    clean: dict = {}
    for p in action.params:
        value = params[p.name]
        if p.type == "int":
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                raise ValueError(f"{p.name} must be a positive integer")
            clean[p.name] = value
        elif p.type == "path":
            if not isinstance(value, str) or not value.startswith("/"):
                raise ValueError(f"{p.name} must be an absolute path")
            # No traversal, no NUL, no shell metacharacters. These never reach
            # a shell, but defence in depth is cheap here.
            if ".." in value or "\x00" in value or any(ch in value for ch in ";|&$`\n"):
                raise ValueError(f"{p.name} contains a forbidden sequence")
            clean[p.name] = value[:4096]
        else:
            if not isinstance(value, str):
                raise ValueError(f"{p.name} must be a string")
            if "\x00" in value:
                raise ValueError(f"{p.name} contains a NUL byte")
            clean[p.name] = value[:2000]
    return clean
