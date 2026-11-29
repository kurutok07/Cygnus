"""
Reconstructing the sequence of an incident from its recorded events.

WHAT THIS IS FOR
----------------
An incident arrives as a pile of events that scored. That is enough to decide
something is wrong and nowhere near enough to answer the question an operator
actually has at 3am, which is "what happened, in what order, and how did it
get in". Answering that by reading a table of timestamps is work, and it is
work done badly under pressure.

So this orders the events and draws the links between them, and every link
says what it is based on.

THE PART THAT MATTERS: TWO KINDS OF LINK
----------------------------------------
Things that happen near each other in a log are not thereby related. A tool
that draws an arrow from a failed SSH login to a process starting forty
seconds later has invented a break-in, and it will do that on a server where
a scanner is hammering port 22 all day and cron happens to fire.

So links come in exactly two kinds and are never mixed:

  OBSERVED      the kernel or the filesystem recorded the relationship.
                A process's parent pid. A cron entry whose id matches. The
                same file path. These are facts.

  CIRCUMSTANTIAL the two events share an actor or a window, and that is all
                we know. Same username, same source IP, within N seconds.
                These are worth showing and are not evidence of causation.

The renderer shows them differently and labels them, because an operator
deciding whether to take a production server offline is entitled to know
which parts of the story the machine watched and which parts it guessed.

NO MODEL RUNS HERE
------------------
Same reasoning as narrative.py: this is the part of the report that says what
happened, it must say the same thing every time from the same evidence, and it
has to work with the API key revoked. The model's prose sits alongside the map
in the engineer report, clearly labelled, and the map itself is arithmetic.
"""
from __future__ import annotations

import posixpath
from datetime import datetime, timedelta, timezone

# How close in time two events must be before proximity is worth mentioning
# at all. Deliberately short. Widen it and everything correlates with
# everything, which produces a dense, impressive, useless picture.
PROXIMITY = timedelta(seconds=120)

# Stages of an intrusion, in the order they normally occur. Used only for
# ordering the legend and grouping the display — never to assert that a
# later-stage event was caused by an earlier one.
STAGES = {
    "auth_failure": ("access", "Attempted access"),
    "auth_success": ("access", "Access granted"),
    "process_exec": ("execution", "Code ran"),
    "process_started": ("execution", "Code ran"),
    "file_created": ("persistence", "Files written"),
    "file_changed": ("persistence", "Files written"),
    "file_deleted": ("cleanup", "Traces removed"),
    "cron_added": ("persistence", "Scheduled to run again"),
    "cron_modified": ("persistence", "Scheduled to run again"),
    "port_opened": ("command_control", "Listening for instructions"),
    "process_stopped": ("cleanup", "Traces removed"),
}

STAGE_ORDER = ["access", "execution", "persistence", "command_control", "cleanup"]


def _ts(value) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def _actor(payload: dict) -> str | None:
    return payload.get("username") or payload.get("owner") or None


def _ints(values) -> list[int]:
    """Whatever the payload holds, reduced to a list of real pids."""
    if not isinstance(values, (list, tuple)):
        return []
    return [v for v in values if isinstance(v, int) and v > 0]


def _node(ev: dict) -> dict:
    """One event, reduced to what a timeline needs to show."""
    payload = ev.get("payload") or {}
    etype = ev["event_type"]
    stage, stage_label = STAGES.get(etype, ("other", "Other activity"))

    # What this event is *about*, which differs per type and is the thing an
    # operator scans the column for.
    if etype == "process_exec":
        subject = payload.get("argv") or payload.get("exe_path") or payload.get("comm")
    elif etype.startswith("process_"):
        subject = payload.get("cmdline") or payload.get("comm")
    elif etype.startswith("file_"):
        subject = payload.get("path")
    elif etype.startswith("cron_"):
        subject = payload.get("content") or payload.get("file_path")
    elif etype.startswith("port_"):
        subject = f"{payload.get('proto')}/{payload.get('local_port')}"
    elif etype.startswith("auth_"):
        subject = f"{payload.get('username')} from {payload.get('source_ip')}"
    else:
        subject = ev.get("subject")

    return {
        "id": ev["id"],
        "event_type": etype,
        "at": _ts(ev.get("observed_at")),
        "stage": stage,
        "stage_label": stage_label,
        "subject": (subject or ev.get("subject") or "")[:400],
        "actor": _actor(payload),
        "source_ip": payload.get("source_ip"),
        # Lists on both sides, uniformly. A polled process has exactly one
        # pid; an aggregated exec shape has up to ten, because the same
        # command running forty times is forty pids. Normalising here means
        # the linking code below does not care which kind it is looking at.
        "pids": _ints(payload.get("pids")) or _ints([payload.get("pid")]),
        "ppids": _ints(payload.get("ppids")) or _ints([payload.get("ppid")]),
        "path": payload.get("path") or payload.get("exe_path"),
        "entry_id": payload.get("entry_id"),
        # Short-lived processes need saying so, every time they appear. An
        # engineer who goes looking for this in `ps` will not find it, and
        # without this flag concludes the report is wrong.
        "transient": etype == "process_exec",
        "exec_count": payload.get("exec_count"),
    }


def _links(nodes: list[dict]) -> list[dict]:
    """
    Draw the relationships. Observed ones first; circumstantial ones only
    where nothing observed already connects the pair.
    """
    links: list[dict] = []
    linked_pairs: set[tuple] = set()

    def add(a, b, kind, basis, detail):
        pair = (a["id"], b["id"])
        if pair in linked_pairs or a["id"] == b["id"]:
            return
        linked_pairs.add(pair)
        links.append({
            "from": a["id"], "to": b["id"],
            "kind": kind, "basis": basis, "detail": detail,
        })

    by_pid: dict[int, list[dict]] = {}
    for n in nodes:
        for pid in n["pids"]:
            by_pid.setdefault(pid, []).append(n)

    # --- observed ---------------------------------------------------------
    for n in nodes:
        # Parentage. The kernel recorded this; it is not an inference.
        for ppid in n["ppids"]:
            for parent in by_pid.get(ppid, []):
                if parent is n:
                    continue
                if parent["at"] and n["at"] and parent["at"] <= n["at"]:
                    add(parent, n, "observed", "process_parent",
                        f"pid {ppid} ({parent['subject'][:40]}) spawned this")

    # The same file or the same scheduled task, touched more than once —
    # linked to the NEAREST earlier occurrence only.
    #
    # Linking every earlier one is quadratic, and on a real incident it
    # showed: five openlitespeed events produced a node carrying "both
    # concern openlitespeed" five times over, which buried the parentage
    # links — the only ones the kernel actually recorded — under repetitions
    # of a claim already made. A chain says the same thing and reads.
    in_time_order = sorted(
        (n for n in nodes if n["at"]), key=lambda n: n["at"]
    )
    last_by_path: dict[str, dict] = {}
    last_by_cron: dict[str, dict] = {}
    for n in in_time_order:
        if n["path"]:
            prev = last_by_path.get(n["path"])
            if prev is not None:
                add(prev, n, "observed", "same_path",
                    f"both concern {posixpath.basename(n['path'])}")
            last_by_path[n["path"]] = n

        if n["entry_id"]:
            prev = last_by_cron.get(n["entry_id"])
            if prev is not None:
                add(prev, n, "observed", "same_cron_entry",
                    "the same scheduled task")
            last_by_cron[n["entry_id"]] = n

    # --- circumstantial ---------------------------------------------------
    #
    # At most one per event, to the NEAREST earlier event it shares something
    # with, and only when nothing observed already explains it.
    #
    # The first version linked every pair within the window that shared an
    # account, which is quadratic: five events under one user produced ten
    # links, and an operator saw a dense web of arrows implying a web of
    # relationships. The underlying claim was only ever "these happened close
    # together under one account", and that claim is made once, against the
    # thing that immediately preceded it, or it is overstated.
    has_observed = {l["to"] for l in links if l["kind"] == "observed"}

    ordered = [n for n in nodes if n["at"]]
    ordered.sort(key=lambda n: n["at"])
    for i, b in enumerate(ordered):
        if b["id"] in has_observed:
            continue
        for a in reversed(ordered[:i]):          # nearest first
            if b["at"] - a["at"] > PROXIMITY:
                break
            gap = int((b["at"] - a["at"]).total_seconds())
            if a["actor"] and a["actor"] == b["actor"]:
                add(a, b, "circumstantial", "same_account",
                    f"both under {a['actor']}, {gap}s apart")
                break
            if a["source_ip"] and a["source_ip"] == b["source_ip"]:
                add(a, b, "circumstantial", "same_source_ip",
                    f"both involve {a['source_ip']}, {gap}s apart")
                break

    return links


def build(incident: dict, events: list[dict]) -> dict:
    """
    The map for one incident.

    Returns a structure a renderer or the UI can draw directly: ordered
    nodes, labelled links, the stages present, and an honest summary of how
    much of the picture is observed rather than guessed.
    """
    nodes = [_node(ev) for ev in events]
    nodes.sort(key=lambda n: (n["at"] or datetime.max.replace(tzinfo=timezone.utc)))
    links = _links(nodes)

    timed = [n for n in nodes if n["at"]]
    span = None
    if len(timed) >= 2:
        span = int((timed[-1]["at"] - timed[0]["at"]).total_seconds())

    observed = sum(1 for l in links if l["kind"] == "observed")
    stages_present = [s for s in STAGE_ORDER if any(n["stage"] == s for n in nodes)]

    return {
        "incident_id": str(incident.get("id")) if incident.get("id") else None,
        "title": incident.get("title"),
        "nodes": [
            {**n, "at": n["at"].isoformat() if n["at"] else None} for n in nodes
        ],
        "links": links,
        "stages": [
            {"key": s, "label": next(
                (n["stage_label"] for n in nodes if n["stage"] == s), s)}
            for s in stages_present
        ],
        "span_seconds": span,
        "observed_links": observed,
        "circumstantial_links": len(links) - observed,
        # Said plainly, because a map with no observed links looks exactly as
        # convincing as one built entirely from kernel-recorded parentage,
        # and the two deserve very different amounts of trust.
        "confidence_note": _confidence_note(nodes, links, observed),
        "gaps": _gaps(nodes),
    }


def _confidence_note(nodes: list[dict], links: list[dict], observed: int) -> str:
    if not links:
        return (
            "These events scored together but nothing links them beyond the "
            "server they happened on. Treat this as a list, not a sequence."
        )
    if observed == 0:
        return (
            "Every connection here is circumstantial — shared account, shared "
            "address, or proximity in time. None of it was recorded as a "
            "causal relationship, so the order shown is when things happened, "
            "not what caused what."
        )
    if observed == len(links):
        # Plural agreement matters here: this sentence is printed in a
        # document a client may forward to an insurer, and "All 1 connections"
        # undermines everything around it.
        which = ("The one connection here was" if observed == 1
                 else f"All {observed} connections here were")
        return (
            f"{which} recorded directly — process parentage, the same file, "
            f"or the same scheduled task. This is what happened, not a "
            f"reconstruction of it."
        )
    return (
        f"{observed} of {len(links)} connections were recorded directly; the "
        f"rest are circumstantial and marked as such. Read the dashed links "
        f"as 'these happened together', not 'this caused that'."
    )


def _gaps(nodes: list[dict]) -> list[str]:
    """
    What this map cannot show. Stated because a timeline with a hole in it
    looks complete, and an operator will reason about it as if it were.
    """
    gaps = []
    stages = {n["stage"] for n in nodes}

    if "execution" in stages and "access" not in stages:
        gaps.append(
            "Nothing here shows how the server was reached. The first "
            "recorded event is already something running, so the way in "
            "happened before this window, through a channel not being "
            "watched — a web application, most often — or was not logged."
        )
    if "persistence" in stages and "execution" not in stages:
        gaps.append(
            "Files or scheduled tasks changed with no corresponding process "
            "recorded. If short-lived process monitoring is off on this "
            "server, whatever wrote them would not have been seen."
        )
    if any(n["transient"] for n in nodes):
        gaps.append(
            "Events marked short-lived were recorded by the kernel as they "
            "executed and have already exited. They will not appear in `ps` "
            "or `top`, and their absence there is not evidence against them."
        )
    if not any(n["at"] for n in nodes):
        gaps.append("No event carried a usable timestamp, so there is no order here.")
    return gaps
