"""
Configuration: what the file said, what changed, and who disagrees.

Three questions, and the third is the one that cannot be asked any other way.

  * What does this host's sshd_config say right now, and what did it say
    before somebody edited it at 03:00?
  * What exactly changed, and does it matter?
  * Forty hosts in this tier run the same nginx.conf. Which one does not?

The third is drift, and it is a GROUP BY rather than a comparison because
content lives in config_blobs addressed by hash: identical text on forty
hosts is one blob and forty references, so the odd host out is the small
group.

EVERYTHING HERE IS ATTACKER-INFLUENCEABLE TEXT

A config file sits on a monitored server and a monitored server may be
owned. Diffs and file contents returned from these endpoints are data for a
<pre>, never markup, and never a template. The app-wide CSP is the backstop;
this is the rule for the code.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query

from ..db import one, query
from ..triage.config_diff import notable_config_changes, unified
from .deps import require, visible_servers

router = APIRouter(prefix="/api/v1", tags=["configs"])


def _scope(user: dict) -> list[str]:
    return visible_servers(user, "servers", "read")


def _snapshot(snapshot_id: str, ids: list[str]) -> dict:
    row = one(
        "SELECT s.*, b.content, b.truncated AS blob_truncated, sv.hostname"
        " FROM config_snapshots s"
        " JOIN config_blobs b ON b.sha256 = s.sha256"
        " JOIN servers sv ON sv.id = s.server_id"
        " WHERE s.id = %s AND s.server_id = ANY(%s)",
        (snapshot_id, ids),
    )
    if not row:
        raise HTTPException(status_code=404, detail="not found")
    return row


# ---------------------------------------------------------------------------
# one host
# ---------------------------------------------------------------------------


@router.get("/servers/{server_id}/configs")
def host_configs(
    server_id: str,
    user: dict = Depends(require("servers", "read", "server_id")),
) -> dict:
    """
    Every captured file on this host, newest change first.

    `gone` files are kept and listed last. A config file that stopped
    existing is a finding, and deleting the row would also delete what it
    used to say -- which is the thing somebody will want.
    """
    rows = query(
        "SELECT s.id, s.path, encode(s.sha256, 'hex') AS sha256, s.size,"
        " s.mode, s.uid, s.gid, s.mtime, s.redactions, s.captured_at,"
        " s.last_seen_at, s.gone_at, b.line_count, b.truncated,"
        " (SELECT count(*) FROM config_snapshots h"
        "   WHERE h.server_id = s.server_id AND h.path = s.path) AS versions,"
        # How many OTHER hosts have this exact content. 0 on a file every
        # host should share is the drift signal, visible without leaving
        # the page.
        " (SELECT count(DISTINCT o.server_id) FROM config_snapshots o"
        "   WHERE o.sha256 = s.sha256 AND o.superseded_at IS NULL"
        "     AND o.gone_at IS NULL AND o.server_id <> s.server_id)"
        "   AS matching_hosts"
        " FROM config_snapshots s JOIN config_blobs b ON b.sha256 = s.sha256"
        " WHERE s.server_id = %s AND s.superseded_at IS NULL"
        " ORDER BY (s.gone_at IS NOT NULL), s.captured_at DESC",
        (server_id,),
    )
    return {
        "configs": [
            {
                "snapshot_id": str(r["id"]),
                "path": r["path"],
                "sha256": r["sha256"],
                "size": r["size"],
                "mode": oct(r["mode"]),
                "uid": r["uid"],
                "gid": r["gid"],
                "mtime": r["mtime"].isoformat(),
                "redactions": r["redactions"],
                "captured_at": r["captured_at"].isoformat(),
                "last_seen_at": r["last_seen_at"].isoformat(),
                "gone_at": r["gone_at"].isoformat() if r["gone_at"] else None,
                "line_count": r["line_count"],
                "truncated": r["truncated"],
                "versions": r["versions"],
                "matching_hosts": r["matching_hosts"],
            }
            for r in rows
        ]
    }


@router.get("/config-history")
def config_history(
    user: dict = Depends(require("servers", "read")),
    server_id: str = Query(...),
    path: str = Query(..., max_length=4096),
) -> dict:
    """
    Every version of one file on one host, newest first.

    Path in the query string rather than the URL: it is a filesystem path,
    and /servers/x/configs//etc/ssh/sshd_config is not a route anybody
    wants to debug.
    """
    ids = _scope(user)
    if server_id not in ids:
        raise HTTPException(status_code=404, detail="not found")

    rows = query(
        "SELECT s.id, encode(s.sha256, 'hex') AS sha256, s.size, s.mode,"
        " s.uid, s.gid, s.mtime, s.redactions, s.captured_at, s.last_seen_at,"
        " s.superseded_at, s.gone_at, b.line_count, b.truncated"
        " FROM config_snapshots s JOIN config_blobs b ON b.sha256 = s.sha256"
        " WHERE s.server_id = %s AND s.path = %s"
        " ORDER BY s.captured_at DESC",
        (server_id, path),
    )
    if not rows:
        raise HTTPException(status_code=404, detail="not found")

    return {
        "path": path,
        "server_id": server_id,
        "versions": [
            {
                "snapshot_id": str(r["id"]),
                "sha256": r["sha256"],
                "size": r["size"],
                "mode": oct(r["mode"]),
                "uid": r["uid"],
                "gid": r["gid"],
                "mtime": r["mtime"].isoformat(),
                "redactions": r["redactions"],
                "captured_at": r["captured_at"].isoformat(),
                "last_seen_at": r["last_seen_at"].isoformat(),
                "current": r["superseded_at"] is None,
                "gone_at": r["gone_at"].isoformat() if r["gone_at"] else None,
                "line_count": r["line_count"],
                "truncated": r["truncated"],
            }
            for r in rows
        ],
    }


@router.get("/config-content")
def config_content(
    user: dict = Depends(require("servers", "read")),
    snapshot_id: str = Query(...),
) -> dict:
    """One version, in full. Redacted text, as captured."""
    row = _snapshot(snapshot_id, _scope(user))
    return {
        "snapshot_id": snapshot_id,
        "path": row["path"],
        "hostname": row["hostname"],
        "captured_at": row["captured_at"].isoformat(),
        "redactions": row["redactions"],
        "truncated": row["blob_truncated"],
        "content": row["content"],
    }


# ---------------------------------------------------------------------------
# what changed
# ---------------------------------------------------------------------------


@router.get("/config-diff")
def config_diff(
    user: dict = Depends(require("servers", "read")),
    before: str = Query(...),
    after: str = Query(...),
    context: int = Query(default=3, ge=0, le=40),
) -> dict:
    """
    Two snapshots, compared. They may be two versions on one host or the
    same file on two hosts -- the same answer serves both questions, and
    one endpoint is harder to get the scoping wrong in than two.
    """
    ids = _scope(user)
    a = _snapshot(before, ids)
    b = _snapshot(after, ids)

    return {
        "before": {
            "snapshot_id": before,
            "hostname": a["hostname"],
            "path": a["path"],
            "captured_at": a["captured_at"].isoformat(),
            "redactions": a["redactions"],
        },
        "after": {
            "snapshot_id": after,
            "hostname": b["hostname"],
            "path": b["path"],
            "captured_at": b["captured_at"].isoformat(),
            "redactions": b["redactions"],
        },
        # A diff across two different paths is legal and occasionally what
        # somebody wants -- sites-enabled/a against sites-enabled/b. Flagged
        # so the UI does not label it "changed".
        "same_path": a["path"] == b["path"],
        "truncated": bool(a["blob_truncated"] or b["blob_truncated"]),
        "diff": unified(a["content"], b["content"], b["path"], context),
        # The rules' reading of it, next to the raw diff rather than instead
        # of it: a rule that missed something has to be visible.
        "notable": notable_config_changes(
            a["content"], b["content"], b["path"]
        ),
    }


# ---------------------------------------------------------------------------
# who disagrees
# ---------------------------------------------------------------------------


@router.get("/config-paths")
def config_paths(
    user: dict = Depends(require("servers", "read")),
    only_drifted: bool = False,
) -> dict:
    """
    Every captured path, with how many hosts have it and how many distinct
    versions are live across them.

    `versions > 1` is drift. On a path that every host in a tier should
    share, that number is the whole screen: it is the question "are these
    machines actually the same?", which nothing in this system could
    previously answer at all.
    """
    ids = _scope(user)
    if not ids:
        return {"paths": []}

    rows = query(
        "SELECT s.path, count(DISTINCT s.server_id) AS hosts,"
        " count(DISTINCT s.sha256) AS versions,"
        " max(s.captured_at) AS last_change,"
        " count(*) FILTER (WHERE s.gone_at IS NOT NULL) AS gone"
        " FROM config_snapshots s"
        " WHERE s.server_id = ANY(%s) AND s.superseded_at IS NULL"
        " GROUP BY s.path ORDER BY count(DISTINCT s.sha256) DESC, s.path",
        (ids,),
    )
    out = [
        {
            "path": r["path"],
            "hosts": r["hosts"],
            "versions": r["versions"],
            "gone": r["gone"],
            "last_change": r["last_change"].isoformat(),
            "drifted": r["versions"] > 1,
        }
        for r in rows
    ]
    if only_drifted:
        out = [p for p in out if p["drifted"]]
    return {"paths": out}


@router.get("/config-drift")
def config_drift(
    user: dict = Depends(require("servers", "read")),
    path: str = Query(..., max_length=4096),
) -> dict:
    """
    One path across the fleet, grouped by what it actually says.

    Groups come back largest first, so the odd one out is at the bottom and
    its size says how odd it is. One host out of forty is a far stronger
    statement than twenty out of forty, and a list of hosts sorted by name
    would bury that.
    """
    ids = _scope(user)
    if not ids:
        return {"path": path, "groups": []}

    rows = query(
        "SELECT encode(s.sha256, 'hex') AS sha256, b.line_count, b.truncated,"
        " count(*) AS hosts,"
        " min(s.captured_at) AS oldest, max(s.captured_at) AS newest,"
        " array_agg(sv.hostname ORDER BY sv.hostname) AS hostnames,"
        " array_agg(s.id::text ORDER BY sv.hostname) AS snapshot_ids,"
        " bool_or(s.gone_at IS NOT NULL) AS any_gone"
        " FROM config_snapshots s"
        " JOIN config_blobs b ON b.sha256 = s.sha256"
        " JOIN servers sv ON sv.id = s.server_id"
        " WHERE s.path = %s AND s.server_id = ANY(%s)"
        "   AND s.superseded_at IS NULL AND s.gone_at IS NULL"
        " GROUP BY 1, 2, 3 ORDER BY count(*) DESC",
        (path, ids),
    )

    missing = query(
        "SELECT sv.hostname FROM servers sv"
        " WHERE sv.id = ANY(%s) AND NOT EXISTS ("
        "   SELECT 1 FROM config_snapshots s"
        "   WHERE s.server_id = sv.id AND s.path = %s"
        "     AND s.superseded_at IS NULL AND s.gone_at IS NULL)"
        " ORDER BY sv.hostname",
        (ids, path),
    )

    return {
        "path": path,
        "groups": [
            {
                "sha256": r["sha256"],
                "hosts": r["hosts"],
                "hostnames": r["hostnames"],
                "snapshot_ids": r["snapshot_ids"],
                "line_count": r["line_count"],
                "truncated": r["truncated"],
                "oldest": r["oldest"].isoformat(),
                "newest": r["newest"].isoformat(),
            }
            for r in rows
        ],
        # Hosts that have no live copy at all. Separated from the groups
        # because "this host disagrees" and "this host does not have the
        # file" are different findings and the second is easy to miss when
        # it is rendered as an empty group.
        "without_it": [r["hostname"] for r in missing],
    }
