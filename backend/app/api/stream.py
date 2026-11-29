"""
Server-sent events, so the dashboard stops lying about being current.

THE PROBLEM THIS SOLVES
-----------------------
Every page fetched once on mount and never again. That makes the console's
failure mode silence: it shows stale data confidently, and an operator cannot
tell "nothing happened" from "something happened and I did not notice". On the
first live deployment this cost an afternoon — an analysis had completed and
the panel had no idea, so the provider looked broken when it was not.

For a console watching a live compromise, confidently stale is the wrong
default.

WHY SSE AND NOT WEBSOCKETS
--------------------------
EventSource sends cookies natively. The session is an httpOnly cookie, so a
WebSocket would need either a token in JavaScript's reach — which is exactly
what the same-origin design exists to avoid — or a separate handshake. SSE is
also one-directional, which is all this needs: the server says something
changed, the client re-fetches through the normal permission-checked endpoints.

WHY POLLING INSIDE THE STREAM
-----------------------------
This polls Postgres every few seconds and emits only when a watermark moves.
LISTEN/NOTIFY would be genuinely push-based, but it needs a dedicated
connection held open per subscriber and a NOTIFY in every writer. At one
instance and a handful of operators that is a worse trade than six indexed
aggregates every three seconds. The client cannot tell the difference.

WHAT IT SENDS
-------------
Watermarks, never content. The stream says "incidents changed"; the client
re-fetches /incidents, which applies permissions as usual. That means the
stream can never leak a row the caller could not already read, and it stays
correct if an endpoint's scoping changes.
"""
from __future__ import annotations

import asyncio
import json
import os
import time

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse
from starlette.concurrency import run_in_threadpool

from ..db import one
from .deps import current_user, visible_servers

router = APIRouter(prefix="/api/v1", tags=["stream"])

POLL_SECONDS = float(os.environ.get("SIAGA_STREAM_POLL", "3"))

# Recycle the connection periodically. EventSource reconnects on its own, and
# a bounded lifetime means a wedged proxy or a leaked task cannot hold a
# connection open indefinitely.
MAX_LIFETIME = float(os.environ.get("SIAGA_STREAM_LIFETIME", "900"))

# How long the browser waits before reconnecting, in milliseconds.
RETRY_MS = 5000


def _watermarks(user: dict) -> dict:
    """
    One round trip for everything the dashboard watches.

    Scoped to the caller's visible servers, so two operators with different
    grants get different watermarks and neither learns that the other's
    servers exist.
    """
    ids = visible_servers(user, "servers", "read")
    row = one(
        "SELECT"
        " (SELECT count(*) FROM incidents"
        "    WHERE closed_at IS NULL AND server_id = ANY(%s)) AS open_incidents,"
        " (SELECT max(last_seen_at) FROM incidents WHERE server_id = ANY(%s)) AS incidents_at,"
        " (SELECT max(created_at)   FROM analyses  WHERE server_id = ANY(%s)) AS analyses_at,"
        " (SELECT max(created_at)   FROM reports   WHERE server_id = ANY(%s)) AS reports_at,"
        " (SELECT max(id)           FROM events    WHERE server_id = ANY(%s)) AS max_event,"
        " (SELECT max(last_seen_at) FROM servers   WHERE id        = ANY(%s)) AS servers_at",
        (ids, ids, ids, ids, ids, ids),
    ) or {}

    def stamp(value) -> str | None:
        return value.isoformat() if hasattr(value, "isoformat") else value

    return {
        "open_incidents": row.get("open_incidents") or 0,
        "incidents_at": stamp(row.get("incidents_at")),
        "analyses_at": stamp(row.get("analyses_at")),
        "reports_at": stamp(row.get("reports_at")),
        "max_event": row.get("max_event") or 0,
        "servers_at": stamp(row.get("servers_at")),
    }


async def _frames(request: Request, user: dict):
    started = time.monotonic()
    previous: dict | None = None

    yield f"retry: {RETRY_MS}\n\n".encode()

    while True:
        if await request.is_disconnected():
            return
        if time.monotonic() - started > MAX_LIFETIME:
            # Say goodbye politely; EventSource will reconnect by itself.
            yield b"event: bye\ndata: {}\n\n"
            return

        try:
            # The pool is synchronous, so this must not run on the event loop.
            marks = await run_in_threadpool(_watermarks, user)
        except Exception:
            # A database blip must not kill the stream. The client keeps its
            # last known state and we try again on the next tick.
            yield b": error\n\n"
            await asyncio.sleep(POLL_SECONDS)
            continue

        if marks != previous:
            previous = marks
            yield f"event: tick\ndata: {json.dumps(marks)}\n\n".encode()
        else:
            # A comment frame. Keeps proxies and load balancers from deciding
            # an idle connection is dead.
            yield b": keepalive\n\n"

        await asyncio.sleep(POLL_SECONDS)


@router.get("/stream")
async def stream(request: Request, user: dict = Depends(current_user)) -> StreamingResponse:
    return StreamingResponse(
        _frames(request, user),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-store",
            # Nginx honours this; Caddy is told separately in the Caddyfile.
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )
