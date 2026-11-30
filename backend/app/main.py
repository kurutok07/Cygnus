"""Cygnus control plane."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.responses import JSONResponse

from .api import (actions, admin, analysis, auth, cases, configs,
                  dashboard, entities, findings, ingest, reports,
                  stream, timeline)

app = FastAPI(
    title="Cygnus",
    version="0.1.0",
    description="LLM-assisted server incident response.",
)

app.include_router(ingest.router)
app.include_router(auth.router)
app.include_router(dashboard.router)
app.include_router(analysis.router)
app.include_router(reports.router)
app.include_router(admin.router)
app.include_router(stream.router)
app.include_router(actions.router)
app.include_router(findings.router)
app.include_router(entities.router)
app.include_router(timeline.router)
app.include_router(cases.router)
app.include_router(configs.router)


@app.get("/healthz")
def healthz() -> dict:
    return {"ok": True}


@app.middleware("http")
async def security_headers(request, call_next):
    """
    The dashboard controls a fleet, and much of what it renders is text an
    attacker wrote on a monitored server. CSP is the backstop for the one
    place React will not save you: the markdown renderer in the report viewer.
    """
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"

    # setdefault, not assignment.
    #
    # A route that already set its own policy has a stricter one and a reason
    # for it: the report viewer serves a document full of attacker-authored
    # text under "default-src 'none'", which needs no script, no network and
    # no framing at all. Overwriting that with the app-wide policy would have
    # silently relaxed it back to script-src 'self' — which is what this
    # middleware used to do, and what the report endpoint's own test caught.
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
        "base-uri 'none'; form-action 'self'; object-src 'none'",
    )
    return response
