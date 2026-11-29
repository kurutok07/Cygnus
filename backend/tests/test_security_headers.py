"""
Security headers, and specifically the one that was wrong.

The app-wide middleware used to ASSIGN Content-Security-Policy rather than
default it. That silently overwrote the stricter policy the report viewer sets
for itself — a document full of attacker-authored text was being served under
`script-src 'self'` instead of `default-src 'none'`, with nobody the wiser,
because the header was present and looked reasonable.

Escaping meant it was never exploitable. It also meant nothing would have
noticed. This is the test that notices.
"""
from __future__ import annotations

import pytest
from fastapi.responses import HTMLResponse
from fastapi.testclient import TestClient

from app.main import app

STRICT = "default-src 'none'; style-src 'unsafe-inline'"


@pytest.fixture(scope="module")
def client():
    # A probe route that sets its own policy, exactly as the report viewer
    # does. Registered here so the test needs no database.
    @app.get("/__test__/strict-csp")
    def _strict() -> HTMLResponse:
        return HTMLResponse(
            content="<p>hello</p>",
            headers={"Content-Security-Policy": STRICT},
        )

    return TestClient(app)


def test_a_route_may_set_a_stricter_policy_than_the_default(client):
    resp = client.get("/__test__/strict-csp")
    assert resp.headers["content-security-policy"] == STRICT, (
        "the app-wide middleware overwrote a route's own, stricter CSP"
    )


def test_the_strict_policy_actually_forbids_script(client):
    """
    Guards against the policy being 'set' but permissive. default-src 'none'
    with no script-src means no script from anywhere, inline included.
    """
    csp = client.get("/__test__/strict-csp").headers["content-security-policy"]
    assert "default-src 'none'" in csp
    assert "script-src" not in csp
    assert "unsafe-eval" not in csp


def test_routes_without_their_own_policy_still_get_the_default(client):
    csp = client.get("/healthz").headers["content-security-policy"]
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "object-src 'none'" in csp


def test_the_other_headers_are_always_applied(client):
    for path in ("/healthz", "/__test__/strict-csp"):
        h = client.get(path).headers
        assert h["x-content-type-options"] == "nosniff"
        assert h["x-frame-options"] == "DENY"
        assert h["referrer-policy"] == "no-referrer"


# ---------------------------------------------------------------------------
# client address handling
# ---------------------------------------------------------------------------


class _Req:
    """Enough of a Request for client_ip."""

    def __init__(self, client):
        self.client = client


class _Client:
    def __init__(self, host):
        self.host = host


def test_an_unusable_client_address_becomes_null_not_a_placeholder():
    """
    sessions.ip and audit_log.ip are both `inet`. The login path used to
    substitute the literal string "?" when the ASGI server supplied no client
    — which the spec permits — and that turned a missing address into a 500 on
    sign-in. NULL is the honest answer and the column already allows it.
    """
    from app.api.deps import client_ip

    assert client_ip(_Req(None)) is None
    assert client_ip(_Req(_Client(None))) is None
    assert client_ip(_Req(_Client(""))) is None
    assert client_ip(_Req(_Client("?"))) is None
    assert client_ip(_Req(_Client("testclient"))) is None
    assert client_ip(_Req(_Client("not an address"))) is None


def test_real_addresses_survive():
    from app.api.deps import client_ip

    assert client_ip(_Req(_Client("172.16.40.170"))) == "172.16.40.170"
    assert client_ip(_Req(_Client("::1"))) == "::1"
    assert client_ip(_Req(_Client("2001:db8::1"))) == "2001:db8::1"
