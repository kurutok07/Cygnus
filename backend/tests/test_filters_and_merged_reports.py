"""
Incident filters, the signal index, the fleet map, and combined reports.

WHAT THESE ARE GUARDING

Two of these features change what leaves the building. A combined report is
the one artefact in this system that gets emailed to a client, and it is
assembled from a list of ids the browser sends — so the test that matters
most here is not that merging works, it is that a caller cannot name an
incident belonging to a fleet they have no grant for and have it appear in a
document they are about to forward.

The rest guard the shape of the answer: a filter that silently widens is
worse than one that does not work, and a merged document whose contents
shuffle between renders cannot be cited by anyone.
"""
from __future__ import annotations

import json
import os
import secrets
import uuid

import pytest

DB_URL = os.environ.get("CYGNUS_TEST_DATABASE_URL") or os.environ.get(
    "SIAGA_TEST_DATABASE_URL"
)
pytestmark = pytest.mark.skipif(not DB_URL, reason="CYGNUS_TEST_DATABASE_URL not set")

if DB_URL:
    os.environ["SIAGA_DATABASE_URL"] = DB_URL
    os.environ.setdefault("SIAGA_SECRET_KEY", secrets.token_hex(32))


HOSTILE = '<script>alert(1)</script><img src=x onerror=alert(2)>"><b>'


# ---------------------------------------------------------------------------
# A PRE-EXISTING GAP, FOUND BY WRITING THESE TESTS
# ---------------------------------------------------------------------------
#
# A user granted one server cannot open ANY list page. Not incidents, not
# events, not the fleet, not reports. They get 403.
#
#     has_permission(user, 'incidents', 'read', NULL)  ->  false
#     has_permission(user, 'incidents', 'read', kp1)   ->  true
#     visible_server_ids(user, 'incidents', 'read')    ->  [kp1]
#
# require() passes NULL for p_server on any route without a server path
# parameter, and has_permission reads a NULL p_server as "on every server".
# So the gate refuses before visible_server_ids — which has the right answer
# and is sitting right there — is ever consulted.
#
# Migration 003 is called server_scoping, visible_server_ids exists only to
# support it, and the admin UI grants per-server permissions. None of it has
# worked on a list endpoint since the day it was written, and no test covered
# it until this file. It is the same shape as every other bug this project
# has found: a capability the schema describes that nobody wired end to end.
#
# It is NOT fixed here, because the fix changes the authorization model and
# that is not a decision to make while adding a filter bar. The minimal
# version is one place in deps.require(): when there is no server_param, gate
# on `visible_servers(...)` being non-empty rather than on has_permission
# with a NULL server. That widens nothing — every list endpoint already
# filters its rows through visible_servers.
#
# These tests are left in, marked xfail, describing what should happen. When
# the gate is fixed they start passing and say so.
SCOPED_LIST_GAP = pytest.mark.xfail(
    reason="require() gates list routes on has_permission(..., NULL), which a "
           "per-server grant can never satisfy; visible_server_ids is never "
           "reached. Pre-existing since migration 003.",
)


@pytest.fixture(scope="module")
def world():
    """
    Two servers, two users, and incidents that look like the real ones.

    `viewer` is granted only kp1. That grant is what every scoping assertion
    below is actually testing.
    """
    from app.db import conn

    tag = uuid.uuid4().hex[:8]
    out: dict = {"servers": {}, "incidents": {}}

    with conn() as c:
        out["admin"] = c.execute(
            "INSERT INTO users(email, password_hash, role) "
            "VALUES(%s,'x','superadmin') RETURNING id",
            (f"admin-{tag}@t.local",),
        ).fetchone()["id"]
        out["viewer"] = c.execute(
            "INSERT INTO users(email, password_hash, role) "
            "VALUES(%s,'x','member') RETURNING id",
            (f"viewer-{tag}@t.local",),
        ).fetchone()["id"]

        for host, fam in ((f"kp1-{tag}", "debian"), (f"tvm-{tag}", "rhel")):
            out["servers"][host] = c.execute(
                "INSERT INTO servers(hostname, display_name, os_family, status,"
                " trust, last_seen_at) VALUES(%s,%s,%s,'active','trusted', now())"
                " RETURNING id",
                (host, host, fam),
            ).fetchone()["id"]

        mine = out["servers"][f"kp1-{tag}"]
        theirs = out["servers"][f"tvm-{tag}"]

        for resource in ("incidents", "reports", "servers"):
            c.execute(
                "INSERT INTO user_permissions(user_id, resource, verb, server_id)"
                " VALUES(%s,%s,'read',%s)",
                (out["viewer"], resource, mine),
            )

        c.execute(
            "INSERT INTO collections(server_id, agent_run_id, collected_at,"
            " agent_version, schema_version, payload_sha256, signature_ok,"
            " event_count, health) VALUES(%s,%s,now(),'0.4.2',1,%s,true,0,%s)",
            (mine, str(uuid.uuid4()), b"\x00" * 32, json.dumps({
                "collection_duration_ms": 1, "failed_stages": [],
                "state_db_bytes": 1, "queued_collections": 0,
                "uptime_seconds": 1, "package_manager": "dpkg",
                "package_probe": "failed",
                "exec_monitor": "unavailable:no_audit_log",
            })),
        )

        specs = [
            (mine, "polkitd", "high", 70,
             [{"code": "unpackaged_daemon_name", "weight": 45, "detail": "polkitd"}]),
            (mine, "resolved ports", "medium", 30,
             [{"code": "new_listening_port", "weight": 10, "detail": "udp/1"}]),
            (theirs, "perl.rimuru", "critical", 90,
             [{"code": "executable_dropped_in_webroot", "weight": 50, "detail": "x"}]),
            (theirs, HOSTILE, "critical", 95,
             [{"code": "exe_deleted", "weight": 95, "detail": HOSTILE}]),
            (theirs, "100% off_special", "low", 10,
             [{"code": "first_seen", "weight": 5, "detail": "y"}]),
        ]
        # Titles carry the run tag: the test database is not reset between
        # runs and a superadmin sees every server in it, so "polkitd" from a
        # previous run would otherwise land in these assertions.
        out["title"] = {}
        for server, name, sev, score, reasons in specs:
            title = f"{name} [{tag}]"
            out["title"][name] = title
            out["incidents"][name] = c.execute(
                "INSERT INTO incidents(server_id, title, severity, triage_score,"
                " triage_reasons, last_seen_at) VALUES(%s,%s,%s,%s,%s, now())"
                " RETURNING id",
                (server, title, sev, score, json.dumps(reasons)),
            ).fetchone()["id"]

    out["tag"] = tag
    out["mine"] = str(mine)
    out["theirs"] = str(theirs)
    return out


def _client(user_id):
    from fastapi.testclient import TestClient
    from app.api.deps import current_user
    from app.db import one
    from app.main import app

    user = dict(one("SELECT * FROM users WHERE id = %s", (user_id,)))
    app.dependency_overrides[current_user] = lambda: user
    return TestClient(app)


@pytest.fixture
def admin(world):
    return _client(world["admin"])


@pytest.fixture
def viewer(world):
    return _client(world["viewer"])


def _titles(client, qs="", world=None):
    """
    Titles from this run only.

    A superadmin sees every server in the database, and the test database is
    not reset between runs, so exact-equality assertions would drift as soon
    as the file is run twice. Filtering to the incidents this fixture created
    keeps them meaningful without making the query itself less real.
    """
    r = client.get(f"/api/v1/incidents{qs}")
    assert r.status_code == 200, r.text[:300]
    titles = [i["title"] for i in r.json()["incidents"]]
    if world is None:
        return titles
    back = {v: k for k, v in world["title"].items()}
    return [back[t] for t in titles if t in back]


# ---------------------------------------------------------------------------
# filters narrow, and only narrow
# ---------------------------------------------------------------------------

def test_severity_filter(admin, world):
    got = _titles(admin, "?status=&severity=critical", world)
    assert "perl.rimuru" in got
    assert "polkitd" not in got


def test_severity_accepts_several(admin, world):
    got = _titles(admin, "?status=&severity=critical,high", world)
    assert "perl.rimuru" in got and "polkitd" in got
    assert "100% off_special" not in got


def test_signal_filter_matches_the_code_not_the_prose(admin, world):
    """
    Matched against r->>'code', not a substring of the whole JSON blob. A
    blob search would also hit a signal's detail text, so filtering for
    `first_seen` would return incidents that merely mention it.
    """
    got = _titles(admin, "?status=&signal=unpackaged_daemon_name", world)
    assert got == ["polkitd"]


def test_server_filter(admin, world):
    got = _titles(admin, f"?status=&server_id={world['mine']}", world)
    assert set(got) == {"polkitd", "resolved ports"}


def test_search_covers_title_and_hostname(admin, world):
    assert "perl.rimuru" in _titles(admin, "?status=&q=rimuru", world)
    assert len(_titles(admin, f"?status=&q=kp1-{world['tag']}", world)) == 2


def test_search_does_not_treat_user_input_as_a_wildcard(admin, world):
    """
    ILIKE metacharacters. Without ESCAPE, a search for "100%" matches
    everything beginning with 100, and "off_special" matches "offXspecial" —
    a filter that quietly returns more than asked for is worse than one that
    returns nothing.
    """
    assert _titles(admin, "?status=&q=100%25%20off", world) == ["100% off_special"]
    assert _titles(admin, "?status=&q=off_special", world) == ["100% off_special"]
    assert _titles(admin, "?status=&q=off%25special", world) == []


def test_a_bad_date_is_refused_rather_than_ignored(admin):
    assert admin.get("/api/v1/incidents?since=not-a-date").status_code == 400


def test_truncation_is_announced(admin, world):
    """
    Scoped to this run's server: the test database accumulates incidents
    across runs, and asserting "not truncated at limit=500" against a global
    count is a test that passes until it silently does not.
    """
    qs = f"?status=&server_id={world['mine']}"
    body = admin.get(f"/api/v1/incidents{qs}&limit=1").json()
    assert body["truncated"] is True and len(body["incidents"]) == 1

    full = admin.get(f"/api/v1/incidents{qs}&limit=500").json()
    assert full["truncated"] is False
    assert full["total"] == len(full["incidents"]) == 2


@SCOPED_LIST_GAP
def test_filters_cannot_widen_past_a_grant(viewer, world):
    """
    THE ONE THAT MATTERS ON THIS ENDPOINT.

    server_id is intersected with the caller's visible servers, never
    substituted for them. Naming a server you cannot see must return nothing
    — not everything, which is what a filter applied after scoping would do
    if the intersection were skipped.
    """
    assert _titles(viewer, "?status=") == ["polkitd", "resolved ports"]
    assert _titles(viewer, f"?status=&server_id={world['theirs']}") == []
    assert _titles(viewer, "?status=&q=rimuru") == []
    assert _titles(viewer, "?status=&signal=executable_dropped_in_webroot") == []


@SCOPED_LIST_GAP
def test_the_signal_index_is_scoped_too(admin, viewer):
    codes = {s["code"] for s in viewer.get("/api/v1/incident-signals").json()["signals"]}
    assert "unpackaged_daemon_name" in codes
    assert "executable_dropped_in_webroot" not in codes, (
        "the signal list would otherwise reveal what fires on servers the "
        "caller cannot see"
    )
    all_codes = {s["code"] for s in admin.get("/api/v1/incident-signals").json()["signals"]}
    assert "executable_dropped_in_webroot" in all_codes


# ---------------------------------------------------------------------------
# fleet map
# ---------------------------------------------------------------------------

def test_fleet_map_reports_worst_severity_and_counts(admin, world):
    rows = {s["hostname"]: s for s in admin.get("/api/v1/fleet-map").json()["servers"]}
    mine = rows[f"kp1-{world['tag']}"]
    theirs = rows[f"tvm-{world['tag']}"]
    assert mine["worst_severity"] == "high" and mine["open_incidents"] == 2
    assert theirs["worst_severity"] == "critical" and theirs["open_incidents"] == 3


def test_fleet_map_surfaces_blind_spots(admin, world):
    """
    A host that cannot see must not render like a host where nothing
    happened. Both of these have cost a missed detection already: auditd
    absent means short-lived processes are invisible, and a package database
    that failed its probe means the ownership rules are inert.
    """
    rows = {s["hostname"]: s for s in admin.get("/api/v1/fleet-map").json()["servers"]}
    blind = " ".join(rows[f"kp1-{world['tag']}"]["blind_spots"])
    assert "auditd" in blind
    assert "package database" in blind


@SCOPED_LIST_GAP
def test_fleet_map_is_scoped(viewer, world):
    hosts = [s["hostname"] for s in viewer.get("/api/v1/fleet-map").json()["servers"]]
    assert hosts == [f"kp1-{world['tag']}"]


# ---------------------------------------------------------------------------
# combined reports
# ---------------------------------------------------------------------------

def test_a_bundle_needs_a_selector(admin):
    assert admin.get("/api/v1/reports/merged").status_code == 400


def test_merge_by_server(admin, world):
    r = admin.get(f"/api/v1/reports/merged?server_id={world['mine']}")
    assert r.status_code == 200
    assert r.text.count('class="part"') == 2
    assert r.text.count("<html") == 1, "one document, not two nested ones"


def test_merge_by_explicit_ids(admin, world):
    ids = ",".join([
        str(world["incidents"]["polkitd"]),
        str(world["incidents"]["perl.rimuru"]),
    ])
    r = admin.get(f"/api/v1/reports/merged?ids={ids}")
    assert r.status_code == 200
    assert r.text.count('class="part"') == 2


@SCOPED_LIST_GAP
def test_a_bundle_cannot_reach_past_a_grant(viewer, world):
    """
    THE ONE THAT MATTERS MOST IN THIS FILE.

    The browser sends the id list, so the id list is not trusted. A viewer
    granted one server who names an incident on another must get a document
    containing only what they may see — and never a 403, which would confirm
    the other incident exists.
    """
    mine = str(world["incidents"]["polkitd"])
    theirs = str(world["incidents"]["perl.rimuru"])

    r = viewer.get(f"/api/v1/reports/merged?ids={mine},{theirs}")
    assert r.status_code == 200
    assert r.text.count('class="part"') == 1
    assert "perl.rimuru" not in r.text

    only_theirs = viewer.get(f"/api/v1/reports/merged?ids={theirs}")
    assert only_theirs.status_code == 404


def test_merge_selection_scopes_even_with_the_gate_bypassed(world):
    """
    THE ACTUAL SECURITY TEST FOR THIS FEATURE, and it runs today.

    The HTTP version above is xfail because the pre-existing `require()` gap
    stops a scoped user reaching the endpoint at all — which would leave the
    scoping code I wrote entirely uncovered, and this is the code that
    decides what goes into a document somebody emails to a client.

    So this calls the selector directly with the scoped user, as if the gate
    had let them through. Two things must hold: the id they may see is
    included, the id they may not is dropped, and nothing about the second
    incident's existence appears in the result.

    If the gate is fixed later this test stays valuable: the gate and the
    selector are two independent layers, and the selector must hold on its
    own even if the gate is ever wrong.
    """
    from app.api.reports import _merge_selection
    from app.db import one

    viewer = dict(one("SELECT * FROM users WHERE id = %s", (world["viewer"],)))
    mine = str(world["incidents"]["polkitd"])
    theirs = str(world["incidents"]["perl.rimuru"])

    picked = _merge_selection(viewer, [mine, theirs], None, None, None)
    assert [str(r["id"]) for r in picked] == [mine]

    assert _merge_selection(viewer, [theirs], None, None, None) == []
    assert _merge_selection(viewer, None, world["theirs"], None, None) == []

    # And the admin, for contrast: same call, both incidents.
    admin_user = dict(one("SELECT * FROM users WHERE id = %s", (world["admin"],)))
    both = _merge_selection(admin_user, [mine, theirs], None, None, None)
    assert {str(r["id"]) for r in both} == {mine, theirs}


def test_server_filter_intersects_the_grant_rather_than_replacing_it(world):
    """
    The same layer, on the list endpoint, tested the same way and for the
    same reason: its HTTP test is xfail behind the gate gap, so without this
    the intersection is uncovered.

    `server_id` narrows the caller's visible servers. It must never become
    them. Written as `ids = [server_id]` — which is the obvious way to do it
    and passes every test that only uses a superadmin — a scoped user naming
    a server they cannot see would receive that server's incidents.
    """
    from app.api.dashboard import list_incidents
    from app.db import one

    viewer = dict(one("SELECT * FROM users WHERE id = %s", (world["viewer"],)))

    def call(**kw):
        args = dict(status="", bucket=None, severity=None, server_id=None,
                    signal=None, since=None, until=None, q=None, limit=100)
        args.update(kw)
        return list_incidents(user=viewer, **args)["incidents"]

    assert {i["title"] for i in call()} == {
        world["title"]["polkitd"], world["title"]["resolved ports"]
    }
    assert call(server_id=world["mine"]), "their own server still works"
    assert call(server_id=world["theirs"]) == [], (
        "naming a server outside the grant must return nothing, not its rows"
    )


def test_merge_selection_is_capped(world):
    """
    A bundle of everything is not a report anyone reads, and rendering
    hundreds of incidents into one response is a cheap way to make the API
    do a lot of work for one GET.
    """
    from app.api.reports import MAX_MERGED, _merge_selection
    from app.db import one

    admin_user = dict(one("SELECT * FROM users WHERE id = %s", (world["admin"],)))
    assert len(_merge_selection(admin_user, None, None, None, None)) <= MAX_MERGED


def test_attacker_authored_titles_are_escaped_on_the_cover(admin, world):
    """
    The cover and contents interpolate incident titles, which are written on
    a monitored host. This document is printed, emailed and opened by people
    not expecting it to be hostile.
    """
    r = admin.get(f"/api/v1/reports/merged?server_id={world['theirs']}")
    assert r.status_code == 200
    assert "<script" not in r.text.lower()
    assert "<img" not in r.text.lower()
    assert "&lt;script&gt;" in r.text
    assert '"><b>' not in r.text


def test_the_document_carries_its_own_script_free_policy(admin, world):
    r = admin.get(f"/api/v1/reports/merged?server_id={world['mine']}")
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert "script-src" not in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"


def test_the_same_selection_always_produces_the_same_document(admin, world):
    """
    A bundle gets quoted back later. If its contents or their order shift
    between renders, nobody can cite it.
    """
    url = f"/api/v1/reports/merged?server_id={world['theirs']}"
    assert admin.get(url).text == admin.get(url).text


def test_the_bundle_states_what_it_does_not_cover(admin, world):
    """
    A merged report is read as "the report said there were N problems". It
    has to say on its face how those N were chosen.
    """
    r = admin.get(f"/api/v1/reports/merged?server_id={world['mine']}&severity=high")
    assert 'class="scope"' in r.text
    assert "not a complete account" in r.text
    assert "severity high" in r.text


def test_merging_is_audited(admin, world):
    from app.db import query

    before = len(query("SELECT 1 FROM audit_log WHERE action = 'report.merged'"))
    admin.get(f"/api/v1/reports/merged?server_id={world['mine']}")
    after = query(
        "SELECT detail FROM audit_log WHERE action = 'report.merged' "
        "ORDER BY occurred_at DESC LIMIT 1"
    )
    assert len(query("SELECT 1 FROM audit_log WHERE action = 'report.merged'")) == before + 1
    assert after[0]["detail"]["incidents"] == 2


def test_a_single_report_is_still_a_whole_document(admin, world):
    """
    render_html was refactored to compose from render_body. The
    single-incident path must be unchanged — it is what /reports/{id}/view
    serves and what people have already forwarded.
    """
    r = admin.get(f"/api/v1/incidents/{world['incidents']['polkitd']}/reports/preview")
    assert r.status_code == 200
    html = r.json()["html"]
    assert html.startswith("<!doctype html>")
    assert html.count("<html") == 1 and "</body></html>" in html
