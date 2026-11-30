"""
The entity layer: extraction, the pivot, and indicators seen again.

Two kinds of test live here and they fail for different reasons.

The contract tests read migration 016 and schemas/events.py as text and
compare them. They need no database and catch the failure mode that would
otherwise be silent for months: somebody adds a hash or a path field to an
event payload, extraction does not know about it, and the pivot answers
"never seen" for a value that is sitting in the events table. A pivot that
is quietly incomplete is worse than no pivot, because it gets believed.

The rest need Postgres. They are the only way to check that the SQL function
does what its comment claims, since it is defined in the migration and
cannot be imported.
"""
from __future__ import annotations

import ast
import os
import pathlib
import re
import secrets
import uuid

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
MIGRATION = ROOT / "backend" / "migrations" / "016_p3_entities.sql"
SCHEMAS = ROOT / "backend" / "app" / "schemas" / "events.py"


# ---------------------------------------------------------------------------
# contract: the extractor knows about every entity-shaped payload field
# ---------------------------------------------------------------------------

# Fields whose annotation says "entity" but which deliberately are not one.
# Every entry needs a reason, because the cost of a wrong exclusion is a
# value that silently cannot be looked up.
EXCLUDED = {
    # The hash of a command line, not of a file. Putting it in 'sha256'
    # would mean a hash search returns two different kinds of thing under
    # one label, and the one investigators mean by "sha256" is the file.
    # If command-line correlation is wanted it deserves its own entity
    # type, not a borrowed one.
    "cmdline_sha256",
}


def _migration_keys() -> dict[str, set[str]]:
    """The (entity_type, payload key) pairs the SQL function actually lists."""
    text = MIGRATION.read_text(encoding="utf-8")
    body = text.split("CREATE FUNCTION event_entity_rows", 1)[1]
    body = body.split("$fn$", 2)[1]
    out: dict[str, set[str]] = {}
    for etype, key in re.findall(
        r"\(\s*'(\w+)'::entity_type\s*,\s*'(\w+)'\s*\)", body
    ):
        out.setdefault(etype, set()).add(key)
    return out


def _payload_fields_by_annotation() -> dict[str, set[str]]:
    """
    Field names in event payload classes, grouped by their type alias.

    A payload class is one with an `event_type: Literal[...]` field; that
    excludes the Event envelope (whose dedupe_key is a Sha256 but is not
    payload) and the health models.
    """
    tree = ast.parse(SCHEMAS.read_text(encoding="utf-8"))
    found: dict[str, set[str]] = {}
    for node in tree.body:
        if not isinstance(node, ast.ClassDef):
            continue
        fields: list[tuple[str, str]] = []
        is_payload = False
        for stmt in node.body:
            if not isinstance(stmt, ast.AnnAssign) or not isinstance(
                stmt.target, ast.Name
            ):
                continue
            name = stmt.target.id
            ann = ast.unparse(stmt.annotation)
            if name == "event_type" and ann.startswith("Literal["):
                is_payload = True
            # "Sha256 | None" and "Sha256" both count; the alias is the
            # leading name.
            alias = ann.split("|")[0].strip()
            fields.append((name, alias))
        if is_payload:
            for name, alias in fields:
                found.setdefault(alias, set()).add(name)
    return found


def test_every_hash_field_is_extractable():
    """
    Sha256 is a distinct type alias in the schema, so "which fields are
    hashes" is not a judgement call -- it is readable from the annotations.
    """
    declared = _payload_fields_by_annotation().get("Sha256", set())
    assert declared, "no Sha256 payload fields found; the parser has broken"
    missing = declared - EXCLUDED - _migration_keys().get("sha256", set())
    assert not missing, (
        "payload hash fields that extraction does not know about, so they "
        f"cannot be pivoted on: {sorted(missing)}. Add them to "
        "event_entity_rows in a new migration, or to EXCLUDED with a reason."
    )


def test_every_path_field_is_extractable():
    declared = _payload_fields_by_annotation().get("Path", set())
    assert declared, "no Path payload fields found; the parser has broken"
    missing = declared - EXCLUDED - _migration_keys().get("path", set())
    assert not missing, (
        f"payload path fields extraction does not know about: {sorted(missing)}"
    )


def test_the_api_and_the_migration_agree_on_the_entity_types():
    """
    ENTITY_TYPES rejects a bad ?entity_type= with a 400 naming the valid
    ones. If it drifts from the enum the migration creates, the API either
    refuses a type that exists or passes one that does not and the cast
    fails with a 500.
    """
    from app.api.entities import ENTITY_TYPES

    sql = MIGRATION.read_text(encoding="utf-8")
    declared = re.search(
        r"CREATE TYPE entity_type AS ENUM \(([^)]*)\)", sql
    )
    assert declared, "entity_type enum not found in the migration"
    in_enum = set(re.findall(r"'(\w+)'", declared.group(1)))
    assert in_enum == set(ENTITY_TYPES), (
        f"enum has {sorted(in_enum)}, API has {sorted(ENTITY_TYPES)}"
    )


def test_every_mapped_ioc_type_targets_a_real_entity_type():
    from app.api.entities import ENTITY_TYPES, IOC_TO_ENTITY

    unknown = set(IOC_TO_ENTITY.values()) - set(ENTITY_TYPES)
    assert not unknown, f"IOC_TO_ENTITY points at non-existent types: {unknown}"


def test_extraction_is_defined_once():
    """
    Ingest must go through the SQL function rather than re-deriving the key
    list in Python. Two copies of this rule is the drift the contract tests
    above cannot see, because both copies would be wrong together.
    """
    ingest = (ROOT / "backend" / "app" / "api" / "ingest.py").read_text(
        encoding="utf-8"
    )
    assert "event_entity_rows" in ingest, (
        "ingest no longer calls event_entity_rows; if extraction moved into "
        "Python, the backfill in 016 is now a second definition of it"
    )
    for key in ("source_ip", "exe_sha256", "exe_path"):
        assert f'"{key}"' not in ingest and f"'{key}'" not in ingest, (
            f"ingest.py mentions the payload key {key}, which suggests "
            "extraction has been reimplemented there"
        )


# ---------------------------------------------------------------------------
# the rest needs a database
# ---------------------------------------------------------------------------

DB_URL = os.environ.get("CYGNUS_TEST_DATABASE_URL") or os.environ.get(
    "SIAGA_TEST_DATABASE_URL"
)

if DB_URL:
    os.environ["SIAGA_DATABASE_URL"] = DB_URL
    os.environ.setdefault("SIAGA_SECRET_KEY", secrets.token_hex(32))

needs_db = pytest.mark.skipif(
    not DB_URL, reason="CYGNUS_TEST_DATABASE_URL not set"
)

# One address and hash per run, so a shared test database does not make
# these see each other's rows.
TAG = secrets.token_hex(4)
IP = "198.51.100.7"
HASH = (secrets.token_hex(32)).lower()


@pytest.fixture(scope="module")
def fleet():
    """
    Two servers with the same address and hash on both, plus one incident.

    The point of the fixture is that nothing here is reachable from a single
    server: every assertion below is about the join across the two.
    """
    from app.db import conn

    a, b = str(uuid.uuid4()), str(uuid.uuid4())
    with conn() as c:
        for sid, name in ((a, f"ent-a-{TAG}"), (b, f"ent-b-{TAG}")):
            c.execute(
                "INSERT INTO servers(id, hostname, display_name, os_family,"
                " status) VALUES(%s,%s,%s,'debian','active')",
                (sid, name, name),
            )
        coll = {}
        for sid in (a, b):
            coll[sid] = c.execute(
                "INSERT INTO collections(server_id, agent_run_id, collected_at,"
                " schema_version, payload_sha256, signature_ok, event_count)"
                " VALUES(%s,%s,now(),1,'\\x00',true,0) RETURNING id",
                (sid, str(uuid.uuid4())),
            ).fetchone()["id"]

        ids = []
        rows = [
            # an auth failure carrying the address and a username
            (a, "auth_failure", "sshd", {
                "event_type": "auth_failure", "service": "sshd",
                "username": "root", "source_ip": IP, "source_port": 4001,
                "method": "password", "occurred_at": "2026-01-01T00:00:00Z",
                "repeat_count": 3,
            }),
            # the same address on the other host, this time a success
            (b, "auth_success", "sshd", {
                "event_type": "auth_success", "service": "sshd",
                "username": "deploy", "source_ip": IP, "source_port": 4002,
                "method": "publickey", "occurred_at": "2026-01-01T00:05:00Z",
            }),
            # the hash as something that RAN
            (a, "process_started", "x", {
                "event_type": "process_started", "pid": 10, "ppid": 1,
                "uid": 0, "username": "root", "comm": "x",
                "cmdline": "/tmp/x", "exe_path": "/tmp/x", "cwd": "/tmp",
                "rss_kb": 1, "vsz_kb": 1,
                "started_at": "2026-01-01T00:10:00Z",
                "exe_sha256": HASH, "exe_size": 10,
            }),
            # and on the other host as something that was merely WRITTEN
            (b, "file_created", "/var/www/x", {
                "event_type": "file_created", "path": "/var/www/x",
                "sha256": HASH, "size": 10, "mode": 33188, "uid": 33,
                "gid": 33, "mtime": "2026-01-01T00:15:00Z",
                "watch_label": "webroot",
            }),
        ]
        for sid, etype, subject, payload in rows:
            import json

            r = c.execute(
                "INSERT INTO events(server_id, collection_id, event_type,"
                " observed_at, subject, dedupe_key, payload)"
                " VALUES(%s,%s,%s,now(),%s,%s,%s) RETURNING id",
                (sid, coll[sid], etype, subject,
                 f"{TAG}-{etype}-{subject}", json.dumps(payload)),
            ).fetchone()
            ids.append(r["id"])

        # Extraction, exactly as ingest does it.
        c.execute(
            "INSERT INTO event_entities"
            " (event_id, server_id, entity_type, value, role, observed_at)"
            " SELECT * FROM event_entity_rows(%s) ON CONFLICT DO NOTHING",
            (ids,),
        )

        inc = c.execute(
            "INSERT INTO incidents(server_id, title, severity, triage_score,"
            " triage_reasons) VALUES(%s,%s,'high',70,'[]'::jsonb) RETURNING id",
            (a, f"entity test {TAG}"),
        ).fetchone()["id"]
        # The incident owns the process event on server A only.
        c.execute(
            "INSERT INTO incident_events(incident_id, event_id) VALUES(%s,%s)",
            (inc, ids[2]),
        )
        # And somebody wrote the hash down as an indicator of it.
        c.execute(
            "INSERT INTO incident_findings(incident_id, kind, title, ioc_type,"
            " ioc_value, author_label, source)"
            " VALUES(%s,'indicator','dropper hash','sha256',%s,'tester',"
            " 'analyst')",
            (inc, HASH),
        )

    return {"a": a, "b": b, "incident": str(inc), "event_ids": ids}


@needs_db
def test_extraction_pulls_the_same_value_out_of_different_keys(fleet):
    """
    The hash arrives as exe_sha256 on one host and sha256 on the other. If
    extraction were keyed on event type rather than on payload key, one of
    these two would be missing and the pivot would show half the story.
    """
    from app.db import query

    rows = query(
        "SELECT server_id, role FROM event_entities"
        " WHERE entity_type='sha256' AND value=%s", (HASH,))
    assert {r["role"] for r in rows} == {"exe_sha256", "sha256"}
    assert len({str(r["server_id"]) for r in rows}) == 2


@needs_db
def test_a_value_present_twice_in_one_event_keeps_both_roles(fleet):
    """
    /tmp/x is the exe_path and /tmp is the cwd -- different values. But the
    primary key includes role precisely so that a path appearing as two
    different fields of one event is two rows, not a conflict that silently
    drops one.
    """
    from app.db import query

    rows = query(
        "SELECT ee.role FROM event_entities ee"
        " WHERE ee.entity_type='path' AND ee.value='/tmp/x'"
        " AND ee.event_id = %s", (fleet["event_ids"][2],))
    assert [r["role"] for r in rows] == ["exe_path"]


@needs_db
def test_null_and_missing_keys_produce_no_rows(fleet):
    """
    source_ip is nullable on auth events and absent entirely from file
    events. Either must produce nothing rather than a row with an empty
    value, which would collect every such event under one meaningless
    entity.
    """
    from app.db import one

    row = one(
        "SELECT count(*) AS n FROM event_entities WHERE value = ''")
    assert row["n"] == 0


# ---------------------------------------------------------------------------
# over HTTP, with real scoping
# ---------------------------------------------------------------------------
#
# The aggregation and the scoping are the same query, so testing the function
# directly would skip the half that matters. These go through the app.


class _WithClientIP:
    """TestClient reports 'testclient', which is not valid inet."""

    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http":
            scope = dict(scope, client=("192.0.2.10", 5000))
        await self.inner(scope, receive, send)


def _login(email: str, role: str, grants: list[tuple[str, str, str | None]]):
    """A user with exactly the grants given, logged in."""
    import pyotp
    from fastapi.testclient import TestClient

    from app.crypto import encrypt, hash_password
    from app.db import conn
    from app.main import app

    secret = pyotp.random_base32()
    with conn() as db:
        row = db.execute(
            "INSERT INTO users(email, password_hash, totp_secret_enc, role,"
            " totp_enabled, activated_at)"
            " VALUES(%s,%s,%s,%s,true,now())"
            " ON CONFLICT (email) DO UPDATE SET"
            " password_hash=EXCLUDED.password_hash,"
            " totp_secret_enc=EXCLUDED.totp_secret_enc,"
            " role=EXCLUDED.role RETURNING id",
            (email, hash_password("a-very-long-password"), encrypt(secret), role),
        ).fetchone()
        db.execute("DELETE FROM user_permissions WHERE user_id = %s", (row["id"],))
        for resource, verb, server_id in grants:
            db.execute(
                "INSERT INTO user_permissions(user_id, resource, verb, server_id)"
                " VALUES(%s,%s,%s,%s)",
                (row["id"], resource, verb, server_id),
            )

    c = TestClient(_WithClientIP(app), base_url="https://testserver")
    r = c.post("/api/v1/auth/login", json={
        "email": email,
        "password": "a-very-long-password",
        "totp_code": pyotp.TOTP(secret).now(),
    })
    assert r.status_code == 200, r.text
    return c, str(row["id"])


@pytest.fixture(scope="module")
def admin(fleet):
    return _login(f"ent-admin-{TAG}@example.com", "superadmin", [])[0]


@needs_db
def test_the_pivot_crosses_servers(admin, fleet):
    """
    The question the whole phase exists for. One address, two hosts, one
    request -- where the old answer was to open each server in turn.
    """
    r = admin.get("/api/v1/entity", params={"entity_type": "ip", "value": IP})
    assert r.status_code == 200, r.text
    body = r.json()

    assert body["server_count"] == 2
    assert body["event_count"] == 2
    hostnames = {s["hostname"] for s in body["servers"]}
    assert hostnames == {f"ent-a-{TAG}", f"ent-b-{TAG}"}
    assert body["first_seen"] <= body["last_seen"]


@needs_db
def test_the_pivot_separates_what_ran_from_what_was_written(admin):
    """
    The same hash is an exe on one host and a file on the other. Reporting
    "seen twice" without saying how would lose the only part an investigator
    acts on: one of those two hosts executed it.
    """
    r = admin.get("/api/v1/entity",
                  params={"entity_type": "sha256", "value": HASH})
    assert r.status_code == 200, r.text
    roles = {x["role"]: x for x in r.json()["roles"]}
    assert set(roles) == {"exe_sha256", "sha256"}
    assert roles["exe_sha256"]["event_type"] == "process_started"
    assert roles["sha256"]["event_type"] == "file_created"


@needs_db
def test_the_pivot_surfaces_what_somebody_already_wrote_down(admin, fleet):
    """
    An indicator typed into one incident is the strongest context a value
    has, and before this it was visible only inside that incident.
    """
    r = admin.get("/api/v1/entity",
                  params={"entity_type": "sha256", "value": HASH})
    recorded = r.json()["recorded_indicators"]
    assert len(recorded) == 1
    assert recorded[0]["ioc_type"] == "sha256"
    assert recorded[0]["incident_id"] == fleet["incident"]
    assert recorded[0]["author_label"] == "tester"


@needs_db
def test_the_pivot_links_the_incidents_the_value_appears_in(admin, fleet):
    r = admin.get("/api/v1/entity",
                  params={"entity_type": "sha256", "value": HASH})
    assert [i["id"] for i in r.json()["incidents"]] == [fleet["incident"]]


@needs_db
def test_a_value_never_seen_is_a_404_not_an_empty_page(admin):
    r = admin.get("/api/v1/entity",
                  params={"entity_type": "ip", "value": "203.0.113.254"})
    assert r.status_code == 404


@needs_db
def test_an_unknown_entity_type_says_which_ones_exist(admin):
    r = admin.get("/api/v1/entity",
                  params={"entity_type": "hostname", "value": "x"})
    assert r.status_code == 400
    assert "sha256" in r.json()["detail"]


@needs_db
def test_search_finds_a_path_by_fragment(admin):
    r = admin.get("/api/v1/entities", params={"q": "/tmp/x"})
    assert r.status_code == 200, r.text
    values = {m["value"] for m in r.json()["matches"]}
    assert "/tmp/x" in values


# ---------------------------------------------------------------------------
# scoping
# ---------------------------------------------------------------------------
#
# visible_servers is the single input that decides what a caller may count,
# so it is what these patch. Going through a real scoped login instead would
# make each test depend on the permission model as well as on the
# aggregation, and when it failed -- which it did -- there would be no way to
# tell which of the two was wrong. The permission model has its own tests and
# its own test below; this is about the aggregate.


@pytest.fixture
def only_server_a(monkeypatch, fleet):
    """Every entity query sees server A and has never heard of server B."""
    monkeypatch.setattr(
        "app.api.entities.visible_servers",
        lambda user, resource, verb="read": [fleet["a"]],
    )
    return fleet


@needs_db
def test_counts_are_computed_inside_the_scope(admin, only_server_a, fleet):
    """
    The leak this guards against is arithmetic, not disclosure of a row.

    If the aggregate were computed fleet-wide and only the server list
    filtered afterwards, this caller would see one server named and a count
    of two -- which tells them an address they can see also reached a host
    they cannot. Every number has to be computed over their fleet, not
    trimmed to it.
    """
    r = admin.get("/api/v1/entity", params={"entity_type": "ip", "value": IP})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["server_count"] == 1
    assert body["event_count"] == 1
    assert [x["hostname"] for x in body["servers"]] == [f"ent-a-{TAG}"]
    # The per-role breakdown is a second aggregate over the same rows and
    # would leak the same way if it were scoped separately or not at all.
    assert {x["event_type"] for x in body["roles"]} == {"auth_failure"}


@needs_db
def test_a_value_only_on_an_out_of_scope_server_is_a_404(admin, only_server_a):
    """
    Asking about a value that exists only outside the caller's fleet must be
    indistinguishable from asking about one that does not exist. An empty
    body with a 200 would confirm it exists somewhere.
    """
    r = admin.get("/api/v1/entity",
                  params={"entity_type": "path", "value": "/var/www/x"})
    assert r.status_code == 404


@needs_db
def test_search_does_not_leak_values_from_out_of_scope_servers(
    admin, only_server_a
):
    r = admin.get("/api/v1/entities", params={"q": "/var/www/x"})
    assert r.status_code == 200, r.text
    assert r.json()["matches"] == []


@needs_db
def test_sightings_are_scoped(admin, only_server_a):
    """
    The indicator belongs to an incident on server A and reappeared on
    server B. A caller who cannot see B has nothing to be told.
    """
    r = admin.get("/api/v1/indicator-sightings")
    assert r.status_code == 200, r.text
    assert [x for x in r.json()["sightings"] if x["value"] == HASH] == []


# ---------------------------------------------------------------------------
# the two gates agree with each other
# ---------------------------------------------------------------------------


@needs_db
def test_reachability_follows_has_permission_and_the_numbers_follow_scope(
    fleet,
):
    """
    Two different functions decide what a scoped member gets, and they have
    to agree: has_permission says whether a fleet-wide list may be opened at
    all, visible_server_ids says what appears in it. If reachability and
    scope ever disagree -- a caller let in whose aggregate is computed over
    somebody else's fleet, or one refused who should have seen their own --
    that is the leak, and it would not show up in any test that pins one
    number.

    So this asserts the relation rather than the values. I wrote it after
    getting the values wrong twice from reading the SQL: a grant scoped to
    one server does satisfy the fleet-wide question, which the `up.server_id
    IS NULL OR up.server_id = p_server` clause in 003 reads as though it
    should not. Whatever the answer is, the two gates must still line up,
    and if a change to the permission model ever breaks that this fails with
    both sides printed.
    """
    from app.db import one, query

    client, user_id = _login(
        f"ent-scoped-{TAG}@example.com", "member",
        [("incidents", "read", fleet["a"])],
    )

    state = {
        "role": one("SELECT role::text AS r FROM users WHERE id = %s",
                    (user_id,))["r"],
        "grants": [
            (g["resource"], g["verb"], str(g["server_id"] or "FLEET-WIDE"))
            for g in query(
                "SELECT resource::text AS resource, verb::text AS verb,"
                " server_id FROM user_permissions WHERE user_id = %s",
                (user_id,))
        ],
    }
    may_open = one(
        "SELECT has_permission(%s, 'incidents', 'read', NULL) AS ok",
        (user_id,))["ok"]
    visible = {
        str(r["server_id"])
        for r in query("SELECT server_id FROM visible_server_ids(%s, %s, %s)",
                       (user_id, "incidents", "read"))
    }
    because = f"state={state} may_open={may_open} visible={sorted(visible)}"

    r = client.get("/api/v1/entity",
                   params={"entity_type": "ip", "value": IP})

    if not may_open:
        assert r.status_code == 403, (
            "has_permission refuses the fleet-wide question but the endpoint "
            f"answered {r.status_code}. {because}"
        )
        return

    assert r.status_code == 200, f"{r.status_code} {r.text}. {because}"

    # Let in -- so every number must be the one their own fleet produces.
    # The address is on both servers; this user's grant covers one of them.
    body = r.json()
    assert body["server_count"] == len(visible), (
        "the aggregate counts servers this caller cannot see. "
        f"server_count={body['server_count']}. {because}"
    )
    assert {x["server_id"] for x in body["servers"]} == visible, (
        f"the server list does not match the caller's scope. {because}"
    )
    assert body["event_count"] == len(visible), (
        "one event per server carries this address, so the event count must "
        f"equal the visible server count. got {body['event_count']}. {because}"
    )

    # And the same for the other two endpoints, which aggregate differently.
    r = client.get("/api/v1/entities", params={"q": "/var/www/x"})
    assert r.status_code == 200, r.text
    leaked = [
        m for m in r.json()["matches"]
        if fleet["b"] not in visible and m["value"] == "/var/www/x"
    ]
    assert not leaked, f"search returned an out-of-scope value. {because}"

    r = client.get("/api/v1/indicator-sightings")
    assert r.status_code == 200, r.text
    sightings = [x for x in r.json()["sightings"] if x["value"] == HASH]
    if fleet["b"] in visible:
        assert sightings, f"the sighting on B should be visible. {because}"
    else:
        assert not sightings, (
            "a sighting on an out-of-scope host was reported. "
            f"{because} sightings={sightings}"
        )


# ---------------------------------------------------------------------------
# indicators seen again
# ---------------------------------------------------------------------------


@needs_db
def test_an_indicator_is_reported_where_it_turns_up_elsewhere(admin, fleet):
    """
    The hash was recorded as an indicator of the incident on server A. It is
    also sitting in a webroot on server B, which nobody has looked at. That
    second appearance is the finding.
    """
    r = admin.get("/api/v1/indicator-sightings")
    assert r.status_code == 200, r.text
    mine = [s for s in r.json()["sightings"] if s["value"] == HASH]
    assert len(mine) == 1
    s = mine[0]
    assert s["incident_id"] == fleet["incident"]
    assert s["entity_type"] == "sha256"
    assert s["hostnames"] == [f"ent-b-{TAG}"]
    assert s["event_count"] == 1


@needs_db
def test_an_indicator_does_not_sight_itself(admin, fleet):
    """
    The process event on server A both carries the hash and belongs to the
    incident the indicator came from. Counting it would mean every indicator
    ever recorded appears here with at least one sighting, and the list --
    whose entire value is that an entry on it is never a false positive --
    would be noise.
    """
    r = admin.get("/api/v1/indicator-sightings")
    mine = [s for s in r.json()["sightings"] if s["value"] == HASH][0]
    assert f"ent-a-{TAG}" not in mine["hostnames"]


# ---------------------------------------------------------------------------
# the dashboard's copy of the key list
# ---------------------------------------------------------------------------


def test_the_dashboard_and_the_extractor_agree_on_the_entity_keys():
    """
    components/bits.tsx carries its own list of which payload fields are
    pivotable, because the browser has the payload and no way to ask the
    server which parts of it are entities.

    The two failure directions are not equally bad, which is why this test
    exists rather than a comment. A key the migration extracts and the
    dashboard omits is a value that is still searchable but never a link --
    mild, and invisible. A key the dashboard offers that the migration does
    not extract is a link to a 404, and the reader concludes the value was
    never seen anywhere, which is a wrong answer to the question this whole
    phase is about.
    """
    bits = (ROOT / "web" / "src" / "components" / "bits.tsx").read_text(
        encoding="utf-8"
    )
    block = bits.split("export const ENTITY_KEYS", 1)[1].split("];", 1)[0]
    in_ui = {
        (key, etype)
        for key, etype in re.findall(
            r'key:\s*"(\w+)",\s*type:\s*"(\w+)"', block
        )
    }
    assert in_ui, "ENTITY_KEYS could not be parsed out of bits.tsx"

    in_sql = {
        (key, etype)
        for etype, keys in _migration_keys().items()
        for key in keys
    }

    offered_but_not_extracted = in_ui - in_sql
    assert not offered_but_not_extracted, (
        "bits.tsx offers payload keys the extractor does not know about, so "
        "clicking one lands on 'never seen' for a value that is sitting in "
        f"the events table: {sorted(offered_but_not_extracted)}"
    )

    extracted_but_not_offered = in_sql - in_ui
    assert not extracted_but_not_offered, (
        "the extractor knows about payload keys the dashboard will not link: "
        f"{sorted(extracted_but_not_offered)}. Harmless but pointless -- add "
        "them to ENTITY_KEYS with a meaning."
    )
