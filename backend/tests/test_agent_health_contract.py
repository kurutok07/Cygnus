"""
Everything the agent puts in `health` must be something the schema accepts.

THE BUG THIS EXISTS TO PREVENT

`AgentHealth` inherits `model_config = ConfigDict(extra="forbid")`. A key the
agent reports and the model does not declare is not ignored — it fails
validation, and validation failure rejects the WHOLE COLLECTION. Every event
in it is lost: processes, files, ports, execs, all of it.

P7.6 did this. It added `package_probe` to the agent's health block, to
record whether the package manager had passed its own positive control, and
did not add the field to this model. The result on a live fleet:

    [siaga] dropping rejected collection 323b7ec7-...: HTTP 422
    [siaga] collected 39 events (319ms), shipped=True

Two collections discarded, and `shipped=True` printed on the same line —
because ship() deleted the outbox row on a 422 without setting all_ok. The
agent reported success, the control plane received nothing, and the fleet
page showed a host checking in normally. A monitoring system that loses data
while reporting health is worse than one that is plainly down, because
nobody goes to look.

test_event_type_contract.py was written after the same shape of mistake with
`event_type` — a value that validates but cannot be stored. Nobody wrote the
equivalent for health, so the next field to be added broke it the same way.
This is that test.

WHY IT ASSERTS BOTH DIRECTIONS

A field missing from the model rejects the collection. A field the model
requires and the agent stopped sending rejects it too, and a field declared
without a default rejects every older agent in the fleet — which is the
upgrade-order problem, and worse, because it is invisible until somebody
deploys a control plane ahead of its agents.
"""
from __future__ import annotations

import importlib.util
import os

import pytest
from pydantic import ValidationError

from app.schemas.events import AgentHealth

AGENT = os.path.join(os.path.dirname(__file__), "..", "..", "agent", "cygnus_agent.py")


@pytest.fixture(scope="module")
def agent():
    spec = importlib.util.spec_from_file_location("cygnus_agent", os.path.abspath(AGENT))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _health_keys_the_agent_sends(agent) -> set[str]:
    """
    Read the keys out of the source rather than running a collection.

    A real Collector.run() needs /proc, a state database and a config; this
    test has to pass on a laptop. The health dict is a single literal in one
    place, so parsing the file for it is exact rather than approximate — and
    if somebody moves it, this raises instead of quietly returning nothing,
    which is the failure mode that would make the test decorative.
    """
    import ast

    tree = ast.parse(open(os.path.abspath(AGENT)).read())
    for node in ast.walk(tree):
        if not isinstance(node, ast.Dict):
            continue
        keys = {k.value for k in node.keys if isinstance(k, ast.Constant)}
        # The health block is identifiable by its oldest members, present
        # since P1 and P2 respectively.
        if {"collection_duration_ms", "truncated_by_stage"} <= keys:
            return keys
    raise AssertionError(
        "could not find the health dict in cygnus_agent.py. If it was "
        "restructured, fix this finder — do not delete the test, which is "
        "the only thing standing between a new health field and every "
        "collection on the fleet being rejected."
    )


def test_every_health_field_the_agent_sends_is_accepted(agent):
    declared = set(AgentHealth.model_fields)
    sent = _health_keys_the_agent_sends(agent)
    undeclared = sent - declared
    assert not undeclared, (
        f"the agent reports health fields the schema forbids: "
        f"{sorted(undeclared)}. AgentHealth sets extra='forbid', so this is "
        f"not an ignored field — ingest returns 422 and the ENTIRE "
        f"collection is discarded, every event in it lost. Add them to "
        f"AgentHealth with a default."
    )


def test_every_field_the_schema_requires_is_actually_sent(agent):
    """
    The other direction. A required field the agent does not send rejects
    the collection just as thoroughly.
    """
    required = {
        name for name, f in AgentHealth.model_fields.items() if f.is_required()
    }
    missing = required - _health_keys_the_agent_sends(agent)
    assert not missing, (
        f"the schema requires health fields the agent never sends: "
        f"{sorted(missing)}"
    )


def test_a_new_health_field_must_have_a_default(agent):
    """
    THE UPGRADE-ORDER RULE.

    Control planes are upgraded before agents — UPGRADE-P7.md says so, and
    it is the safe order for event types. For health it means the model must
    validate a payload from an agent that predates the field. A new required
    field would reject every collection from every agent in the fleet until
    each one was updated, which is a fleet-wide outage caused by a deploy.

    Only the P1 core is allowed to be required, because no agent has ever
    existed without it.
    """
    P1_CORE = {
        "collection_duration_ms", "failed_stages", "state_db_bytes",
        "queued_collections", "uptime_seconds",
    }
    required = {
        name for name, f in AgentHealth.model_fields.items() if f.is_required()
    }
    assert required <= P1_CORE, (
        f"these health fields are required but were added after P1: "
        f"{sorted(required - P1_CORE)}. An agent older than the field cannot "
        f"send it, so every collection from every un-upgraded host in the "
        f"fleet is rejected. Give them defaults."
    )


def test_an_older_agents_health_still_validates():
    """
    The concrete version of the rule above: exactly what a 0.1.0 agent sent.
    """
    AgentHealth.model_validate({
        "collection_duration_ms": 12,
        "failed_stages": [],
        "state_db_bytes": 4096,
        "queued_collections": 0,
        "uptime_seconds": 900,
    })


def test_package_probe_is_accepted():
    """The specific field that caused this, with each value it can carry."""
    for value in ("ok", "failed", "error", "not_run", None):
        health = AgentHealth.model_validate({
            "collection_duration_ms": 1, "failed_stages": [],
            "state_db_bytes": 1, "queued_collections": 0, "uptime_seconds": 1,
            "package_manager": "dpkg", "package_probe": value,
        })
        assert health.package_probe == value


def test_an_unknown_health_field_is_still_rejected():
    """
    extra='forbid' is doing real work and must stay. This test exists so
    that nobody "fixes" a future 422 by loosening the model — which would
    trade a loud failure for a silent one, and silently dropped telemetry is
    the thing this whole file is about.
    """
    with pytest.raises(ValidationError):
        AgentHealth.model_validate({
            "collection_duration_ms": 1, "failed_stages": [],
            "state_db_bytes": 1, "queued_collections": 0, "uptime_seconds": 1,
            "something_nobody_declared": "x",
        })


# ---------------------------------------------------------------------------
# the other half: a rejected collection must not report success
# ---------------------------------------------------------------------------

def test_a_discarded_collection_is_reported_as_failure(agent, tmp_path, monkeypatch):
    """
    `shipped=True` after discarding everything is how this stayed invisible.

    ship() drops the outbox row on 400/409/422 — correctly, since retrying a
    permanently unacceptable body forever is worse — but it must return
    False, so the run exits non-zero and whatever runs the agent can tell
    that the host is not actually reporting.
    """
    import urllib.error

    state = agent.State(str(tmp_path / "state.db"))

    class _Cfg:
        secret = b"x" * 32
        server_id = "00000000-0000-0000-0000-000000000000"
        endpoint = "https://example.invalid"

    def _reject(*_a, **_k):
        raise urllib.error.HTTPError(
            "https://example.invalid/api/v1/ingest", 422, "Unprocessable",
            {}, None,
        )

    monkeypatch.setattr(agent, "post_json", _reject)

    collection = {"agent_run_id": "11111111-1111-1111-1111-111111111111",
                  "events": [], "health": {}}
    ok = agent.ship(_Cfg(), state, collection)

    assert ok is False, (
        "a collection that was rejected and thrown away must not be "
        "reported as shipped"
    )
    left = state.db.execute("SELECT count(*) AS n FROM outbox").fetchone()["n"]
    assert left == 0, "an unacceptable body must not be retried forever either"
