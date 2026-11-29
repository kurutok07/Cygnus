"""
The contract test.

The agent is stdlib-only and cannot import pydantic, so it builds plain dicts.
This replays recorded agent output against the canonical models. When someone
adds a field to the schema and forgets the agent, this is what says so.

Refresh the fixture with:
    python3 agent/cygnus_agent.py collect --state-db /tmp/x.db \
      > backend/tests/fixtures/collection.json
"""
from __future__ import annotations

import json
import pathlib

import pytest
from pydantic import ValidationError

from app.schemas.events import Collection

FIXTURES = pathlib.Path(__file__).parent / "fixtures"


def _fixture(name: str) -> dict:
    payload = json.loads((FIXTURES / name).read_text())
    # `collect` runs before enrolment, so the recorded fixture carries a null
    # server_id. The ingest path never does — it is assigned at enrolment —
    # so the test supplies one rather than the schema being loosened to
    # accept null and every later query having to handle it.
    if not payload.get("server_id"):
        payload["server_id"] = "00000000-0000-0000-0000-000000000001"
    return payload


def test_agent_output_matches_schema():
    collection = Collection.model_validate(_fixture("collection.json"))
    assert collection.events, "fixture should contain events"


def test_package_ownership_survives_the_round_trip():
    """
    pkg_managed is three-valued and the third value is the load-bearing one:
    None means "could not ask", and the rules must be able to tell that apart
    from False. A bool field would quietly turn every unanswerable query into
    an accusation.
    """
    collection = Collection.model_validate(_fixture("collection.json"))
    procs = [e.data for e in collection.events if e.data.event_type == "process_started"]
    assert procs, "fixture should contain processes"
    assert any(p.pkg_managed is None for p in procs), "deleted/unknown binaries"


def test_an_agent_older_than_the_package_fields_still_validates():
    """Fleets upgrade one box at a time. A 0.1.x agent must keep ingesting."""
    payload = _fixture("collection.json")
    for ev in payload["events"]:
        for field in ("pkg_managed", "pkg_name", "name_collision"):
            ev["data"].pop(field, None)
    for field in ("truncated_by_stage", "package_manager", "package_queries"):
        payload["health"].pop(field, None)
    collection = Collection.model_validate(payload)
    assert collection.events


def test_unknown_fields_are_rejected():
    """extra='forbid' is what stops a hostile agent storing arbitrary keys."""
    payload = _fixture("collection.json")
    payload["events"][0]["data"]["injected_field"] = "anything"
    with pytest.raises(ValidationError):
        Collection.model_validate(payload)


def test_oversized_cmdline_is_rejected():
    payload = _fixture("collection.json")
    for ev in payload["events"]:
        if ev["data"]["event_type"] == "process_started":
            ev["data"]["cmdline"] = "A" * 10_000
            break
    with pytest.raises(ValidationError):
        Collection.model_validate(payload)


def test_short_lived_process_events_are_in_the_recorded_fixture():
    """
    The fixture is the contract. If it stops carrying a process_exec event,
    every assertion below silently tests nothing — so this checks the
    evidence exists before the tests that rely on it.
    """
    collection = Collection.model_validate(_fixture("collection.json"))
    execs = [e.data for e in collection.events if e.data.event_type == "process_exec"]
    assert execs, "fixture should contain short-lived process events"
    assert any(e.exec_count > 1 for e in execs), "one should be an aggregate"
    assert any(e.reasons for e in execs), "each should say why it was reported"


def test_an_agent_older_than_exec_monitoring_still_validates():
    """
    The realistic upgrade: the control plane goes to P7 first and the fleet
    follows one box at a time. A 0.2.x agent knows nothing about any of this
    and its collections must keep landing.
    """
    payload = _fixture("collection.json")
    payload["events"] = [
        e for e in payload["events"] if e["data"]["event_type"] != "process_exec"
    ]
    for field in ("exec_monitor", "exec_records", "exec_shapes_seen",
                  "exec_shapes_reported", "exec_bytes_skipped"):
        payload["health"].pop(field, None)

    collection = Collection.model_validate(payload)
    assert collection.events
    # And the absence reads as "this agent cannot answer", not as "this
    # server has no blind spot" — which is the whole reason the field is
    # nullable rather than defaulting to a reassuring string.
    assert collection.health.exec_monitor is None


def test_a_hostile_argv_is_carried_as_data_not_rejected():
    """
    argv is whatever the attacker typed. It must survive validation intact —
    dropping the collection would lose the evidence, and sanitising it here
    would mean the report shows something other than what ran.
    """
    payload = _fixture("collection.json")
    nasty = "sh -c \"</script><script>alert(1)</script>\" ; rm -rf /"
    for ev in payload["events"]:
        if ev["data"]["event_type"] == "process_exec":
            ev["data"]["argv"] = nasty
            break
    collection = Collection.model_validate(payload)
    assert any(
        getattr(e.data, "argv", None) == nasty for e in collection.events
    )


def test_the_webroot_sweep_is_in_the_recorded_fixture():
    """
    The fixture is the contract, so it has to carry an arrival from the
    webroot inventory — the detection that would have caught the real
    compromise and did not exist until 0.4.0.
    """
    collection = Collection.model_validate(_fixture("collection.json"))
    created = [
        e.data for e in collection.events
        if e.data.event_type == "file_created" and e.data.in_webroot
    ]
    assert created, "fixture should contain a webroot arrival"
    assert collection.health.webroots_found >= 1, (
        "zero webroots on a host with web content means the patterns are "
        "wrong, which is the bug this field exists to make visible"
    )


def test_an_agent_older_than_the_webroot_sweep_still_validates():
    """A 0.3.x agent reports none of this and must keep ingesting."""
    payload = _fixture("collection.json")
    for ev in payload["events"]:
        if ev["data"]["event_type"] == "file_created":
            for field in ("in_webroot", "web_executable", "file_executable",
                          "in_platform_core", "in_hidden_dir", "arrived_with"):
                ev["data"].pop(field, None)
    for field in ("webroots_found", "webroot_files_seen", "webroot_new",
                  "webroot_scan_truncated", "webroot_first_sweep"):
        payload["health"].pop(field, None)

    collection = Collection.model_validate(payload)
    assert collection.events
    assert collection.health.webroots_found == 0
