"""
The model suggests a disposition. It never files one.

WHAT THIS IS

`suggested_disposition` joins the analyzer's output: examined, benign,
false_positive or unsure. It exists because the verdict ("what is this?") and
the disposition ("what should happen to this alert?") are different questions,
and the operator was answering the second one unaided.

THE TWO PROPERTIES THAT MATTER

1. A suggestion cannot close anything. It fills the form; a person presses
   Save. Every other path from model output to a state change in this system
   already works that way — actions need MFA, severity belongs to the rules —
   and closing an alert is a state change like any other.

2. On an untrusted host, the two dispositions that CLOSE an alert are not
   offered as one-click actions at all.

   The second is the one worth being careful about. The model reads process
   names, paths, cron contents and command lines chosen by whoever holds root
   on that machine. "This is a benign system file" is a short sentence to put
   in a filename. On a host we have already decided may be owned, a one-click
   path from attacker-authored text to a closed incident is a mechanism worth
   not building — so the suggestion is shown, the reason is shown, and the
   button is not.

   `examined` and `unsure` pass through: neither closes anything, and neither
   is what an attacker would be steering towards.

WHY benign AND false_positive ARE BOTH IN THE ENUM

They are the pair a model conflates exactly as readily as a person does. The
prompt spends a paragraph on it because filing a correct detection as a false
positive teaches the next reader that the rule is unreliable, and the reader
after that deletes it.
"""
from __future__ import annotations

import json
import os
import secrets
import uuid

import pytest

from app.analyzer.prompt import ANALYSIS_SCHEMA, PROMPT_VERSION, SYSTEM_PROMPT

DB_URL = os.environ.get("CYGNUS_TEST_DATABASE_URL") or os.environ.get(
    "SIAGA_TEST_DATABASE_URL"
)


# ---------------------------------------------------------------------------
# the contract, no database needed
# ---------------------------------------------------------------------------

def test_the_model_is_asked_for_a_disposition():
    props = ANALYSIS_SCHEMA["properties"]
    assert "suggested_disposition" in ANALYSIS_SCHEMA["required"]
    assert props["suggested_disposition"]["enum"] == [
        "examined", "benign", "false_positive", "unsure",
    ]
    assert "disposition_reason" in ANALYSIS_SCHEMA["required"]


def test_the_enum_matches_what_the_api_will_accept():
    """
    A suggestion the status endpoint would refuse is a button that 400s. The
    two vocabularies have to be kept in step, and `unsure` is the deliberate
    exception — it is a state of the analyst, not of the incident.
    """
    from app.api.dashboard import SETTABLE

    suggestible = set(ANALYSIS_SCHEMA["properties"]["suggested_disposition"]["enum"])
    assert suggestible - {"unsure"} <= SETTABLE
    assert "unsure" not in SETTABLE


def test_resolved_is_not_suggestible():
    """
    "It has been dealt with" is a claim about work somebody did, which the
    model cannot observe. Offering it would invite closing an incident as
    remediated when nothing has been remediated.
    """
    assert "resolved" not in ANALYSIS_SCHEMA["properties"]["suggested_disposition"]["enum"]


def test_the_prompt_teaches_the_distinction_that_gets_conflated():
    """
    Not decorative. benign and false_positive are the pair this fleet has
    already got wrong in both directions, and a model with no guidance picks
    whichever word it saw most recently.
    """
    p = SYSTEM_PROMPT.lower()
    assert "false_positive" in p and "benign" in p
    assert "accurately" in p, "must say benign means the rules were RIGHT"
    assert "wrong" in p, "must say false_positive means the rules were WRONG"
    assert "unsure" in p


def test_the_prompt_version_moved():
    """
    Stored analyses record the prompt that produced them. Changing the schema
    without moving the version makes old and new rows indistinguishable, and
    the old ones have no disposition at all.
    """
    assert PROMPT_VERSION != "p3-1"


# ---------------------------------------------------------------------------
# withholding, which needs a database
# ---------------------------------------------------------------------------

pytestmark_db = pytest.mark.skipif(
    not DB_URL, reason="CYGNUS_TEST_DATABASE_URL not set"
)

if DB_URL:
    os.environ["SIAGA_DATABASE_URL"] = DB_URL
    os.environ.setdefault("SIAGA_SECRET_KEY", secrets.token_hex(32))


@pytest.fixture
def world():
    from app.db import conn

    tag = uuid.uuid4().hex[:8]
    w: dict = {"i": {}}
    with conn() as c:
        w["user"] = c.execute(
            "INSERT INTO users(email, password_hash, role) VALUES(%s,'x','superadmin')"
            " RETURNING id", (f"u-{tag}@t.local",)).fetchone()["id"]
        for trust in ("trusted", "untrusted"):
            sid = c.execute(
                "INSERT INTO servers(hostname, display_name, os_family, status,"
                " trust, last_seen_at) VALUES(%s,%s,'debian','active',%s, now())"
                " RETURNING id", (f"{trust}-{tag}", trust, trust)).fetchone()["id"]
            w[trust] = sid
            for disp in ("examined", "benign", "false_positive", "unsure"):
                inc = c.execute(
                    "INSERT INTO incidents(server_id, title, severity,"
                    " triage_score, triage_reasons, last_seen_at)"
                    " VALUES(%s,%s,'high',60,'[]'::jsonb, now()) RETURNING id",
                    (sid, f"{trust} {disp} [{tag}]")).fetchone()["id"]
                w["i"][(trust, disp)] = inc
                c.execute(
                    "INSERT INTO analyses(incident_id, server_id, model,"
                    " prompt_version, request_redacted, response_raw, summary,"
                    " confidence, needs_human_review)"
                    " VALUES(%s,%s,'m',%s,'{}'::jsonb,%s,'s',0.5,true)",
                    (inc, sid, PROMPT_VERSION, json.dumps({
                        "verdict": "benign",
                        "suggested_disposition": disp,
                        "disposition_reason": "because the evidence says so",
                    })))
    return w


def _get(world, trust, disp):
    from fastapi.testclient import TestClient
    from app.api.deps import current_user
    from app.db import one
    from app.main import app

    user = dict(one("SELECT * FROM users WHERE id = %s", (world["user"],)))
    app.dependency_overrides[current_user] = lambda: user
    c = TestClient(app)
    r = c.get(f"/api/v1/incidents/{world['i'][(trust, disp)]}/analysis")
    assert r.status_code == 200, r.text[:200]
    return r.json()["analysis"]


@pytestmark_db
@pytest.mark.parametrize("disp", ["examined", "benign", "false_positive", "unsure"])
def test_a_trusted_host_passes_every_suggestion_through(world, disp):
    a = _get(world, "trusted", disp)
    assert a["suggested_disposition"] == disp
    assert a["suggested_disposition_withheld"] is None


@pytestmark_db
@pytest.mark.parametrize("disp", ["benign", "false_positive"])
def test_an_untrusted_host_does_not_offer_a_closing_suggestion(world, disp):
    """
    THE ONE THAT MATTERS.

    The model read strings an attacker may have written. It may well be
    right — but a one-click route from those strings to a closed incident is
    the mechanism, not the verdict, and the mechanism is what we decline to
    build.
    """
    a = _get(world, "untrusted", disp)
    assert a["suggested_disposition"] is None, "no button"
    assert a["suggested_disposition_withheld"] == disp, "but say what it was"
    assert a["disposition_reason"], "and still show the reasoning"


@pytestmark_db
@pytest.mark.parametrize("disp", ["examined", "unsure"])
def test_an_untrusted_host_still_offers_non_closing_suggestions(world, disp):
    """
    Withholding everything would be the easy version and the wrong one:
    `examined` closes nothing, and an attacker steering the model towards
    "this is a real intrusion" is not a threat model.
    """
    a = _get(world, "untrusted", disp)
    assert a["suggested_disposition"] == disp
    assert a["suggested_disposition_withheld"] is None


@pytestmark_db
def test_an_analysis_from_before_this_existed_still_loads(world):
    """
    Rows written under p3-1 have no disposition at all. The panel must render
    them rather than 500 — there are months of them.
    """
    from app.db import conn
    from fastapi.testclient import TestClient
    from app.api.deps import current_user
    from app.db import one
    from app.main import app

    inc = world["i"][("trusted", "examined")]
    with conn() as c:
        c.execute(
            "INSERT INTO analyses(incident_id, server_id, model, prompt_version,"
            " request_redacted, response_raw, summary, confidence,"
            " needs_human_review)"
            " VALUES(%s,%s,'m','p3-1','{}'::jsonb,%s,'old',0.4,true)",
            (inc, world["trusted"], json.dumps({"verdict": "suspicious"})))

    user = dict(one("SELECT * FROM users WHERE id = %s", (world["user"],)))
    app.dependency_overrides[current_user] = lambda: user
    a = TestClient(app).get(f"/api/v1/incidents/{inc}/analysis").json()["analysis"]
    assert a["prompt_version"] == "p3-1"
    assert a["suggested_disposition"] is None
    assert a["suggested_disposition_withheld"] is None
