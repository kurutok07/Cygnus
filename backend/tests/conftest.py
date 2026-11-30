"""
Test isolation for the one piece of global state in this app.

WHAT WENT WRONG WITHOUT THIS

`app` is a module-level singleton, so `app.dependency_overrides` is shared by
every test in the session. Three modules install an override for
`current_user` and never remove it:

    test_dispositions.py              the `client` fixture
    test_disposition_suggestion.py    `_get`, and once inline in a test
    test_filters_and_merged_reports.py  `_client`

Each use is reasonable on its own -- they are function-scoped and re-set the
override every time. The damage is to everything that runs afterwards. From
the moment any of those modules executes, every later request is
authenticated as that module's user no matter which session cookie it
carries, and pytest collects files in sorted order, so `test_dis...` runs
before most of the suite.

That makes any authorisation assertion after that point meaningless. It does
not fail -- it passes, as somebody else's user. It was found because a new
test compared has_permission's answer with what the endpoint actually did
and the two disagreed: the function said no, the request said 200. The
request was not the user the test had logged in.

WHY THE TEARDOWN IS CENTRAL AND NOT FIVE EDITS

Three of the five sites are helpers called from test bodies rather than
fixtures, so there is nowhere to hang a `yield` without restructuring them,
and a sixth site added later would reintroduce the whole problem silently.
One autouse fixture covers every site that exists and every one that will.

The setup check is the part that keeps this honest. The teardown alone would
make a leak invisible rather than impossible; asserting that each test STARTS
clean means a leak from somewhere this teardown cannot reach -- a
module-scoped or session-scoped fixture, say -- fails loudly at the next test
instead of quietly re-authenticating it.
"""
from __future__ import annotations

import sys

import pytest


def _app_or_none():
    """
    The app object, if some test has already imported it.

    Deliberately not an import. Most of this suite needs no application at
    all -- the agent, schema, triage and script tests do not -- and making
    every one of them import FastAPI and the whole API package would turn an
    isolation fixture into a dependency.
    """
    module = sys.modules.get("app.main")
    return getattr(module, "app", None) if module else None


@pytest.fixture(autouse=True)
def isolate_dependency_overrides(request):
    app = _app_or_none()
    if app is not None and app.dependency_overrides:
        leaked = sorted(f.__name__ for f in app.dependency_overrides)
        pytest.fail(
            f"{request.node.nodeid} started with dependency overrides still "
            f"installed: {leaked}. Something set them outside a function-"
            "scoped fixture, so this teardown could not reach it. Until it "
            "is removed, every request in this test authenticates as "
            "whoever that override returns, whatever cookie it sends -- "
            "which means any authorisation assertion here passes without "
            "testing anything."
        )

    yield

    app = _app_or_none()
    if app is not None:
        app.dependency_overrides.clear()
