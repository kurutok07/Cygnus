"""
Provider retry and failure classification.

P3 was written and never run against a live API key, so this is the layer with
the least field evidence behind it. Rate limiting is the normal steady state
of a shared key rather than an exceptional event, and before this a single 429
failed an analysis permanently and left an open incident with nothing attached
to it.

Nothing here touches the network: httpx is driven through a MockTransport.
"""
from __future__ import annotations

import httpx
import pytest

from app.analyzer import providers


@pytest.fixture(autouse=True)
def _no_real_sleeping(monkeypatch):
    """Keep the backoff arithmetic, drop the wall-clock wait."""
    slept: list[float] = []
    monkeypatch.setattr(providers.time, "sleep", slept.append)
    return slept


def _client_returning(responses):
    """Patch httpx.Client so each call pops the next scripted response."""
    queue = list(responses)
    calls: list[int] = []

    class _FakeClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, url, headers=None, json=None):
            calls.append(1)
            item = queue.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

    return _FakeClient, calls


def _response(status: int, payload: dict | None = None, headers: dict | None = None):
    return httpx.Response(
        status, json=payload if payload is not None else {},
        headers=headers or {},
        request=httpx.Request("POST", "https://example.invalid/v1/messages"),
    )


def _ok_body():
    return {
        "content": [{"type": "tool_use", "input": {"verdict": "malicious"}}],
        "usage": {"input_tokens": 100, "output_tokens": 50},
    }


def _provider(monkeypatch, responses):
    fake, calls = _client_returning(responses)
    monkeypatch.setattr(providers.httpx, "Client", fake)
    return providers.AnthropicProvider("m", "k"), calls


def test_rate_limit_is_retried_and_then_succeeds(monkeypatch):
    p, calls = _provider(monkeypatch, [_response(429), _response(200, _ok_body())])
    completion = p.complete("sys", "user", {})
    assert completion.attempts == 2
    assert len(calls) == 2
    assert completion.input_tokens == 100


def test_transport_failure_is_retried(monkeypatch):
    p, calls = _provider(monkeypatch, [
        httpx.ConnectError("connection reset"),
        _response(200, _ok_body()),
    ])
    assert p.complete("sys", "user", {}).attempts == 2


def test_a_bad_key_fails_immediately(monkeypatch):
    """
    Retrying a 401 spends nothing but time, and hides the one error an
    operator can actually fix.
    """
    p, calls = _provider(monkeypatch, [_response(401, {"error": "bad key"})])
    with pytest.raises(providers.ProviderError) as exc:
        p.complete("sys", "user", {})
    assert exc.value.kind == "auth"
    assert exc.value.retryable is False
    assert len(calls) == 1, "a bad key must not be retried"


def test_a_malformed_request_is_not_retried(monkeypatch):
    p, calls = _provider(monkeypatch, [_response(400, {"error": "bad request"})])
    with pytest.raises(providers.ProviderError) as exc:
        p.complete("sys", "user", {})
    assert exc.value.kind == "refused"
    assert len(calls) == 1


def test_retries_are_bounded(monkeypatch):
    """A provider that is simply down must not loop."""
    p, calls = _provider(monkeypatch, [_response(503)] * 10)
    with pytest.raises(providers.ProviderError) as exc:
        p.complete("sys", "user", {})
    assert exc.value.kind == "server_error"
    assert len(calls) == providers.MAX_ATTEMPTS


def test_retry_after_header_is_honoured(monkeypatch, _no_real_sleeping):
    p, _ = _provider(monkeypatch, [
        _response(429, headers={"retry-after": "7"}),
        _response(200, _ok_body()),
    ])
    p.complete("sys", "user", {})
    assert _no_real_sleeping, "should have backed off"
    # 7s plus up to 25% jitter, and never the computed 2s default.
    assert 7.0 <= _no_real_sleeping[0] <= 8.75


def test_backoff_is_jittered(monkeypatch):
    """
    The worker dispatches analyses in a batch, so without jitter every call
    in a fleet-wide incident backs off in lockstep and collides again.
    """
    delays = set()
    for _ in range(12):
        seen: list[float] = []
        monkeypatch.setattr(providers.time, "sleep", seen.append)
        p, _ = _provider(monkeypatch, [_response(429), _response(200, _ok_body())])
        p.complete("sys", "user", {})
        delays.add(round(seen[0], 6))
    assert len(delays) > 1, "identical backoff across calls means no jitter"


def test_a_200_with_an_unreadable_body_is_not_retried(monkeypatch):
    """The call succeeded; the contract did not. Repeating it changes nothing."""
    p, calls = _provider(monkeypatch, [_response(200, {"unexpected": "shape"})] * 3)
    completion = p.complete("sys", "user", {})
    # Anthropic's extractor falls back to text blocks and finds none: empty
    # string, which parse_json then rejects as a bad response.
    assert len(calls) == 1
    with pytest.raises(providers.ProviderError) as exc:
        providers.parse_json(completion.text)
    assert exc.value.kind == "bad_response"


def test_error_kinds_cover_what_the_dashboard_groups_by():
    """`analyses.error_kind` is what the usage endpoint groups on."""
    assert providers._classify(429) == ("rate_limit", True)
    assert providers._classify(503) == ("server_error", True)
    assert providers._classify(403) == ("auth", False)
    assert providers._classify(422) == ("refused", False)
