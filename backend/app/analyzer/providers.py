"""
LLM providers.

One interface, several vendors, plain httpx rather than each vendor's SDK.
Three reasons: no SDK version churn across four dependencies, full control over
what leaves the process, and the request we store for audit is literally the
request we sent.

Adding a provider means adding a subclass here and an enum value in migration
004. Nothing else in the codebase knows which model answered.
"""
from __future__ import annotations

import json
import random
import re
import time
from dataclasses import dataclass
from typing import Any

import httpx

TIMEOUT = 90.0

# Retry policy.
#
# Without this a single 429 fails an analysis permanently and leaves an open
# incident with nothing attached to it — and rate limiting is the normal
# steady state of a shared API key, not an exceptional one. Three attempts,
# exponential with jitter, honouring Retry-After when the provider sends it.
#
# The jitter is not decoration. Analyses are dispatched in a batch by the
# worker, so a fleet-wide incident produces several simultaneous calls that
# would otherwise all back off in lockstep and collide again.
MAX_ATTEMPTS = 3
BACKOFF_BASE = 2.0
BACKOFF_CAP = 30.0
RETRY_BUDGET = 120.0        # total wall clock across all attempts

RETRYABLE_STATUS = {408, 409, 425, 429, 500, 502, 503, 504, 529}

# Never retried. A bad key is a bad key on the fourth attempt too, and
# retrying a 400 just spends money restating a malformed request.
FATAL_STATUS = {400, 401, 403, 404, 413, 422}


@dataclass
class Completion:
    text: str
    input_tokens: int | None
    output_tokens: int | None
    latency_ms: int
    raw: dict
    attempts: int = 1


class ProviderError(RuntimeError):
    """
    A failed provider call, classified.

    `kind` is the coarse bucket the dashboard groups by: transport,
    rate_limit, auth, server_error, bad_response, refused. "It failed 40
    times" is not actionable; "38 of them were rate_limit" tells an operator
    to slow the worker down or add a second provider.
    """

    def __init__(self, message: str, *, kind: str = "unknown",
                 status: int | None = None, retryable: bool = False):
        super().__init__(message)
        self.kind = kind
        self.status = status
        self.retryable = retryable


def _classify(status: int) -> tuple[str, bool]:
    if status in (401, 403):
        return "auth", False
    if status == 429:
        return "rate_limit", True
    if status in FATAL_STATUS:
        return "refused", False
    if status in RETRYABLE_STATUS or status >= 500:
        return "server_error", True
    return "refused", False


def _retry_after(resp: httpx.Response) -> float | None:
    """Honour the provider's own instruction before guessing at backoff."""
    raw = resp.headers.get("retry-after")
    if not raw:
        return None
    try:
        return max(0.0, min(float(raw.strip()), BACKOFF_CAP))
    except ValueError:
        return None          # HTTP-date form; the computed backoff is fine


class Provider:
    """Base. Subclasses implement _request and _extract."""

    def __init__(self, model: str, api_key: str, base_url: str | None = None):
        self.model = model
        self.api_key = api_key
        self.base_url = (base_url or self.DEFAULT_URL).rstrip("/")

    DEFAULT_URL = ""

    def complete(self, system: str, user: str, schema: dict) -> Completion:
        started = time.time()
        url, headers, body = self._request(system, user, schema)
        last: ProviderError | None = None

        for attempt in range(1, MAX_ATTEMPTS + 1):
            try:
                with httpx.Client(timeout=TIMEOUT) as client:
                    resp = client.post(url, headers=headers, json=body)
            except httpx.HTTPError as exc:
                # Connection reset, DNS, read timeout: worth another go.
                last = ProviderError(f"transport: {exc}", kind="transport",
                                     retryable=True)
                if not self._sleep_before_retry(attempt, started, None):
                    break
                continue

            if resp.status_code >= 400:
                kind, retryable = _classify(resp.status_code)
                # Never echo the request back; it carries the key in headers.
                last = ProviderError(
                    f"HTTP {resp.status_code}: {resp.text[:400]}",
                    kind=kind, status=resp.status_code, retryable=retryable,
                )
                if not retryable:
                    raise last
                if not self._sleep_before_retry(attempt, started, _retry_after(resp)):
                    break
                continue

            try:
                data = resp.json()
                text, in_tok, out_tok = self._extract(data)
            except ProviderError:
                raise
            except Exception as exc:
                # A 200 whose body is not what the vendor documents. Retrying
                # is pointless; the call succeeded and the contract did not.
                raise ProviderError(f"unreadable response: {exc}",
                                    kind="bad_response") from exc

            return Completion(
                text=text,
                input_tokens=in_tok,
                output_tokens=out_tok,
                latency_ms=int((time.time() - started) * 1000),
                raw=data,
                attempts=attempt,
            )

        raise last or ProviderError("provider call failed", kind="unknown")

    @staticmethod
    def _sleep_before_retry(attempt: int, started: float,
                            suggested: float | None) -> bool:
        """Sleep and report whether another attempt is worth making."""
        if attempt >= MAX_ATTEMPTS:
            return False
        delay = suggested if suggested is not None else min(
            BACKOFF_CAP, BACKOFF_BASE ** attempt
        )
        delay += random.uniform(0, delay * 0.25)
        if time.time() - started + delay > RETRY_BUDGET:
            return False
        time.sleep(delay)
        return True

    def _request(self, system: str, user: str, schema: dict) -> tuple[str, dict, dict]:
        raise NotImplementedError

    def _extract(self, data: dict) -> tuple[str, int | None, int | None]:
        raise NotImplementedError


class AnthropicProvider(Provider):
    DEFAULT_URL = "https://api.anthropic.com"

    def _request(self, system, user, schema):
        # Tool use with a forced schema is the strongest guarantee available
        # that the reply parses. A malformed analysis is a failed analysis with
        # an open incident behind it.
        return (
            f"{self.base_url}/v1/messages",
            {
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            {
                "model": self.model,
                "max_tokens": 2048,
                "system": system,
                "messages": [{"role": "user", "content": user}],
                "tools": [
                    {
                        "name": "report_analysis",
                        "description": "Report your analysis of this incident.",
                        "input_schema": schema,
                    }
                ],
                "tool_choice": {"type": "tool", "name": "report_analysis"},
            },
        )

    def _extract(self, data):
        usage = data.get("usage") or {}
        for block in data.get("content", []):
            if block.get("type") == "tool_use":
                return (
                    json.dumps(block.get("input", {})),
                    usage.get("input_tokens"),
                    usage.get("output_tokens"),
                )
        texts = [b.get("text", "") for b in data.get("content", []) if b.get("type") == "text"]
        return "\n".join(texts), usage.get("input_tokens"), usage.get("output_tokens")


class OpenAICompatibleProvider(Provider):
    """OpenAI, DeepSeek, Groq, vLLM, Ollama — anything speaking /v1/chat/completions."""

    DEFAULT_URL = "https://api.openai.com"

    def _request(self, system, user, schema):
        return (
            f"{self.base_url}/v1/chat/completions",
            {
                "authorization": f"Bearer {self.api_key}",
                "content-type": "application/json",
            },
            {
                "model": self.model,
                "max_tokens": 2048,
                "response_format": {"type": "json_object"},
                "messages": [
                    # No tool-forcing guarantee here, so the schema goes in the
                    # prompt and _extract copes with fenced output.
                    {"role": "system", "content": system
                     + "\n\nReply with a single JSON object matching this schema "
                       "exactly. No prose, no markdown fences.\n"
                     + json.dumps(schema)},
                    {"role": "user", "content": user},
                ],
            },
        )

    def _extract(self, data):
        usage = data.get("usage") or {}
        choices = data.get("choices") or []
        if not choices:
            raise ProviderError("no choices in response", kind="bad_response")
        return (
            choices[0].get("message", {}).get("content", ""),
            usage.get("prompt_tokens"),
            usage.get("completion_tokens"),
        )


class GoogleProvider(Provider):
    DEFAULT_URL = "https://generativelanguage.googleapis.com"

    def _request(self, system, user, schema):
        return (
            f"{self.base_url}/v1beta/models/{self.model}:generateContent"
            f"?key={self.api_key}",
            {"content-type": "application/json"},
            {
                "systemInstruction": {"parts": [{"text": system}]},
                "contents": [{"role": "user", "parts": [{"text": user}]}],
                "generationConfig": {
                    "responseMimeType": "application/json",
                    "maxOutputTokens": 2048,
                },
            },
        )

    def _extract(self, data):
        usage = data.get("usageMetadata") or {}
        try:
            text = data["candidates"][0]["content"]["parts"][0]["text"]
        except (KeyError, IndexError) as exc:
            raise ProviderError(f"unexpected response shape: {exc}",
                                kind="bad_response") from exc
        return text, usage.get("promptTokenCount"), usage.get("candidatesTokenCount")


REGISTRY = {
    "anthropic": AnthropicProvider,
    "openai": OpenAICompatibleProvider,
    "deepseek": OpenAICompatibleProvider,
    "openai_compatible": OpenAICompatibleProvider,
    "google": GoogleProvider,
}

DEFAULT_BASE_URL = {
    "deepseek": "https://api.deepseek.com",
    "openai": "https://api.openai.com",
    "anthropic": "https://api.anthropic.com",
    "google": "https://generativelanguage.googleapis.com",
}


def build(vendor: str, model: str, api_key: str, base_url: str | None) -> Provider:
    cls = REGISTRY.get(vendor)
    if cls is None:
        raise ProviderError(f"unknown vendor: {vendor}", kind="refused")
    return cls(model, api_key, base_url or DEFAULT_BASE_URL.get(vendor))


_FENCE = re.compile(r"^\s*```(?:json)?\s*|\s*```\s*$", re.M)


def parse_json(text: str) -> dict[str, Any]:
    """
    Parse a model reply that should be JSON.

    Tolerates markdown fences and leading prose, because providers without
    forced tool use add both. Raises rather than guessing: a half-understood
    analysis is worse than a failed one.
    """
    cleaned = _FENCE.sub("", text or "").strip()
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        start, end = cleaned.find("{"), cleaned.rfind("}")
        if start >= 0 and end > start:
            try:
                return json.loads(cleaned[start : end + 1])
            except json.JSONDecodeError:
                pass
    raise ProviderError(f"model did not return JSON: {(text or '')[:200]}",
                        kind="bad_response")
