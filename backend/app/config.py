"""Configuration. Everything secret comes from the environment, never the DB."""
from __future__ import annotations

import os
from functools import lru_cache


class Settings:
    database_url: str = os.environ.get(
        "SIAGA_DATABASE_URL", "postgresql://siaga:siaga@localhost:5432/siaga"
    )
    # 32 raw bytes, hex-encoded. Encrypts agent HMAC secrets and LLM API keys
    # at rest. Held outside Postgres so a database dump alone is not enough.
    secret_key_hex: str = os.environ.get("SIAGA_SECRET_KEY", "")
    session_ttl_hours: int = int(os.environ.get("SIAGA_SESSION_TTL_HOURS", "12"))
    # The initial recording window. Not machine learning and not a model:
    # triage scores nothing while it is open and every identity seen is
    # written to the baseline. SIAGA_LEARNING_HOURS is still read so an
    # existing .env keeps working.
    observation_hours: int = int(
        os.environ.get("SIAGA_OBSERVATION_HOURS")
        or os.environ.get("SIAGA_LEARNING_HOURS", "48")
    )

    # Ingest limits. A monitored server may be hostile; these are the caps that
    # stop one from filling the disk or wedging the worker.
    max_body_bytes: int = int(os.environ.get("SIAGA_MAX_BODY_BYTES", str(2 * 1024 * 1024)))
    ingest_rate_per_minute: int = int(os.environ.get("SIAGA_INGEST_RPM", "20"))

    @property
    def secret_key(self) -> bytes:
        if not self.secret_key_hex:
            raise RuntimeError(
                "SIAGA_SECRET_KEY is unset. Generate one with:\n"
                "  python -c 'import secrets; print(secrets.token_hex(32))'"
            )
        key = bytes.fromhex(self.secret_key_hex)
        if len(key) != 32:
            raise RuntimeError("SIAGA_SECRET_KEY must be 32 bytes (64 hex chars)")
        return key


@lru_cache
def settings() -> Settings:
    return Settings()
