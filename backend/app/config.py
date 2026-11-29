"""Configuration. Everything secret comes from the environment, never the DB."""
from __future__ import annotations

import os
from functools import lru_cache


def env(name: str, default: str | None = None) -> str | None:
    """
    Read CYGNUS_<name>, falling back to SIAGA_<name>.

    The rename is a cutover for the operator, not a flag day. A control plane
    already running with a SIAGA_* .env keeps working after an upgrade without
    anyone editing a file at the same moment as replacing the code, and a new
    deployment never sees the old spelling at all.

    Both are read for one release. The fallback goes when no deployment still
    carries a SIAGA_* .env — and not before, because the failure mode is
    SIAGA_SECRET_KEY going unread, which does not degrade: it takes out every
    agent credential, every TOTP secret and every provider API key at once,
    since they are all AES-GCM encrypted with it.
    """
    return os.environ.get(f"CYGNUS_{name}", os.environ.get(f"SIAGA_{name}", default))


class Settings:
    database_url: str = env(
        "DATABASE_URL", "postgresql://siaga:siaga@localhost:5432/siaga"
    )
    # The default keeps the old database name and role on purpose. Renaming
    # those means a dump and restore of a live Postgres volume, which buys
    # nothing an operator ever sees.

    # 32 raw bytes, hex-encoded. Encrypts agent HMAC secrets and LLM API keys
    # at rest. Held outside Postgres so a database dump alone is not enough.
    secret_key_hex: str = env("SECRET_KEY", "")
    session_ttl_hours: int = int(env("SESSION_TTL_HOURS", "12"))

    # The initial recording window. Not machine learning and not a model:
    # triage scores nothing while it is open and every identity seen is
    # written to the baseline. LEARNING_HOURS is still read so an existing
    # .env keeps working, under either prefix.
    observation_hours: int = int(
        env("OBSERVATION_HOURS") or env("LEARNING_HOURS", "48")
    )

    # Ingest limits. A monitored server may be hostile; these are the caps that
    # stop one from filling the disk or wedging the worker.
    max_body_bytes: int = int(env("MAX_BODY_BYTES", str(2 * 1024 * 1024)))
    ingest_rate_per_minute: int = int(env("INGEST_RPM", "20"))

    @property
    def secret_key(self) -> bytes:
        if not self.secret_key_hex:
            raise RuntimeError(
                "CYGNUS_SECRET_KEY is unset (SIAGA_SECRET_KEY is still read).\n"
                "Generate one with:\n"
                "  python -c 'import secrets; print(secrets.token_hex(32))'"
            )
        key = bytes.fromhex(self.secret_key_hex)
        if len(key) != 32:
            raise RuntimeError("CYGNUS_SECRET_KEY must be 32 bytes (64 hex chars)")
        return key


@lru_cache
def settings() -> Settings:
    return Settings()
