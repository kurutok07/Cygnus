#!/usr/bin/env python3
"""Apply SQL migrations in order. Tracks applied files in schema_migrations."""
from __future__ import annotations

import os
import pathlib
import sys

import psycopg

MIGRATIONS = pathlib.Path(__file__).resolve().parent.parent / "migrations"


def main() -> int:
    # Deliberately does not import app.config: this script has to run
    # when the application package cannot be imported at all, which is
    # exactly the state a failed migration leaves behind.
    url = os.environ.get("CYGNUS_DATABASE_URL") or os.environ.get(
        "SIAGA_DATABASE_URL"
    )
    if not url:
        print("CYGNUS_DATABASE_URL is unset", file=sys.stderr)
        return 2

    with psycopg.connect(url, autocommit=True) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            "  filename text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"
        )
        applied = {
            r[0] for r in conn.execute("SELECT filename FROM schema_migrations").fetchall()
        }
        for path in sorted(MIGRATIONS.glob("*.sql")):
            if path.name in applied:
                continue
            print(f"applying {path.name} ...", flush=True)
            conn.execute(path.read_text())
            conn.execute(
                "INSERT INTO schema_migrations(filename) VALUES(%s)", (path.name,)
            )
        print("migrations up to date")
    return 0


if __name__ == "__main__":
    sys.exit(main())
