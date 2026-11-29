#!/usr/bin/env python3
"""
Create the first superadmin. Run once, interactively, after migrating.

Deliberately not an HTTP endpoint: a bootstrap route that creates an admin is
a bootstrap route somebody eventually reaches from the internet.
"""
from __future__ import annotations

import getpass
import os
import sys

import psycopg
import pyotp

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app.crypto import encrypt, hash_password  # noqa: E402
from app.config import env  # noqa: E402


def main() -> int:
    url = env("DATABASE_URL")
    if not url:
        print("CYGNUS_DATABASE_URL is unset", file=sys.stderr)
        return 2

    email = input("email: ").strip()
    pw1 = getpass.getpass("password: ")
    if len(pw1) < 12:
        print("use at least 12 characters", file=sys.stderr)
        return 1
    if pw1 != getpass.getpass("confirm: "):
        print("passwords do not match", file=sys.stderr)
        return 1

    totp_secret = pyotp.random_base32()

    with psycopg.connect(url, autocommit=True) as conn:
        conn.execute("CREATE EXTENSION IF NOT EXISTS citext")
        conn.execute(
            "INSERT INTO users(email, password_hash, totp_secret_enc, totp_enabled,"
            " role, activated_at) VALUES(%s,%s,%s,true,'superadmin', now())",
            (email, hash_password(pw1), encrypt(totp_secret)),
        )

    uri = pyotp.TOTP(totp_secret).provisioning_uri(name=email, issuer_name="Siaga")
    print("\nSuperadmin created. Add this to your authenticator NOW:\n")
    print(f"  secret: {totp_secret}")
    print(f"  uri:    {uri}\n")
    print("It is not stored anywhere you can read it back.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
