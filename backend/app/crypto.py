"""Symmetric encryption for secrets held at rest, and password hashing."""
from __future__ import annotations

import hashlib
import hmac
import os

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import settings

_ph = PasswordHasher()


def encrypt(plaintext: str) -> bytes:
    nonce = os.urandom(12)
    ct = AESGCM(settings().secret_key).encrypt(nonce, plaintext.encode(), None)
    return nonce + ct


def decrypt(blob: bytes) -> str:
    return AESGCM(settings().secret_key).decrypt(blob[:12], blob[12:], None).decode()


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(stored: str, password: str) -> bool:
    try:
        return _ph.verify(stored, password)
    except VerifyMismatchError:
        return False


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def verify_hmac(secret_hex: str, body: bytes, signature_hex: str) -> bool:
    """Constant-time comparison. Never use == on a signature."""
    expected = hmac.new(bytes.fromhex(secret_hex), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, (signature_hex or "").lower())
