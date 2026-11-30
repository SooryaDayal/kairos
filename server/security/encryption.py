"""
KAIROS - Authenticated Secret Encryption.

Protects TOTP shared secrets stored in SQLite.
"""

import os

from dotenv import load_dotenv
from cryptography.fernet import Fernet

from server.config import BASE_DIR


load_dotenv(BASE_DIR / ".env")


def get_cipher():
    """Initialize Fernet using the master key."""

    key = os.getenv("KAIROS_MASTER_KEY")

    if not key:
        raise RuntimeError(
            "KAIROS_MASTER_KEY is not configured."
        )

    return Fernet(key.encode("ascii"))


def encrypt_secret(secret):
    """Encrypt a TOTP shared secret."""

    return get_cipher().encrypt(
        secret.encode("utf-8")
    ).decode("ascii")


def decrypt_secret(encrypted_secret):
    """Decrypt and authenticate a stored secret."""

    return get_cipher().decrypt(
        encrypted_secret.encode("ascii")
    ).decode("utf-8")
