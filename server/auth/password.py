
"""
KAIROS - Password Security Engine.

Implements salted PBKDF2-HMAC-SHA256 password hashing
and timing-safe password verification.
"""

import hashlib
import hmac
import secrets


ITERATIONS = 600_000
SALT_BYTES = 16
HASH_BYTES = 32
ALGORITHM = "pbkdf2_sha256"


def validate_password(password):
    """Validate password length."""

    if not isinstance(password, str):
        return False

    return 12 <= len(password) <= 128


def hash_password(password):
    """Generate a salted password hash."""

    if not validate_password(password):
        raise ValueError(
            "Password must contain 12 to 128 characters."
        )

    salt = secrets.token_bytes(SALT_BYTES)

    derived_key = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        ITERATIONS,
        dklen=HASH_BYTES
    )

    return (
        f"{ALGORITHM}$"
        f"{ITERATIONS}$"
        f"{salt.hex()}$"
        f"{derived_key.hex()}"
    )


def verify_password(password, stored_hash):
    """Verify a password against its stored hash."""

    if not validate_password(password):
        return False

    try:
        algorithm, rounds, salt, expected = (
            stored_hash.split("$")
        )

        iterations = int(rounds)

        if algorithm != ALGORITHM:
            return False

        if not 600_000 <= iterations <= 2_000_000:
            return False

        salt_bytes = bytes.fromhex(salt)
        expected_bytes = bytes.fromhex(expected)

        if len(salt_bytes) != SALT_BYTES:
            return False

        if len(expected_bytes) != HASH_BYTES:
            return False

        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt_bytes,
            iterations,
            dklen=HASH_BYTES
        )

        return hmac.compare_digest(
            actual,
            expected_bytes
        )

    except (ValueError, TypeError, AttributeError):
        return False
