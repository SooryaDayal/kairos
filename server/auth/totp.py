
"""
KAIROS - Custom Time-Based One-Time Password Engine.

Algorithm: HMAC-SHA256
Time interval: 60 seconds
OTP length: 6 digits
"""

import time
import hmac
import hashlib
import secrets
import base64


TIME_STEP = 60
OTP_DIGITS = 6
SECRET_BYTES = 32


def generate_secret():
    """Generate a cryptographically secure Base32 secret."""

    random_bytes = secrets.token_bytes(SECRET_BYTES)

    return base64.b32encode(random_bytes).decode("ascii")


def get_time_counter(timestamp=None, interval=TIME_STEP):
    """Convert Unix time into a discrete time counter."""

    if timestamp is None:
        timestamp = time.time()

    return int(timestamp // interval)


def generate_totp(
    secret,
    timestamp=None,
    interval=TIME_STEP,
    digits=OTP_DIGITS
):
    """Generate a time-based OTP using HMAC-SHA256."""

    counter = get_time_counter(timestamp, interval)

    key = base64.b32decode(secret, casefold=True)

    counter_bytes = counter.to_bytes(8, byteorder="big")

    digest = hmac.new(
        key,
        counter_bytes,
        hashlib.sha256
    ).digest()

    offset = digest[-1] & 0x0F

    truncated = int.from_bytes(
        digest[offset:offset + 4],
        byteorder="big"
    ) & 0x7FFFFFFF

    otp = truncated % (10 ** digits)

    return str(otp).zfill(digits)


def verify_totp(secret, submitted_otp, timestamp=None):
    """Verify an OTP against the current time window."""

    if not isinstance(submitted_otp, str):
        return False

    if (
        len(submitted_otp) != OTP_DIGITS
        or not submitted_otp.isascii()
        or not submitted_otp.isdigit()
    ):
        return False

    expected_otp = generate_totp(secret, timestamp)

    return hmac.compare_digest(
        expected_otp,
        submitted_otp
    )


def get_remaining_time(timestamp=None):
    """Return the seconds remaining in the current window."""

    if timestamp is None:
        timestamp = time.time()

    return TIME_STEP - (int(timestamp) % TIME_STEP)
