"""Validate manual and URI enrollments for the KAIROS TOTP profile."""

import base64
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, urlsplit

from server.auth.totp import OTP_DIGITS, TIME_STEP


@dataclass(frozen=True)
class Profile:
    label: str
    secret: str = field(repr=False)


def manual_profile(label, secret):
    label = label.strip()
    if not 1 <= len(label) <= 80 or not label.isprintable():
        raise ValueError("Enter an account label of 1 to 80 printable characters.")

    cleaned = "".join(secret.split())
    if not cleaned.isascii():
        raise ValueError("Enter a valid Base32 setup secret.")
    cleaned = cleaned.upper()
    unpadded = cleaned.rstrip("=")
    padded = unpadded + "=" * (-len(unpadded) % 8)
    if len(padded) > 104 or cleaned not in (unpadded, padded):
        raise ValueError("Enter a valid Base32 setup secret.")
    try:
        raw = base64.b32decode(padded)
    except ValueError:
        raise ValueError("Enter a valid Base32 setup secret.") from None

    if not 16 <= len(raw) <= 64 or base64.b32encode(raw).decode("ascii") != padded:
        raise ValueError("Enter a Base32 setup secret containing 16 to 64 bytes.")
    return Profile(label, padded)


def import_profile(uri):
    uri = uri.strip()
    if len(uri) > 2048 or not uri.isascii() or any(ord(c) <= 32 for c in uri):
        raise ValueError("Enter a valid authenticator provisioning URI.")
    try:
        parts = urlsplit(uri)
        pairs = parse_qsl(
            parts.query, keep_blank_values=True, strict_parsing=True, errors="strict", max_num_fields=12
        )
        label = unquote(parts.path.removeprefix("/"), errors="strict")
    except ValueError:
        raise ValueError("Enter a valid authenticator provisioning URI.") from None

    parameters = dict(pairs)
    if (
        parts.scheme != "otpauth"
        or parts.netloc != "totp"
        or parts.fragment
        or len(parameters) != len(pairs)
    ):
        raise ValueError("Enter a valid TOTP provisioning URI.")
    if (
        parameters.get("algorithm", "").upper() != "SHA256"
        or parameters.get("digits", str(OTP_DIGITS)) != str(OTP_DIGITS)
        or parameters.get("period") != str(TIME_STEP)
    ):
        raise ValueError("KAIROS requires SHA-256, six digits and a 60-second period.")
    return manual_profile(label, parameters.get("secret", ""))
