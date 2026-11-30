"""
KAIROS - TOTP Enrollment Service.
"""

import time

from io import BytesIO
from urllib.parse import quote, urlencode

import qrcode

from server.config import DATABASE_PATH
from server.database import get_connection

from server.auth.totp import (
    OTP_DIGITS,
    TIME_STEP,
    generate_secret,
    get_time_counter,
    verify_totp
)

from server.security.encryption import (
    encrypt_secret,
    decrypt_secret
)


def build_provisioning_uri(username, secret):

    issuer = "KAIROS"

    label = quote(
        f"{issuer}:{username}",
        safe=""
    )

    parameters = urlencode({
        "secret": secret.rstrip("="),
        "issuer": issuer,
        "algorithm": "SHA256",
        "digits": OTP_DIGITS,
        "period": TIME_STEP
    })

    return f"otpauth://totp/{label}?{parameters}"


def generate_qr_code(uri):

    image = qrcode.make(uri)
    buffer = BytesIO()

    image.save(buffer, format="PNG")

    return buffer.getvalue()


def begin_enrollment(user_id, db_path=DATABASE_PATH, *, connection=None):
    """Create or resume enrollment without rotating a pending secret."""

    with get_connection(db_path, connection=connection) as connection:
        if not connection.in_transaction:
            connection.execute("BEGIN IMMEDIATE")
        user = connection.execute(
            """
            SELECT username, totp_enabled, totp_secret
            FROM users
            WHERE id = ?
            """,
            (user_id,)
        ).fetchone()

        if user is None:
            raise ValueError("User not found.")

        if user["totp_enabled"]:
            raise ValueError(
                "Authenticator already enrolled."
            )

        if user["totp_secret"]:
            secret = decrypt_secret(user["totp_secret"])
        else:
            secret = generate_secret()
            connection.execute(
                """
                UPDATE users
                SET totp_secret = ?, last_totp_counter = -1
                WHERE id = ?
                """,
                (encrypt_secret(secret), user_id)
            )

        uri = build_provisioning_uri(
            user["username"],
            secret
        )

    return {
        "secret": secret,
        "uri": uri,
        "qr_code": generate_qr_code(uri)
    }


def confirm_enrollment(
    user_id,
    otp,
    db_path=DATABASE_PATH,
    *,
    connection=None
):

    timestamp = time.time()
    counter = get_time_counter(timestamp)

    with get_connection(db_path, connection=connection) as connection:

        user = connection.execute(
            """
            SELECT totp_secret, totp_enabled
            FROM users
            WHERE id = ?
            """,
            (user_id,)
        ).fetchone()

        if not user:
            return False

        if user["totp_enabled"]:
            return False

        if not user["totp_secret"]:
            return False

        secret = decrypt_secret(
            user["totp_secret"]
        )

        if not verify_totp(secret, otp, timestamp):
            return False

        cursor = connection.execute(
            """
            UPDATE users
            SET totp_enabled = 1,
                last_totp_counter = ?
            WHERE id = ?
                AND totp_enabled = 0
                AND totp_secret = ?
            """,
            (
                counter,
                user_id,
                user["totp_secret"]
            )
        )

        if cursor.rowcount != 1:
            return False

        connection.execute(
            """
            INSERT INTO audit_logs (
                user_id, event, status
            )
            VALUES (?, ?, ?)
            """,
            (
                user_id,
                "TOTP_ENROLLMENT",
                "SUCCESS"
            )
        )

        return True
