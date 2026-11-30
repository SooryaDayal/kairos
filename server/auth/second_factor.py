"""
KAIROS - Second-Factor Authentication.

Implements TOTP verification and atomic
replay attack prevention.
"""

import time

from server.config import DATABASE_PATH
from server.database import get_connection

from server.auth.totp import (
    verify_totp,
    get_time_counter
)

from server.security.encryption import (
    decrypt_secret
)


def authenticate_second_factor(
    user_id,
    submitted_otp,
    db_path=DATABASE_PATH,
    *,
    connection=None
):

    timestamp = time.time()
    counter = get_time_counter(timestamp)

    with get_connection(db_path, connection=connection) as connection:

        user = connection.execute(
            """
            SELECT
                totp_secret,
                totp_enabled,
                last_totp_counter
            FROM users
            WHERE id = ?
            """,
            (user_id,)
        ).fetchone()

        if not user:
            return False

        if not user["totp_enabled"]:
            return False

        if not user["totp_secret"]:
            return False

        secret = decrypt_secret(
            user["totp_secret"]
        )

        success = False

        if verify_totp(
            secret,
            submitted_otp,
            timestamp
        ):

            cursor = connection.execute(
                """
                UPDATE users
                SET last_totp_counter = ?
                WHERE id = ?
                    AND last_totp_counter < ?
                    AND totp_enabled = 1
                    AND totp_secret = ?
                """,
                (
                    counter,
                    user_id,
                    counter,
                    user["totp_secret"]
                )
            )

            success = cursor.rowcount == 1

        connection.execute(
            """
            INSERT INTO audit_logs (
                user_id, event, status
            )
            VALUES (?, ?, ?)
            """,
            (
                user_id,
                "TOTP_AUTHENTICATION",
                "SUCCESS" if success else "FAILED"
            )
        )

        return success
