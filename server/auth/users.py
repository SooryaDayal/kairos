
"""
KAIROS - User Registration and Authentication.

Handles the first authentication factor.
"""

import re
import sqlite3

from server.config import DATABASE_PATH
from server.database import get_connection

from server.auth.password import (
    hash_password,
    verify_password,
    validate_password
)


USERNAME_PATTERN = re.compile(
    r"^[a-zA-Z0-9_.-]{3,32}$"
)

# Public dummy credential used only to reduce
# username-dependent authentication timing differences.
DUMMY_HASH = hash_password(
    "kairos-dummy-credential"
)


def validate_username(username):
    """Validate the username format."""

    if not isinstance(username, str):
        return False

    return bool(
        USERNAME_PATTERN.fullmatch(username)
    )


def register_user(
    username,
    password,
    db_path=DATABASE_PATH
):
    """Register a new user with a hashed password."""

    if not validate_username(username):
        return False, "Invalid username."

    if not validate_password(password):
        return False, (
            "Password must contain "
            "12 to 128 characters."
        )

    username = username.lower()

    password_hash = hash_password(password)

    try:

        with get_connection(db_path) as connection:

            cursor = connection.execute(
                """
                INSERT INTO users (
                    username,
                    password_hash
                )
                VALUES (?, ?)
                """,
                (username, password_hash)
            )

            connection.execute(
                """
                INSERT INTO audit_logs (
                    user_id,
                    event,
                    status
                )
                VALUES (?, ?, ?)
                """,
                (
                    cursor.lastrowid,
                    "USER_REGISTRATION",
                    "SUCCESS"
                )
            )

        return True, "Registration successful."

    except sqlite3.IntegrityError:
        return False, "Username unavailable."


def authenticate_user(
    username,
    password,
    db_path=DATABASE_PATH,
    *,
    connection=None
):
    """Verify the first authentication factor."""

    if not validate_username(username):
        return None

    username = username.lower()

    with get_connection(db_path, connection=connection) as connection:

        user = connection.execute(
            """
            SELECT
                id,
                username,
                password_hash,
                totp_enabled
            FROM users
            WHERE username = ?
            """,
            (username,)
        ).fetchone()

        stored_hash = (
            user["password_hash"]
            if user else DUMMY_HASH
        )

        password_valid = verify_password(
            password,
            stored_hash
        )

        authenticated = (
            user is not None
            and password_valid
        )

        connection.execute(
            """
            INSERT INTO audit_logs (
                user_id,
                event,
                status
            )
            VALUES (?, ?, ?)
            """,
            (
                user["id"] if user else None,
                "PASSWORD_AUTHENTICATION",
                "SUCCESS" if authenticated else "FAILED"
            )
        )

        if not authenticated:
            return None

        return {
            "id": user["id"],
            "username": user["username"],
            "totp_enabled": bool(
                user["totp_enabled"]
            )
        }
