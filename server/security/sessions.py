"""Short-lived, revocable web sessions with opaque browser tokens."""

import hashlib
import secrets
import time

from flask import current_app, g, session

from server.database import get_connection


def token_hash(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def find_session(connection):
    token = session.get("token")
    if token is None:
        return None
    return connection.execute(
        """
        SELECT s.user_id, s.stage, u.username, u.totp_enabled
        FROM web_sessions AS s JOIN users AS u ON u.id = s.user_id
        WHERE s.token_hash = ? AND s.expires_at > ?
        """,
        (token_hash(token), int(time.time())),
    ).fetchone()


def load_session():
    g.identity = None
    if "token" in session:
        with get_connection(current_app.config["DATABASE"]) as connection:
            g.identity = find_session(connection)
        if g.identity is None:
            session.clear()


def revoke_session(connection):
    token = session.get("token")
    if token is not None:
        connection.execute(
            "DELETE FROM web_sessions WHERE token_hash = ?", (token_hash(token),)
        )


def issue_session(connection, user_id, stage):
    """Rotate the session and return the new token after writing its digest."""
    now = int(time.time())
    ttl = current_app.config[
        "PENDING_TIMEOUT" if stage == "pending" else "SESSION_TIMEOUT"
    ]
    revoke_session(connection)
    connection.execute("DELETE FROM web_sessions WHERE expires_at <= ?", (now,))
    token = secrets.token_urlsafe(32)
    connection.execute(
        """
        INSERT INTO web_sessions (token_hash, user_id, stage, expires_at)
        VALUES (?, ?, ?, ?)
        """,
        (token_hash(token), user_id, stage, now + ttl),
    )
    return token


def set_browser_session(token):
    session.clear()
    session["token"] = token
