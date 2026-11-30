"""Persistent fixed-window rate limits and account lockouts."""

import time

from flask import current_app


def audit(connection, user_id, event, status):
    connection.execute(
        "INSERT INTO audit_logs (user_id, event, status) VALUES (?, ?, ?)",
        (user_id, event, status),
    )


def limit_state(connection, scope, subject, now):
    return connection.execute(
        """
        SELECT attempts, expires_at FROM auth_limits
        WHERE scope = ? AND subject = ? AND expires_at > ?
        """,
        (scope, subject, now),
    ).fetchone()


def save_limit(connection, scope, subject, attempts, expires_at):
    connection.execute(
        """
        INSERT INTO auth_limits (scope, subject, attempts, expires_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT (scope, subject) DO UPDATE
        SET attempts = excluded.attempts, expires_at = excluded.expires_at
        """,
        (scope, subject, attempts, expires_at),
    )


def limit_ip(connection, action, ip, user_id=None):
    """Reserve one attempt and return a retry delay when the bucket is full."""
    now = int(time.time())
    connection.execute("DELETE FROM auth_limits WHERE expires_at <= ?", (now,))
    scope = f"ip:{action}"
    state = limit_state(connection, scope, ip, now)
    count = state["attempts"] if state else 0
    expiry = state["expires_at"] if state else now + current_app.config["RATE_WINDOW"]
    maximum = current_app.config["IP_LIMITS"][action]

    if count <= maximum:
        save_limit(connection, scope, ip, count + 1, expiry)
    if count == maximum:
        audit(connection, user_id, f"{action.upper()}_RATE_LIMIT", "BLOCKED")
    return expiry - now if count >= maximum else 0


def lockout_remaining(connection, scope, subject):
    now = int(time.time())
    state = limit_state(connection, scope, subject, now)
    if state and state["attempts"] >= current_app.config["MAX_LOGIN_ATTEMPTS"]:
        return state["expires_at"] - now
    return 0


def record_attempt(connection, scope, subject, success, user_id):
    """Reset successful attempts or extend a bucket when a lockout begins."""
    if success:
        connection.execute(
            "DELETE FROM auth_limits WHERE scope = ? AND subject = ?", (scope, subject)
        )
        return 0

    now = int(time.time())
    state = limit_state(connection, scope, subject, now)
    count = state["attempts"] + 1 if state else 1
    duration = current_app.config["LOCKOUT_DURATION"]
    locked = count >= current_app.config["MAX_LOGIN_ATTEMPTS"]
    expiry = now + duration if locked or not state else state["expires_at"]
    save_limit(connection, scope, subject, count, expiry)
    if locked:
        audit(connection, user_id, f"{scope.upper()}_LOCKOUT", "BLOCKED")
        return duration
    return 0
