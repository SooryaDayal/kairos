
"""
KAIROS - SQLite Database Management.
"""

import sqlite3

from contextlib import contextmanager
from pathlib import Path

from server.config import DATABASE_PATH


@contextmanager
def get_connection(db_path=DATABASE_PATH, *, connection=None):
    """Open and safely close a database connection."""

    if connection is not None:
        yield connection
        return

    db_path = Path(db_path)

    db_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    connection = sqlite3.connect(db_path)

    connection.row_factory = sqlite3.Row

    try:
        connection.execute("PRAGMA foreign_keys = ON")

        yield connection

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def initialize_database(db_path=DATABASE_PATH):
    """Initialize the required database tables."""

    with get_connection(db_path) as connection:

        connection.executescript("""

            BEGIN IMMEDIATE;

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                totp_secret TEXT,
                totp_enabled INTEGER NOT NULL DEFAULT 0
                    CHECK (totp_enabled IN (0, 1)),
                created_at TEXT NOT NULL
                    DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                event TEXT NOT NULL,
                status TEXT NOT NULL,
                timestamp TEXT NOT NULL
                    DEFAULT CURRENT_TIMESTAMP,

                FOREIGN KEY (user_id)
                    REFERENCES users(id)
                    ON DELETE SET NULL
            );

            CREATE INDEX IF NOT EXISTS idx_audit_user
                ON audit_logs(user_id);

            CREATE TABLE IF NOT EXISTS web_sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                stage TEXT NOT NULL CHECK (stage IN ('pending', 'verified')),
                expires_at INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_session_expiry
                ON web_sessions(expires_at);

            CREATE TABLE IF NOT EXISTS auth_limits (
                scope TEXT NOT NULL,
                subject TEXT NOT NULL,
                attempts INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                PRIMARY KEY (scope, subject)
            );

            CREATE INDEX IF NOT EXISTS idx_limit_expiry
                ON auth_limits(expires_at);

        """)


        # Migration: track the last accepted TOTP counter.
        columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(users)"
            ).fetchall()
        }

        if "last_totp_counter" not in columns:
            connection.execute(
                "ALTER TABLE users "
                "ADD COLUMN last_totp_counter "
                "INTEGER NOT NULL DEFAULT -1"
            )


if __name__ == "__main__":
    initialize_database()

    print("[KAIROS] Database initialized successfully.")
