import sqlite3

import pytest
from cryptography.fernet import Fernet
from dotenv import dotenv_values

from server import setup
from server.database import get_connection, initialize_database


def test_migrate_legacy_database(tmp_path):
    path = tmp_path / "legacy.db"
    connection = sqlite3.connect(path)
    try:
        with connection:
            connection.executescript("""
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    totp_secret TEXT,
                    totp_enabled INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                INSERT INTO users (username, password_hash) VALUES ('legacy_user', 'test-hash');
            """)
    finally:
        connection.close()

    initialize_database(path)
    initialize_database(path)
    with get_connection(path) as connection:
        legacy = connection.execute("SELECT * FROM users").fetchone()
        assert legacy["username"] == "legacy_user"
        assert legacy["password_hash"] == "test-hash"
        assert legacy["last_totp_counter"] == -1
        assert connection.execute("SELECT count(*) FROM web_sessions").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM auth_limits").fetchone()[0] == 0


def test_setup_preserves_existing_keys(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(setup, "BASE_DIR", tmp_path)
    monkeypatch.setattr(setup, "DATABASE_PATH", tmp_path / "local.db")
    monkeypatch.delenv("KAIROS_MASTER_KEY", raising=False)
    monkeypatch.delenv("KAIROS_SESSION_KEY", raising=False)
    monkeypatch.delenv("KAIROS_DATABASE_PATH", raising=False)
    path = tmp_path / ".env"

    setup.main()
    settings = dotenv_values(path)
    Fernet(settings["KAIROS_MASTER_KEY"])
    assert len(settings["KAIROS_SESSION_KEY"]) >= 32
    setup.DATABASE_PATH.touch()
    setup.main()
    assert dotenv_values(path) == settings
    output = capsys.readouterr().out
    assert all(value not in output for value in settings.values())

    path.write_text("KAIROS_MASTER_KEY=\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="original KAIROS_MASTER_KEY"):
        setup.main()
