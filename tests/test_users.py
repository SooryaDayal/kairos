
import pytest

from server.database import (
    initialize_database,
    get_connection
)

from server.auth.users import (
    register_user,
    authenticate_user
)


PASSWORD = "KairosTest@2026"


@pytest.fixture
def database(tmp_path):

    path = tmp_path / "test_kairos.db"

    initialize_database(path)

    return path


def test_registration(database):

    success, message = register_user(
        "testuser",
        PASSWORD,
        database
    )

    assert success


def test_duplicate_username(database):

    register_user(
        "testuser",
        PASSWORD,
        database
    )

    success, message = register_user(
        "TESTUSER",
        PASSWORD,
        database
    )

    assert not success


def test_successful_authentication(database):

    register_user(
        "testuser",
        PASSWORD,
        database
    )

    result = authenticate_user(
        "testuser",
        PASSWORD,
        database
    )

    assert result is not None

    assert result["username"] == "testuser"

    assert "password_hash" not in result


def test_invalid_credentials(database):

    register_user(
        "testuser",
        PASSWORD,
        database
    )

    result = authenticate_user(
        "testuser",
        "IncorrectPassword",
        database
    )

    assert result is None


def test_unknown_user(database):

    assert authenticate_user(
        "unknownuser",
        PASSWORD,
        database
    ) is None


def test_sql_injection_input(database):

    result = authenticate_user(
        "' OR '1'='1",
        PASSWORD,
        database
    )

    assert result is None


def test_audit_logging(database):

    register_user(
        "testuser",
        PASSWORD,
        database
    )

    authenticate_user(
        "testuser",
        PASSWORD,
        database
    )

    authenticate_user(
        "testuser",
        "IncorrectPassword",
        database
    )

    with get_connection(database) as connection:

        logs = connection.execute(
            """
            SELECT event, status
            FROM audit_logs
            ORDER BY id
            """
        ).fetchall()

    assert len(logs) == 3

    assert logs[0]["event"] == "USER_REGISTRATION"

    assert logs[1]["status"] == "SUCCESS"

    assert logs[2]["status"] == "FAILED"


def test_plaintext_password_not_stored(database):

    register_user(
        "testuser",
        PASSWORD,
        database
    )

    with get_connection(database) as connection:

        user = connection.execute(
            """
            SELECT password_hash
            FROM users
            WHERE username = ?
            """,
            ("testuser",)
        ).fetchone()

    assert user["password_hash"] != PASSWORD

    assert PASSWORD not in user["password_hash"]
