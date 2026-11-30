import pytest

from cryptography.fernet import Fernet

from server.database import (
    initialize_database,
    get_connection
)

from server.auth.users import (
    register_user,
    authenticate_user
)

from server.auth.enrollment import (
    begin_enrollment,
    confirm_enrollment
)

from server.auth.second_factor import (
    authenticate_second_factor
)

from server.auth.totp import generate_totp


@pytest.fixture
def account(tmp_path, monkeypatch):

    monkeypatch.setenv(
        "KAIROS_MASTER_KEY",
        Fernet.generate_key().decode()
    )

    database = tmp_path / "kairos_test.db"

    initialize_database(database)

    register_user(
        "testuser",
        "KairosTest@2026",
        database
    )

    user = authenticate_user(
        "testuser",
        "KairosTest@2026",
        database
    )

    enrollment = begin_enrollment(
        user["id"],
        database
    )

    return database, user["id"], enrollment


def test_encrypted_secret_storage(account):

    database, user_id, enrollment = account

    with get_connection(database) as connection:

        user = connection.execute(
            """
            SELECT totp_secret
            FROM users
            WHERE id = ?
            """,
            (user_id,)
        ).fetchone()

    assert user["totp_secret"] != enrollment["secret"]


def test_provisioning_uri(account):

    _, _, enrollment = account

    uri = enrollment["uri"]

    assert uri.startswith("otpauth://totp/")
    assert "algorithm=SHA256" in uri
    assert "period=60" in uri
    assert "digits=6" in uri


def test_qr_generation(account):

    _, _, enrollment = account

    assert enrollment["qr_code"].startswith(
        b"\x89PNG\r\n\x1a\n"
    )


def test_unconfirmed_authenticator(account, monkeypatch):

    database, user_id, enrollment = account

    monkeypatch.setattr("time.time", lambda: 120)

    otp = generate_totp(enrollment["secret"])

    assert not authenticate_second_factor(
        user_id, otp, database
    )


def test_valid_enrollment(account, monkeypatch):

    database, user_id, enrollment = account

    monkeypatch.setattr("time.time", lambda: 120)

    otp = generate_totp(enrollment["secret"])

    assert confirm_enrollment(
        user_id, otp, database
    )


def test_invalid_enrollment(account, monkeypatch):

    database, user_id, enrollment = account

    monkeypatch.setattr("time.time", lambda: 120)

    otp = generate_totp(enrollment["secret"])

    wrong = str(
        (int(otp) + 1) % 1000000
    ).zfill(6)

    assert not confirm_enrollment(
        user_id, wrong, database
    )


def test_replay_prevention(account, monkeypatch):

    database, user_id, enrollment = account

    monkeypatch.setattr("time.time", lambda: 120)

    otp = generate_totp(enrollment["secret"])

    assert confirm_enrollment(
        user_id, otp, database
    )

    monkeypatch.setattr("time.time", lambda: 180)

    new_otp = generate_totp(enrollment["secret"])

    assert authenticate_second_factor(
        user_id, new_otp, database
    )

    assert not authenticate_second_factor(
        user_id, new_otp, database
    )


def test_prevent_reenrollment(account, monkeypatch):

    database, user_id, enrollment = account

    monkeypatch.setattr("time.time", lambda: 120)

    otp = generate_totp(enrollment["secret"])

    assert confirm_enrollment(
        user_id, otp, database
    )

    with pytest.raises(ValueError):

        begin_enrollment(user_id, database)
