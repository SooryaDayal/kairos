import pytest

from cryptography.fernet import Fernet, InvalidToken

from server.security.encryption import (
    encrypt_secret,
    decrypt_secret
)


@pytest.fixture(autouse=True)
def encryption_key(monkeypatch):

    monkeypatch.setenv(
        "KAIROS_MASTER_KEY",
        Fernet.generate_key().decode()
    )


def test_encryption_roundtrip():

    secret = "KAIROS_TEST_SECRET"

    assert decrypt_secret(
        encrypt_secret(secret)
    ) == secret


def test_plaintext_not_exposed():

    secret = "KAIROS_TEST_SECRET"

    assert secret not in encrypt_secret(secret)


def test_randomized_encryption():

    secret = "KAIROS_TEST_SECRET"

    assert encrypt_secret(secret) != encrypt_secret(secret)


def test_wrong_encryption_key(monkeypatch):

    encrypted = encrypt_secret("KAIROS_TEST_SECRET")

    monkeypatch.setenv(
        "KAIROS_MASTER_KEY",
        Fernet.generate_key().decode()
    )

    with pytest.raises(InvalidToken):
        decrypt_secret(encrypted)


def test_tampered_ciphertext():

    encrypted = encrypt_secret("KAIROS_TEST_SECRET")

    with pytest.raises(InvalidToken):
        decrypt_secret("INVALID" + encrypted)
