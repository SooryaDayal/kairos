
from server.auth.password import (
    hash_password,
    verify_password,
    validate_password
)


TEST_PASSWORD = "KairosTest@2026"


def test_password_hashing():
    stored = hash_password(TEST_PASSWORD)

    assert stored != TEST_PASSWORD

    assert stored.startswith("pbkdf2_sha256$")


def test_valid_password():
    stored = hash_password(TEST_PASSWORD)

    assert verify_password(
        TEST_PASSWORD,
        stored
    )


def test_invalid_password():
    stored = hash_password(TEST_PASSWORD)

    assert not verify_password(
        "IncorrectPassword",
        stored
    )


def test_random_salt():
    first = hash_password(TEST_PASSWORD)
    second = hash_password(TEST_PASSWORD)

    assert first != second


def test_short_password():
    assert not validate_password("short")


def test_password_length_limit():
    assert not validate_password("a" * 129)


def test_malformed_hash():
    assert not verify_password(
        TEST_PASSWORD,
        "invalid-hash"
    )


def test_password_hash_parameters():
    stored = hash_password(TEST_PASSWORD)

    algorithm, rounds, salt, digest = stored.split("$")

    assert algorithm == "pbkdf2_sha256"

    assert int(rounds) == 600_000

    assert len(bytes.fromhex(salt)) == 16

    assert len(bytes.fromhex(digest)) == 32
