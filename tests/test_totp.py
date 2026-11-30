
import base64

from server.auth.totp import (
    generate_secret,
    generate_totp,
    verify_totp,
    get_time_counter,
    get_remaining_time
)


def test_secret_generation():
    secret = generate_secret()
    assert len(base64.b32decode(secret)) == 32


def test_unique_secrets():
    assert generate_secret() != generate_secret()


def test_otp_format():
    otp = generate_totp(generate_secret())
    assert len(otp) == 6
    assert otp.isdigit()


def test_same_time_window():
    secret = generate_secret()

    otp1 = generate_totp(secret, timestamp=120)
    otp2 = generate_totp(secret, timestamp=179)

    assert otp1 == otp2


def test_time_window_transition():
    assert get_time_counter(179) == 2
    assert get_time_counter(180) == 3


def test_valid_otp():
    secret = generate_secret()
    otp = generate_totp(secret, timestamp=120)

    assert verify_totp(secret, otp, timestamp=120)


def test_invalid_otp():
    secret = generate_secret()
    otp = generate_totp(secret, timestamp=120)

    wrong_otp = str(
        (int(otp) + 1) % 1000000
    ).zfill(6)

    assert not verify_totp(
        secret, wrong_otp, timestamp=120
    )


def test_malformed_otp():
    secret = generate_secret()

    assert not verify_totp(secret, "ABC123")
    assert not verify_totp(secret, "123")
    assert not verify_totp(secret, "")


def test_countdown():
    assert get_remaining_time(120) == 60
    assert get_remaining_time(150) == 30
    assert get_remaining_time(179) == 1


def test_rfc6238_sha256_reference():
    raw_secret = b"12345678901234567890123456789012"

    secret = base64.b32encode(
        raw_secret
    ).decode("ascii")

    result = generate_totp(
        secret,
        timestamp=59,
        interval=30,
        digits=8
    )

    assert result == "46119246"
