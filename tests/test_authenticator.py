import base64
import os
import stat

import pytest

from authenticator.provisioning import import_profile, manual_profile
from authenticator.vault import Vault, VaultError
from server.auth.enrollment import build_provisioning_uri
from server.auth.totp import generate_totp, get_remaining_time, verify_totp


SECRET = base64.b32encode(bytes(range(32))).decode()
PASSPHRASE = "desktop-vault-test-passphrase"


def test_offline_generation_after_import():
    imported = import_profile(build_provisioning_uri("demo", SECRET))
    manual = manual_profile("KAIROS:demo", SECRET.lower().rstrip("="))
    assert imported == manual
    for timestamp, remaining in ((120, 60), (179, 1), (180, 60)):
        otp = generate_totp(imported.secret, timestamp)
        assert len(otp) == 6 and otp.isascii() and otp.isdigit()
        assert verify_totp(SECRET, otp, timestamp)
        assert get_remaining_time(timestamp) == remaining


@pytest.mark.parametrize("edit", [
    lambda uri: uri.replace("://totp/", "://hotp/"),
    lambda uri: uri.replace("SHA256", "SHA1"),
    lambda uri: uri.replace("period=60", "period=30"),
    lambda uri: uri.replace("digits=6", "digits=8"),
    lambda uri: uri.replace("&algorithm=SHA256", ""),
    lambda uri: uri + "&period=60",
    lambda uri: uri + "#fragment",
    lambda uri: uri.replace("KAIROS%3Ademo", "%FF"),
])
def test_rejects_malformed_or_incompatible_uri(edit):
    with pytest.raises(ValueError):
        import_profile(edit(build_provisioning_uri("demo", SECRET)))


@pytest.mark.parametrize("secret", ["", "1234", "ME======", "ß" * 32, SECRET + "=="])
def test_rejects_invalid_manual_secret(secret):
    with pytest.raises(ValueError):
        manual_profile("demo", secret)


def test_encrypted_vault_roundtrip(tmp_path):
    path = tmp_path / "profile.vault"
    vault = Vault.create(path, PASSPHRASE)
    profile = manual_profile("Demo account", SECRET)
    assert vault.profile is None
    assert Vault.unlock(path, PASSPHRASE).profile is None
    vault.set_profile(profile)

    saved = path.read_bytes()
    assert SECRET.encode() not in saved
    assert PASSPHRASE.encode() not in saved
    assert b"Demo account" not in saved
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert Vault.unlock(path, PASSPHRASE).profile == profile
    with pytest.raises(VaultError):
        Vault.unlock(path, "incorrect-vault-passphrase")

    with pytest.raises(FileExistsError):
        Vault.create(path, PASSPHRASE)
    assert path.read_bytes() == saved
    path.write_bytes(saved[:-5])
    with pytest.raises(VaultError):
        Vault.unlock(path, PASSPHRASE)
