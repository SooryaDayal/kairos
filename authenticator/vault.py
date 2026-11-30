"""Local, password-protected storage for the desktop authenticator."""

import base64
import json
import os
import sys
import tempfile
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from authenticator.provisioning import manual_profile


MAGIC = b"KAIROS1"
SALT_BYTES = 16
MAX_VAULT_BYTES = 4096


class VaultError(Exception):
    """An unreadable vault or incorrect passphrase."""


def vault_path():
    if sys.platform == "win32":
        root = Path(os.getenv("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    elif sys.platform == "darwin":
        root = Path.home() / "Library" / "Application Support"
    else:
        root = Path(os.getenv("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return root / "KAIROS" / "authenticator.vault"


def derive_cipher(passphrase, salt):
    kdf = Scrypt(salt=salt, length=32, n=2**17, r=8, p=1)
    return Fernet(base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8"))))


class Vault:
    def __init__(self, path, salt, cipher, profile):
        self.path = path
        self._salt = salt
        self._cipher = cipher
        self.profile = profile

    @classmethod
    def create(cls, path, passphrase):
        if not 12 <= len(passphrase) <= 128:
            raise VaultError("Use a vault passphrase of 12 to 128 characters.")
        salt = os.urandom(SALT_BYTES)
        vault = cls(path, salt, derive_cipher(passphrase, salt), None)
        vault._write(None, creating=True)
        return vault

    @classmethod
    def unlock(cls, path, passphrase):
        with path.open("rb") as handle:
            contents = handle.read(MAX_VAULT_BYTES + 1)
        header_length = len(MAGIC) + SALT_BYTES
        if (
            not contents.startswith(MAGIC)
            or not header_length < len(contents) <= MAX_VAULT_BYTES
            or not 12 <= len(passphrase) <= 128
        ):
            raise VaultError("The passphrase is incorrect or the vault is unreadable.")

        salt = contents[len(MAGIC):header_length]
        cipher = derive_cipher(passphrase, salt)
        try:
            payload = json.loads(cipher.decrypt(contents[header_length:]))
            profile = None if payload is None else manual_profile(payload["label"], payload["secret"])
        except (InvalidToken, ValueError, KeyError, TypeError, AttributeError):
            raise VaultError("The passphrase is incorrect or the vault is unreadable.") from None
        return cls(path, salt, cipher, profile)

    def set_profile(self, profile):
        self._write({"label": profile.label, "secret": profile.secret})
        self.profile = profile

    def _write(self, payload, *, creating=False):
        contents = MAGIC + self._salt + self._cipher.encrypt(json.dumps(payload).encode("utf-8"))
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        handle = tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False)
        temporary = Path(handle.name)
        try:
            with handle:
                handle.write(contents)
                handle.flush()
                os.fsync(handle.fileno())
            if creating and os.name == "nt":
                # Windows rename fails if the destination already exists.
                os.rename(temporary, self.path)
            elif creating:
                os.link(temporary, self.path)
            else:
                os.replace(temporary, self.path)
        finally:
            temporary.unlink(missing_ok=True)
