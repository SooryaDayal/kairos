"""Initialize missing local portal secrets without displaying them."""

import os
import secrets
from pathlib import Path

from cryptography.fernet import Fernet
from dotenv import dotenv_values, set_key

from server.config import BASE_DIR, DATABASE_PATH


def main():
    path = BASE_DIR / ".env"
    settings = {**dotenv_values(path), **os.environ}
    database = Path(settings.get("KAIROS_DATABASE_PATH") or DATABASE_PATH)
    if not settings.get("KAIROS_MASTER_KEY") and database.exists():
        raise SystemExit("An existing database requires its original KAIROS_MASTER_KEY.")

    generators = {
        "KAIROS_MASTER_KEY": lambda: Fernet.generate_key().decode("ascii"),
        "KAIROS_SESSION_KEY": lambda: secrets.token_urlsafe(48),
    }
    for name, generate in generators.items():
        if not settings.get(name):
            path.touch(mode=0o600, exist_ok=True)
            set_key(path, name, generate())
    print("Local KAIROS configuration is ready.")


if __name__ == "__main__":
    main()
