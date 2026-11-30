
"""
KAIROS - Application Configuration.
"""

from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent

DATA_DIR = BASE_DIR / "data"

DATABASE_PATH = DATA_DIR / "kairos.db"

APP_NAME = "KAIROS"

APP_VERSION = "0.1.0"

MAX_LOGIN_ATTEMPTS = 5

LOCKOUT_DURATION = 300

SESSION_TIMEOUT = 900
