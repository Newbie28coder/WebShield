import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


class Config:
    SECRET_KEY = os.environ.get("WEBSHIELD_SECRET", "dev-only-change-me")
    REQUEST_TIMEOUT = 5  # seconds; NFR-10
    # FR-04: lab mode allows localhost and private addresses. Off by default.
    LAB_MODE = os.environ.get("WEBSHIELD_LAB_MODE", "0") == "1"
    DATABASE_PATH = BASE_DIR / "webshield.db"