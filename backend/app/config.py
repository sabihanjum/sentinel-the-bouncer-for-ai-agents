from pathlib import Path
import os
from dotenv import load_dotenv


load_dotenv(Path(__file__).resolve().parents[1] / ".env")


BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = BASE_DIR / "demo_data"
SANDBOX_DIR = DATA_DIR / "sandbox"
DATABASE_PATH = DATA_DIR / "demo.db"
AUDIT_DATABASE_PATH = DATA_DIR / "sentinel.db"
APP_DATA_DIR = BASE_DIR / "app_data"

APP_DATA_DIR.mkdir(parents=True, exist_ok=True)
SANDBOX_DIR.mkdir(parents=True, exist_ok=True)


def env(name: str, default: str) -> str:
    return os.getenv(name, default)
