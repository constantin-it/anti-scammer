import os
from pathlib import Path
from typing import List
from pydantic import BaseModel
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def _parse_int_env(name: str, default: int = 0) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


class Config(BaseModel):
    BOT_TOKEN: str = os.getenv("BOT_TOKEN", "").strip()
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "").strip()
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-3.8-flash").strip()
    ADMIN_ID: int = _parse_int_env("ADMIN_ID", 0)
    WEB_HOST: str = os.getenv("WEB_HOST", "127.0.0.1").strip()
    WEB_PORT: int = _parse_int_env("WEB_PORT", 8080)
    ADMIN_WEB_USER: str = os.getenv("ADMIN_WEB_USER", "admin").strip()
    ADMIN_WEB_PASSWORD: str = os.getenv("ADMIN_WEB_PASSWORD", "").strip()

    def validate_required(self) -> List[str]:
        """Возвращает список отсутствующих обязательных переменных окружения."""
        missing = []
        if not self.BOT_TOKEN:
            missing.append("BOT_TOKEN")
        if not self.GEMINI_API_KEY:
            missing.append("GEMINI_API_KEY")
        return missing


config = Config()
