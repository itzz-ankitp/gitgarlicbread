from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(_env("GP_DATA_DIR", str(BASE_DIR / "data"))))
    database_url: str = field(default_factory=lambda: _env("GP_DATABASE_URL", ""))
    key_dir: Path = field(default_factory=lambda: Path(_env("GP_KEY_DIR", "")) if _env("GP_KEY_DIR", "") else None)
    beacon_url: str = field(default_factory=lambda: _env("GP_BEACON_URL", "http://127.0.0.1:8100"))
    cors_origins: list[str] = field(
        default_factory=lambda: [o for o in _env("GP_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if o]
    )
    cookie_secure: bool = field(default_factory=lambda: _env("GP_COOKIE_SECURE", "false").lower() == "true")
    session_ttl_minutes: int = field(default_factory=lambda: int(_env("GP_SESSION_TTL_MIN", "480")))
    demo_mode: bool = field(default_factory=lambda: _env("GP_DEMO_MODE", "true").lower() == "true")
    # Release policy
    approval_window_before_s: int = field(default_factory=lambda: int(_env("GP_APPROVAL_WINDOW_S", str(6 * 3600))))
    token_validity_s: int = field(default_factory=lambda: int(_env("GP_TOKEN_VALIDITY_S", str(4 * 3600))))

    def __post_init__(self):
        self.data_dir.mkdir(parents=True, exist_ok=True)
        if not self.database_url:
            self.database_url = f"sqlite:///{self.data_dir / 'ghostpaper.db'}"
        if self.key_dir is None:
            self.key_dir = self.data_dir / "keys"
        self.key_dir.mkdir(parents=True, exist_ok=True)
        (self.data_dir / "evidence" / "original").mkdir(parents=True, exist_ok=True)
        (self.data_dir / "evidence" / "derived").mkdir(parents=True, exist_ok=True)


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings


def reset_settings(s: Settings | None = None) -> None:
    global _settings
    _settings = s
