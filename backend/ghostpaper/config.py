from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


def _bool(name: str, default: str) -> bool:
    return _env(name, default).strip().lower() in ("1", "true", "yes")


class ConfigError(RuntimeError):
    """Raised at startup when the configuration is unsafe for the declared environment."""


@dataclass
class Settings:
    # "development" or "production". Production refuses demo mode and seeded/demo credentials.
    environment: str = field(default_factory=lambda: _env("GP_ENV", "development").strip().lower())
    data_dir: Path = field(default_factory=lambda: Path(_env("GP_DATA_DIR", str(BASE_DIR / "data"))))
    database_url: str = field(default_factory=lambda: _env("GP_DATABASE_URL", ""))
    key_dir: Path = field(default_factory=lambda: Path(_env("GP_KEY_DIR", "")) if _env("GP_KEY_DIR", "") else None)
    # Investigation office key custody. Production: only the PUBLIC key is configured on the API host
    # (GP_INVESTIGATION_OFFICE_PK); the private key is held by the investigation office and supplied
    # only to the investigation workstation (GP_INVESTIGATION_KEY_DIR). Never inside GP_KEY_DIR.
    investigation_key_dir: Path = field(default_factory=lambda: Path(_env("GP_INVESTIGATION_KEY_DIR", "")) if _env("GP_INVESTIGATION_KEY_DIR", "") else None)
    investigation_office_pk: str = field(default_factory=lambda: _env("GP_INVESTIGATION_OFFICE_PK", ""))
    beacon_url: str = field(default_factory=lambda: _env("GP_BEACON_URL", "http://127.0.0.1:8100"))
    beacon_token: str = field(default_factory=lambda: _env("GP_BEACON_TOKEN", ""))
    cors_origins: list[str] = field(
        default_factory=lambda: [o for o in _env("GP_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if o]
    )
    # Reverse proxies whose X-Forwarded-For is trusted (comma-separated IPs). Empty = trust none.
    trusted_proxies: list[str] = field(default_factory=lambda: [p.strip() for p in _env("GP_TRUSTED_PROXIES", "").split(",") if p.strip()])
    cookie_secure: bool = field(default_factory=lambda: _bool("GP_COOKIE_SECURE", "false"))
    session_ttl_minutes: int = field(default_factory=lambda: int(_env("GP_SESSION_TTL_MIN", "480")))
    # Demo mode (seeded synthetic accounts, simulated trustee key ceremony, synthetic leak simulation)
    # is OFF unless explicitly enabled. dev.sh and the test-suite enable it; production must not.
    demo_mode: bool = field(default_factory=lambda: _bool("GP_DEMO_MODE", "false"))
    # Release policy
    approval_window_before_s: int = field(default_factory=lambda: int(_env("GP_APPROVAL_WINDOW_S", str(6 * 3600))))
    token_validity_s: int = field(default_factory=lambda: int(_env("GP_TOKEN_VALIDITY_S", str(4 * 3600))))
    # Audit witness policy: a tail of un-witnessed events larger/older than this is reported INCOMPLETE.
    audit_max_unwitnessed_events: int = field(default_factory=lambda: int(_env("GP_AUDIT_MAX_TAIL", "25")))
    audit_max_unwitnessed_age_s: int = field(default_factory=lambda: int(_env("GP_AUDIT_MAX_TAIL_AGE_S", "900")))

    def __post_init__(self):
        self.data_dir.mkdir(parents=True, exist_ok=True)
        if not self.database_url:
            self.database_url = f"sqlite:///{self.data_dir / 'ghostpaper.db'}"
        if self.key_dir is None:
            self.key_dir = self.data_dir / "keys"
        self.key_dir.mkdir(parents=True, exist_ok=True)
        if self.investigation_key_dir is None:
            self.investigation_key_dir = self.data_dir / "investigation_office"
        (self.data_dir / "evidence" / "original").mkdir(parents=True, exist_ok=True)
        (self.data_dir / "evidence" / "derived").mkdir(parents=True, exist_ok=True)

    @property
    def production(self) -> bool:
        return self.environment == "production"


def validate_settings(s: Settings) -> list[str]:
    """Return a list of fatal configuration problems (empty = OK). Called at API startup."""
    problems: list[str] = []
    if s.environment not in ("development", "production"):
        problems.append(f"GP_ENV must be 'development' or 'production', got {s.environment!r}")
    if not s.production:
        return problems
    if s.demo_mode:
        problems.append("GP_DEMO_MODE=true is not permitted when GP_ENV=production")
    if s.database_url.startswith("sqlite"):
        problems.append("production requires PostgreSQL (GP_DATABASE_URL); SQLite is single-writer")
    if not s.cookie_secure:
        problems.append("production requires GP_COOKIE_SECURE=true")
    if not s.investigation_office_pk:
        problems.append("production requires GP_INVESTIGATION_OFFICE_PK (investigation office public key provisioned out of band)")
    if not s.beacon_token:
        problems.append("production requires GP_BEACON_TOKEN for authenticated beacon timestamp requests")
    if s.beacon_url.startswith("http://127.0.0.1") or s.beacon_url.startswith("http://localhost"):
        problems.append("production beacon must be an independently operated service, not a local process (GP_BEACON_URL)")
    if os.environ.get("GP_DEMO_PASSWORD"):
        problems.append("GP_DEMO_PASSWORD must not be set in production")
    if any(o.startswith("http://") for o in s.cors_origins):
        problems.append("production CORS origins must be https://")
    try:
        if s.key_dir.resolve() == s.investigation_key_dir.resolve() or s.investigation_key_dir.resolve().is_relative_to(s.key_dir.resolve()):
            problems.append("investigation office key directory must not be inside the API key directory")
    except OSError:
        pass
    return problems


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings


def reset_settings(s: Settings | None = None) -> None:
    global _settings
    _settings = s
