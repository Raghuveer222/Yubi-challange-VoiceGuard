"""Environment-driven configuration for VoiceGuard."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_prefix="VOICEGUARD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "VoiceGuard AI Safety & Invariant Engine"
    environment: str = "development"
    database_url: str = Field(
        default=f"sqlite:///{(BASE_DIR / 'data' / 'runtime' / 'voiceguard.db').as_posix()}"
    )
    log_level: str = "INFO"
    host: str = "127.0.0.1"
    port: int = 8000
    max_workers: int = Field(default=4, ge=1, le=32)
    batch_size: int = Field(default=500, ge=1, le=10000)
    max_transcript_chars: int = Field(default=250_000, ge=1000)
    max_events_per_call: int = Field(default=2000, ge=1)
    policy_config_path: str | None = None
    risk_config_path: str | None = None
    cors_origins: str = (
        "http://localhost:5173,http://127.0.0.1:5173,"
        "http://localhost:8000,http://127.0.0.1:8000"
    )
    serve_frontend: bool = True

    @property
    def cors_origin_list(self) -> List[str]:
        """Parse comma-separated CORS origins."""
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    settings = Settings()
    if settings.database_url.startswith("sqlite:///"):
        db_path_str = settings.database_url.removeprefix("sqlite:///")
        if db_path_str != ":memory:":
            db_path = Path(db_path_str)
            if not db_path.is_absolute():
                db_path = (BASE_DIR / db_path).resolve()
            db_path.parent.mkdir(parents=True, exist_ok=True)
    return settings


def reset_settings_cache() -> None:
    """Clear cached settings (useful in tests when env vars change)."""
    get_settings.cache_clear()
