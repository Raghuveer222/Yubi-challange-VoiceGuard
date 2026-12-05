"""Shared Pytest fixtures for VoiceGuard test suites."""

from __future__ import annotations

from pathlib import Path
from typing import Iterator

import pytest
from fastapi.testclient import TestClient

from src.api.app import create_app
from src.config import reset_settings_cache
from src.database.session import DatabaseManager
from src.ingestion.pipeline import VoiceGuardPipeline
from src.policies.config import PolicyConfig, load_policy_config


@pytest.fixture()
def policy_config() -> PolicyConfig:
    """Return a fresh copy of the default policy configuration."""
    return load_policy_config()


@pytest.fixture()
def db_path(tmp_path: Path) -> Path:
    """Temporary SQLite database path."""
    return tmp_path / "test_voiceguard.db"


@pytest.fixture()
def db_manager(db_path: Path) -> Iterator[DatabaseManager]:
    """Isolated DatabaseManager backed by temporary SQLite WAL file."""
    mgr = DatabaseManager(f"sqlite:///{db_path.as_posix()}")
    yield mgr
    mgr.dispose()


@pytest.fixture()
def pipeline(db_manager: DatabaseManager, policy_config: PolicyConfig) -> VoiceGuardPipeline:
    """Isolated VoiceGuardPipeline instance."""
    return VoiceGuardPipeline(db_manager, policy_config)


@pytest.fixture()
def api_client(db_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """FastAPI TestClient backed by an isolated temporary database."""
    db_url = f"sqlite:///{db_path.as_posix()}"
    monkeypatch.setenv("VOICEGUARD_DATABASE_URL", db_url)
    monkeypatch.setenv("VOICEGUARD_SERVE_FRONTEND", "false")
    reset_settings_cache()
    app = create_app(database_url=db_url)
    with TestClient(app) as client:
        yield client
    reset_settings_cache()
