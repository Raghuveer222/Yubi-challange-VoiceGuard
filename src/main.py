"""Uvicorn application runner for VoiceGuard."""

from __future__ import annotations

import uvicorn

from src.config import get_settings


def main() -> None:
    """Start the VoiceGuard FastAPI server."""
    settings = get_settings()
    uvicorn.run(
        "src.api.app:app",
        host=settings.host,
        port=settings.port,
        reload=False,
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":
    main()
