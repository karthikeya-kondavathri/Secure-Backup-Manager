"""Independent launcher for Program 2: Emergency Decryption & Recovery Manager."""

from __future__ import annotations

import sys
from pathlib import Path

import uvicorn

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.app.core.config import get_settings  # noqa: E402


def main() -> None:
    settings = get_settings()
    uvicorn.run(
        "backend.app.api.recovery_app:app",
        host=settings.RECOVERY_HOST,
        port=settings.RECOVERY_PORT,
        reload=False,
    )


if __name__ == "__main__":
    main()
