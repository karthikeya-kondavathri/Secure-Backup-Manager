"""Initialize secure storage directories and log files."""
from __future__ import annotations

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def initialize_storage(base_path: Path | None = None) -> None:
    storage_root = base_path or (PROJECT_ROOT / "secure_storage")
    backups_dir = storage_root / "backups"
    logs_dir = storage_root / "backup_logs"

    backups_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)

    for keep in [backups_dir / ".gitkeep", logs_dir / ".gitkeep"]:
        if not keep.exists():
            keep.write_text("", encoding="utf-8")

    try:
        os.chmod(storage_root, 0o700)
        os.chmod(backups_dir, 0o700)
        os.chmod(logs_dir, 0o700)
    except OSError:
        pass

    print(f"[STORAGE] Initialized secure storage at {storage_root}")


if __name__ == "__main__":
    initialize_storage()
