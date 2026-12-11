"""Best-effort secure deletion of temporary plaintext files."""
from __future__ import annotations

import os
from pathlib import Path


def secure_delete_file(path: Path) -> None:
    """Overwrite file contents with zeros before unlinking (best-effort on SSD/NTFS)."""
    if not path.exists() or not path.is_file():
        return
    try:
        size = path.stat().st_size
        if size > 0:
            chunk = b"\x00" * min(size, 1024 * 1024)
            with path.open("r+b") as f:
                remaining = size
                while remaining > 0:
                    to_write = min(remaining, len(chunk))
                    f.write(chunk[:to_write])
                    remaining -= to_write
                f.flush()
                os.fsync(f.fileno())
    except OSError:
        pass
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass
