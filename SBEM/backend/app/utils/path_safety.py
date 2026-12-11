"""Path traversal, symlink, and destination safety utilities."""
from __future__ import annotations

import os
from pathlib import Path, PurePosixPath


def is_symlink_or_reparse(path: Path) -> bool:
    try:
        return path.is_symlink()
    except OSError:
        return True


def normalize_relative_path(rel_path: str) -> str:
    """Normalize to forward-slash relative path and reject traversal or absolute paths."""
    cleaned = rel_path.replace("\\", "/").strip("/")
    if not cleaned:
        raise ValueError("Empty relative path")
    posix = PurePosixPath(cleaned)
    if posix.is_absolute() or ".." in posix.parts or any(part == "" for part in posix.parts):
        raise ValueError(f"Unsafe relative path detected: {rel_path}")
    # Reject Windows drive letters like C:foo
    if ":" in posix.parts[0]:
        raise ValueError(f"Drive-prefixed path rejected: {rel_path}")
    return str(posix)


def safe_resolve_within(base_dir: Path, relative_path: str) -> Path:
    """Resolve `relative_path` inside `base_dir`, raising ValueError on path traversal."""
    norm = normalize_relative_path(relative_path)
    base_resolved = base_dir.resolve()
    target = (base_resolved / norm).resolve()
    try:
        target.relative_to(base_resolved)
    except ValueError as exc:
        raise ValueError(f"Path traversal blocked: {relative_path}") from exc
    return target
