"""Recursive File Discovery Engine (read-only, supports yearly folder-wise data)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from app.core.config import FileSaveConfig
from app.core.exceptions import SourceUnavailableError
from app.utils.hashing import sha256_file
from app.utils.path_safety import is_symlink_or_reparse, normalize_relative_path

YEAR_DIR_PATTERN = re.compile(r"^(19|20)\d{2}$")


@dataclass
class DiscoveredFile:
    filename: str
    relative_path: str
    absolute_path: str
    extension: str
    size_bytes: int
    created_at: str
    modified_at: str
    sha256: Optional[str] = None
    accessible: bool = True
    access_error: Optional[str] = None
    is_duplicate: bool = False
    duplicate_of: Optional[str] = None


@dataclass
class DiscoveryReport:
    source_server: str
    source_path: str
    total_files: int = 0
    accessible_files: int = 0
    inaccessible_files: int = 0
    duplicate_files: int = 0
    total_size_bytes: int = 0
    files: List[DiscoveredFile] = field(default_factory=list)


class FileDiscoveryEngine:
    """Discovers files on the configured source server without modifying them."""

    def __init__(self, config: FileSaveConfig):
        self.config = config

    def discover(self) -> DiscoveryReport:
        source_root = Path(self.config.source_path)
        if not source_root.exists() or not source_root.is_dir():
            raise SourceUnavailableError(
                f"Source server path is unavailable: {source_root}",
                details="Ensure the configured source_path exists and is accessible.",
            )

        source_resolved = source_root.resolve()
        report = DiscoveryReport(
            source_server=self.config.source_server_id,
            source_path=str(source_resolved),
        )

        include_years = {y.strip() for y in self.config.include_years if y.strip()}
        include_dirs = {d.strip("/\\").lower() for d in self.config.include_directories if d.strip()}
        exclude_dirs = {d.strip("/\\").lower() for d in self.config.exclude_directories if d.strip()}
        include_exts = {e.lower() for e in self.config.include_extensions}
        exclude_exts = {e.lower() for e in self.config.exclude_extensions}
        seen_hashes: Dict[str, str] = {}

        def _is_allowed_top_dir(dir_name: str) -> bool:
            if self.config.yearly_folder_mode:
                if include_years:
                    return dir_name in include_years
                if YEAR_DIR_PATTERN.match(dir_name):
                    return True
                # Also allow explicitly configured non-year folders if listed
                return dir_name.lower() in include_dirs if include_dirs else False
            if include_dirs:
                return dir_name.lower() in include_dirs
            return True

        def _scan_dir(current_dir: Path) -> None:
            try:
                entries = sorted(current_dir.iterdir(), key=lambda p: p.name.lower())
            except PermissionError as exc:
                rel = str(current_dir.relative_to(source_resolved)).replace("\\", "/")
                report.files.append(
                    DiscoveredFile(
                        filename=current_dir.name,
                        relative_path=rel,
                        absolute_path=str(current_dir),
                        extension="",
                        size_bytes=0,
                        created_at="",
                        modified_at="",
                        accessible=False,
                        access_error=f"Directory permission denied: {exc}",
                    )
                )
                report.inaccessible_files += 1
                report.total_files += 1
                return

            for entry in entries:
                if is_symlink_or_reparse(entry):
                    continue

                if entry.is_dir():
                    rel_dir = entry.relative_to(source_resolved).as_posix()
                    dir_name_lower = entry.name.lower()
                    if dir_name_lower in exclude_dirs or rel_dir.lower() in exclude_dirs:
                        continue
                    if current_dir == source_resolved and not _is_allowed_top_dir(entry.name):
                        continue
                    # If yearly_folder_mode is on and include_dirs is specified, filter level-2 folders inside YYYY/
                    if (
                        self.config.yearly_folder_mode
                        and include_dirs
                        and current_dir.parent == source_resolved
                        and YEAR_DIR_PATTERN.match(current_dir.name)
                        and dir_name_lower not in include_dirs
                    ):
                        continue
                    if self.config.recursive:
                        _scan_dir(entry)
                    continue

                if not entry.is_file():
                    continue

                rel_path = normalize_relative_path(entry.relative_to(source_resolved).as_posix())
                parts = rel_path.split("/")
                if len(parts) == 1 and (self.config.yearly_folder_mode or include_dirs):
                    # Skip loose root-level files when scoped to yearly or named directories
                    continue

                ext = entry.suffix.lower()
                if exclude_exts and ext in exclude_exts:
                    continue
                if include_exts and ext not in include_exts:
                    continue

                try:
                    stat = entry.stat()
                    created = datetime.fromtimestamp(stat.st_ctime, tz=timezone.utc).isoformat()
                    modified = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat()
                    file_hash = sha256_file(entry)
                    is_dup = file_hash in seen_hashes
                    dup_of = seen_hashes.get(file_hash)
                    if not is_dup:
                        seen_hashes[file_hash] = rel_path

                    df = DiscoveredFile(
                        filename=entry.name,
                        relative_path=rel_path,
                        absolute_path=str(entry),
                        extension=ext,
                        size_bytes=stat.st_size,
                        created_at=created,
                        modified_at=modified,
                        sha256=file_hash,
                        accessible=True,
                        is_duplicate=is_dup,
                        duplicate_of=dup_of,
                    )
                    report.files.append(df)
                    report.accessible_files += 1
                    report.total_size_bytes += stat.st_size
                    if is_dup:
                        report.duplicate_files += 1
                except (PermissionError, OSError) as exc:
                    report.files.append(
                        DiscoveredFile(
                            filename=entry.name,
                            relative_path=rel_path,
                            absolute_path=str(entry),
                            extension=ext,
                            size_bytes=0,
                            created_at="",
                            modified_at="",
                            accessible=False,
                            access_error=str(exc),
                        )
                    )
                    report.inaccessible_files += 1

                report.total_files += 1

        _scan_dir(source_resolved)
        return report
