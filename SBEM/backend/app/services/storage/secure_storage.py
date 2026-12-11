"""Secure Backup Storage module (Section 5)."""
from __future__ import annotations

import json
import os
import shutil
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from app.core.config import FileSaveConfig
from app.core.exceptions import BackupTamperedError, StorageError
from app.utils.hashing import sha256_file


@dataclass
class StoredBackupInfo:
    backup_id: str
    version_number: int
    package_path: Path
    manifest_path: Path
    package_size_bytes: int
    package_sha256: str


class SecureStorageService:
    """Manages versioned, immutable local backup storage and integrity verification."""

    def __init__(self, storage_root: str | Path):
        self.storage_root = Path(storage_root)
        self.backups_dir = self.storage_root / "backups"
        self.logs_dir = self.storage_root / "backup_logs"
        self.backups_dir.mkdir(parents=True, exist_ok=True)
        self.logs_dir.mkdir(parents=True, exist_ok=True)

    def publish_backup(
        self,
        backup_id: str,
        version_number: int,
        source_server: str,
        encrypted_package_tmp: Path,
        file_count: int,
        metadata_sha256: str,
        immutable: bool = True,
        year_folder: Optional[str] = None,
    ) -> StoredBackupInfo:
        """Atomically publish the final Layer 2 encrypted backup without overwriting existing versions."""
        if not encrypted_package_tmp.exists():
            raise StorageError(f"Encrypted package not found for storage: {encrypted_package_tmp}")

        target_root = (self.backups_dir / year_folder) if year_folder else self.backups_dir
        target_root.mkdir(parents=True, exist_ok=True)

        version_dir = target_root / backup_id
        if version_dir.exists():
            raise StorageError(
                f"Backup version {backup_id} already exists — immutable policy forbids overwriting!",
                details=str(version_dir),
            )

        staging_dir = target_root / f".staging_{backup_id}"
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)
        staging_dir.mkdir(parents=True, exist_ok=True)

        try:
            final_pkg = staging_dir / "sbem_backup.zip.enc"
            shutil.copy2(encrypted_package_tmp, final_pkg)

            pkg_sha256 = sha256_file(final_pkg)
            pkg_size = final_pkg.stat().st_size

            manifest = {
                "backup_id": backup_id,
                "version_number": version_number,
                "source_server": source_server,
                "package_filename": "sbem_backup.zip.enc",
                "package_size_bytes": pkg_size,
                "package_sha256": pkg_sha256,
                "metadata_sha256": metadata_sha256,
                "file_count": file_count,
                "immutable": immutable,
                "stored_at": datetime.now(timezone.utc).isoformat(),
            }
            manifest_file = staging_dir / "backup_manifest.json"
            manifest_file.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

            # Atomic directory rename
            os.replace(staging_dir, version_dir)

            published_pkg = version_dir / "sbem_backup.zip.enc"
            published_manifest = version_dir / "backup_manifest.json"

            if immutable:
                for p in (published_pkg, published_manifest):
                    try:
                        os.chmod(p, stat.S_IREAD)
                    except OSError:
                        pass

            return StoredBackupInfo(
                backup_id=backup_id,
                version_number=version_number,
                package_path=published_pkg,
                manifest_path=published_manifest,
                package_size_bytes=pkg_size,
                package_sha256=pkg_sha256,
            )
        except Exception as exc:
            if staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=True)
            raise StorageError(f"Failed to publish backup {backup_id} to secure storage: {exc}") from exc

    def verify_stored_backup(self, backup_id: str, year_folder: Optional[str] = None) -> Dict[str, object]:
        if year_folder:
            version_dir = self.backups_dir / year_folder / backup_id
        else:
            version_dir = self.backups_dir / backup_id
            if not version_dir.exists():
                matches = [p for p in self.backups_dir.glob(f"*/{backup_id}") if p.is_dir()]
                if matches:
                    version_dir = matches[0]
        pkg = version_dir / "sbem_backup.zip.enc"
        manifest_path = version_dir / "backup_manifest.json"

        if not pkg.exists() or not manifest_path.exists():
            raise StorageError(f"Stored backup {backup_id} is missing package or manifest")

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        actual_sha = sha256_file(pkg)
        actual_size = pkg.stat().st_size

        if actual_sha != manifest.get("package_sha256") or actual_size != manifest.get("package_size_bytes"):
            raise BackupTamperedError(
                f"Integrity mismatch in stored backup {backup_id}",
                details=f"Expected sha={manifest.get('package_sha256')}, got {actual_sha}",
            )

        return {
            "backup_id": backup_id,
            "integrity": "VERIFIED",
            "package_sha256": actual_sha,
            "package_size_bytes": actual_size,
        }

    def get_storage_utilization(self) -> Dict[str, int]:
        total_bytes = 0
        backup_count = 0
        if self.backups_dir.exists():
            for d in self.backups_dir.iterdir():
                if d.is_dir() and not d.name.startswith("."):
                    backup_count += 1
                    for f in d.rglob("*"):
                        if f.is_file():
                            total_bytes += f.stat().st_size
        disk = shutil.disk_usage(self.storage_root)
        return {
            "backup_count": backup_count,
            "used_by_backups_bytes": total_bytes,
            "disk_total_bytes": disk.total,
            "disk_free_bytes": disk.free,
        }
