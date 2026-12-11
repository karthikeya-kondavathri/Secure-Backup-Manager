"""Authorized File Manifest (File Integrity Monitoring - FIM)."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional


@dataclass
class ManifestCheckResult:
    status: str  # MATCH, UNEXPECTED_NEW, MODIFIED_HASH, SIZE_MISMATCH, NO_MANIFEST
    expected_sha256: Optional[str] = None
    reason: str = ""


class AuthorizedManifestService:
    """Manages and checks against the Authorized File Manifest."""

    def __init__(self, manifest_path: str | Path):
        self.manifest_path = Path(manifest_path)

    def load(self) -> Dict[str, dict]:
        if not self.manifest_path.exists():
            return {}
        data = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        return data.get("files", {})

    def save(self, files_map: Dict[str, dict], source_server_id: str = "PRODUCTION-DC") -> Path:
        self.manifest_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "manifest_version": "1.0.0",
            "source_server_id": source_server_id,
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "files": files_map,
        }
        tmp = self.manifest_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp, self.manifest_path)
        return self.manifest_path

    def check_file(self, relative_path: str, actual_sha256: str, actual_size: int) -> ManifestCheckResult:
        if not self.manifest_path.exists():
            return ManifestCheckResult(
                status="NO_MANIFEST",
                reason="Authorized file manifest does not exist",
            )
        entries = self.load()
        entry = entries.get(relative_path)
        if entry is None:
            return ManifestCheckResult(
                status="UNEXPECTED_NEW",
                reason=f"File '{relative_path}' is not in the authorized manifest (unauthorized addition)",
            )
        expected_hash = entry.get("sha256")
        if expected_hash != actual_sha256:
            return ManifestCheckResult(
                status="MODIFIED_HASH",
                expected_sha256=expected_hash,
                reason=f"Hash mismatch for '{relative_path}': expected {expected_hash}, got {actual_sha256}",
            )
        expected_size = entry.get("size")
        if expected_size is not None and int(expected_size) != actual_size:
            return ManifestCheckResult(
                status="SIZE_MISMATCH",
                expected_sha256=expected_hash,
                reason=f"Size mismatch for '{relative_path}': expected {expected_size}, got {actual_size}",
            )
        return ManifestCheckResult(status="MATCH", expected_sha256=expected_hash)

    def detect_deleted_files(self, discovered_relative_paths: set[str]) -> List[str]:
        entries = self.load()
        return sorted(path for path in entries.keys() if path not in discovered_relative_paths)
