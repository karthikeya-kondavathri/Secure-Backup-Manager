"""Metadata Generation Engine (Section 3.4)."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from app import __version__ as APP_VERSION
from app.core.exceptions import MetadataGenerationError
from app.services.verification.verifier import VERIFIED, VerifiedFileResult
from app.utils.hashing import sha256_bytes


class MetadataGenerator:
    """Generates and validates integrity-protected metadata.json for verified backup files."""

    @staticmethod
    def build_metadata(
        backup_id: str,
        backup_version: int,
        source_server: str,
        verified_files: List[VerifiedFileResult],
        backup_status: str = "VERIFIED_FOR_PACKAGING",
    ) -> Dict[str, Any]:
        for vf in verified_files:
            if vf.verification_status != VERIFIED:
                raise MetadataGenerationError(
                    f"Refusing to include non-verified file in metadata: {vf.relative_path}",
                    details=f"Status was {vf.verification_status}",
                )

        if not verified_files:
            raise MetadataGenerationError(
                "No verified files available for metadata generation",
                details="Backup cannot proceed without at least one verified file.",
            )

        now_iso = datetime.now(timezone.utc).isoformat()
        file_entries = [
            {
                "filename": vf.filename,
                "relative_path": vf.relative_path,
                "extension": vf.extension,
                "size": vf.size_bytes,
                "sha256": vf.sha256,
                "verification_status": vf.verification_status,
                "file_type": vf.detected_type,
                "malware_scan_status": vf.malware_scan_status,
                "verification_timestamp": vf.verified_at,
            }
            for vf in verified_files
        ]

        payload: Dict[str, Any] = {
            "backup_id": backup_id,
            "backup_version": backup_version,
            "backup_timestamp": now_iso,
            "source_server": source_server,
            "backup_status": backup_status,
            "application_version": APP_VERSION,
            "file_count": len(file_entries),
            "files": file_entries,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        payload["metadata_sha256"] = sha256_bytes(canonical)
        return payload

    @staticmethod
    def verify_metadata_integrity(metadata: Dict[str, Any]) -> bool:
        expected_hash = metadata.get("metadata_sha256")
        if not expected_hash:
            return False
        copy_payload = {k: v for k, v in metadata.items() if k != "metadata_sha256"}
        canonical = json.dumps(copy_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return sha256_bytes(canonical) == expected_hash

    @staticmethod
    def write_metadata(metadata: Dict[str, Any], output_path: Path) -> Path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
        return output_path
