"""ZIP Packaging Engine & Stage 1 Output Validation (Sections 3.5 & 3.6)."""
from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path
from typing import Any, Dict, List

from app.core.exceptions import ZipPackagingError
from app.services.metadata.generator import MetadataGenerator
from app.services.verification.verifier import VERIFIED, VerifiedFileResult
from app.utils.path_safety import is_symlink_or_reparse, normalize_relative_path


class ZipPackagingEngine:
    """Creates stage1_backup.zip from VERIFIED files and strictly validates it."""

    @staticmethod
    def create_stage1_zip(
        verified_files: List[VerifiedFileResult],
        output_zip_path: Path,
    ) -> Path:
        if not verified_files:
            raise ZipPackagingError("Cannot create Stage 1 ZIP with zero verified files")

        output_zip_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with zipfile.ZipFile(output_zip_path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
                for vf in verified_files:
                    if vf.verification_status != VERIFIED:
                        raise ZipPackagingError(
                            f"Blocked non-verified file from ZIP: {vf.relative_path}",
                            details=f"Status: {vf.verification_status}",
                        )
                    src = Path(vf.absolute_path)
                    if is_symlink_or_reparse(src):
                        raise ZipPackagingError(f"Symlink rejected during ZIP packaging: {vf.relative_path}")
                    arcname = normalize_relative_path(vf.relative_path)
                    zf.write(src, arcname=arcname)
        except ZipPackagingError:
            raise
        except Exception as exc:
            raise ZipPackagingError(f"Failed to create Stage 1 ZIP: {exc}") from exc

        return output_zip_path

    @staticmethod
    def validate_stage1_output(zip_path: Path, metadata: Dict[str, Any]) -> None:
        """Validate ZIP integrity, recalculate hashes, and confirm exact match with metadata.json."""
        if not zip_path.exists():
            raise ZipPackagingError("Stage 1 ZIP file does not exist")

        if not MetadataGenerator.verify_metadata_integrity(metadata):
            raise ZipPackagingError("Metadata integrity check failed before encryption")

        expected_files = {f["relative_path"]: f for f in metadata.get("files", [])}
        if not expected_files:
            raise ZipPackagingError("Metadata contains no files")

        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                bad_member = zf.testzip()
                if bad_member is not None:
                    raise ZipPackagingError(f"ZIP CRC integrity check failed on member: {bad_member}")

                zip_names = [normalize_relative_path(n) for n in zf.namelist() if not n.endswith("/")]
                if set(zip_names) != set(expected_files.keys()):
                    missing = set(expected_files.keys()) - set(zip_names)
                    extra = set(zip_names) - set(expected_files.keys())
                    raise ZipPackagingError(
                        "Stage 1 ZIP contents do not match metadata.json",
                        details=f"Missing={sorted(missing)}, Extra={sorted(extra)}",
                    )

                for name in zip_names:
                    meta_entry = expected_files[name]
                    if meta_entry.get("verification_status") != VERIFIED:
                        raise ZipPackagingError(f"Unverified file found in metadata/ZIP: {name}")
                    h = hashlib.sha256()
                    total_read = 0
                    with zf.open(name, "r") as member_f:
                        while True:
                            chunk = member_f.read(1024 * 1024)
                            if not chunk:
                                break
                            h.update(chunk)
                            total_read += len(chunk)
                    actual_hash = h.hexdigest()
                    if actual_hash != meta_entry["sha256"]:
                        raise ZipPackagingError(
                            f"Hash mismatch in Stage 1 ZIP for {name}",
                            details=f"Expected {meta_entry['sha256']}, got {actual_hash}",
                        )
                    if total_read != int(meta_entry["size"]):
                        raise ZipPackagingError(
                            f"Size mismatch in Stage 1 ZIP for {name}",
                            details=f"Expected {meta_entry['size']}, got {total_read}",
                        )
        except ZipPackagingError:
            raise
        except Exception as exc:
            raise ZipPackagingError(f"Stage 1 ZIP validation failed: {exc}") from exc
