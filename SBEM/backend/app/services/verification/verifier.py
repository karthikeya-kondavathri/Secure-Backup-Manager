"""File Verification Engine combining integrity, magic-byte signature, FIM manifest, and malware scanning."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from app.core.config import FileSaveConfig
from app.services.malware.scanner import MalwareScanner
from app.services.manifest.fim import AuthorizedManifestService
from app.services.scanner.discovery import DiscoveredFile
from app.utils.file_signatures import inspect_file_signature


VERIFIED = "VERIFIED"
CORRUPTED = "CORRUPTED"
SUSPICIOUS = "SUSPICIOUS"
UNAUTHORIZED = "UNAUTHORIZED"
MALWARE_DETECTED = "MALWARE_DETECTED"
SCAN_FAILED = "SCAN_FAILED"
ACCESS_DENIED = "ACCESS_DENIED"


@dataclass
class VerifiedFileResult:
    filename: str
    relative_path: str
    absolute_path: str
    extension: str
    detected_type: str
    size_bytes: int
    sha256: Optional[str]
    verification_status: str
    malware_scan_status: str
    malware_detail: str
    rejection_reason: Optional[str] = None
    verified_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class VerificationReport:
    results: List[VerifiedFileResult] = field(default_factory=list)
    deleted_from_manifest: List[str] = field(default_factory=list)

    @property
    def verified_files(self) -> List[VerifiedFileResult]:
        return [r for r in self.results if r.verification_status == VERIFIED]

    @property
    def rejected_files(self) -> List[VerifiedFileResult]:
        return [r for r in self.results if r.verification_status != VERIFIED]


class FileVerificationEngine:
    """Evaluates every discovered file; only VERIFIED files may enter stage1_backup.zip."""

    def __init__(self, config: FileSaveConfig):
        self.config = config
        self.manifest = AuthorizedManifestService(config.authorized_manifest_path)
        self.malware_scanner = MalwareScanner(config.malware_scanner)

    def verify_all(self, discovered: List[DiscoveredFile]) -> VerificationReport:
        report = VerificationReport()
        max_bytes = self.config.max_file_size_mb * 1024 * 1024
        seen_rel_paths: set[str] = set()

        for df in discovered:
            seen_rel_paths.add(df.relative_path)
            result = self._verify_single(df, max_bytes)
            report.results.append(result)

        report.deleted_from_manifest = self.manifest.detect_deleted_files(seen_rel_paths)
        return report

    def _verify_single(self, df: DiscoveredFile, max_bytes: int) -> VerifiedFileResult:
        if not df.accessible:
            return VerifiedFileResult(
                filename=df.filename,
                relative_path=df.relative_path,
                absolute_path=df.absolute_path,
                extension=df.extension,
                detected_type="inaccessible",
                size_bytes=df.size_bytes,
                sha256=df.sha256,
                verification_status=ACCESS_DENIED,
                malware_scan_status="NOT_SCANNED",
                malware_detail="",
                rejection_reason=df.access_error or "Access denied",
            )

        file_path = Path(df.absolute_path)

        # 1. Size validation
        if df.size_bytes <= 0:
            return VerifiedFileResult(
                filename=df.filename,
                relative_path=df.relative_path,
                absolute_path=df.absolute_path,
                extension=df.extension,
                detected_type="empty",
                size_bytes=df.size_bytes,
                sha256=df.sha256,
                verification_status=CORRUPTED,
                malware_scan_status="NOT_SCANNED",
                malware_detail="",
                rejection_reason="File is empty (0 bytes)",
            )
        if df.size_bytes > max_bytes:
            return VerifiedFileResult(
                filename=df.filename,
                relative_path=df.relative_path,
                absolute_path=df.absolute_path,
                extension=df.extension,
                detected_type="oversized",
                size_bytes=df.size_bytes,
                sha256=df.sha256,
                verification_status=SUSPICIOUS,
                malware_scan_status="NOT_SCANNED",
                malware_detail="",
                rejection_reason=f"File exceeds max_file_size_mb ({self.config.max_file_size_mb} MB)",
            )

        # 2. Malware scan
        scan_res = self.malware_scanner.scan_file(file_path)
        if scan_res.status == "MALWARE_DETECTED":
            return VerifiedFileResult(
                filename=df.filename,
                relative_path=df.relative_path,
                absolute_path=df.absolute_path,
                extension=df.extension,
                detected_type="malware",
                size_bytes=df.size_bytes,
                sha256=df.sha256,
                verification_status=MALWARE_DETECTED,
                malware_scan_status=scan_res.status,
                malware_detail=scan_res.detail,
                rejection_reason=f"Malware detected ({scan_res.engine}): {scan_res.detail}",
            )
        if scan_res.status == "SCAN_FAILED":
            return VerifiedFileResult(
                filename=df.filename,
                relative_path=df.relative_path,
                absolute_path=df.absolute_path,
                extension=df.extension,
                detected_type="unscannable",
                size_bytes=df.size_bytes,
                sha256=df.sha256,
                verification_status=SCAN_FAILED,
                malware_scan_status=scan_res.status,
                malware_detail=scan_res.detail,
                rejection_reason=f"Malware scan failed: {scan_res.detail}",
            )

        # 3. Actual file signature validation (never trust extension alone)
        sig = inspect_file_signature(file_path, df.extension)
        if sig.is_executable_or_script:
            return VerifiedFileResult(
                filename=df.filename,
                relative_path=df.relative_path,
                absolute_path=df.absolute_path,
                extension=df.extension,
                detected_type=sig.detected_type,
                size_bytes=df.size_bytes,
                sha256=df.sha256,
                verification_status=SUSPICIOUS,
                malware_scan_status=scan_res.status,
                malware_detail=scan_res.detail,
                rejection_reason=sig.reason,
            )

        if sig.detected_type.startswith("corrupted_"):
            return VerifiedFileResult(
                filename=df.filename,
                relative_path=df.relative_path,
                absolute_path=df.absolute_path,
                extension=df.extension,
                detected_type=sig.detected_type,
                size_bytes=df.size_bytes,
                sha256=df.sha256,
                verification_status=CORRUPTED,
                malware_scan_status=scan_res.status,
                malware_detail=scan_res.detail,
                rejection_reason=sig.reason,
            )

        if not sig.matches_extension:
            return VerifiedFileResult(
                filename=df.filename,
                relative_path=df.relative_path,
                absolute_path=df.absolute_path,
                extension=df.extension,
                detected_type=sig.detected_type,
                size_bytes=df.size_bytes,
                sha256=df.sha256,
                verification_status=SUSPICIOUS,
                malware_scan_status=scan_res.status,
                malware_detail=scan_res.detail,
                rejection_reason=sig.reason,
            )

        # 4. Authorized File Manifest (FIM) check
        manifest_check = self.manifest.check_file(df.relative_path, df.sha256 or "", df.size_bytes)
        if manifest_check.status == "UNEXPECTED_NEW":
            return VerifiedFileResult(
                filename=df.filename,
                relative_path=df.relative_path,
                absolute_path=df.absolute_path,
                extension=df.extension,
                detected_type=sig.detected_type,
                size_bytes=df.size_bytes,
                sha256=df.sha256,
                verification_status=UNAUTHORIZED,
                malware_scan_status=scan_res.status,
                malware_detail=scan_res.detail,
                rejection_reason=manifest_check.reason,
            )
        if manifest_check.status in ("MODIFIED_HASH", "SIZE_MISMATCH"):
            return VerifiedFileResult(
                filename=df.filename,
                relative_path=df.relative_path,
                absolute_path=df.absolute_path,
                extension=df.extension,
                detected_type=sig.detected_type,
                size_bytes=df.size_bytes,
                sha256=df.sha256,
                verification_status=SUSPICIOUS,
                malware_scan_status=scan_res.status,
                malware_detail=scan_res.detail,
                rejection_reason=manifest_check.reason,
            )
        if manifest_check.status == "NO_MANIFEST":
            return VerifiedFileResult(
                filename=df.filename,
                relative_path=df.relative_path,
                absolute_path=df.absolute_path,
                extension=df.extension,
                detected_type=sig.detected_type,
                size_bytes=df.size_bytes,
                sha256=df.sha256,
                verification_status=UNAUTHORIZED,
                malware_scan_status=scan_res.status,
                malware_detail=scan_res.detail,
                rejection_reason=manifest_check.reason,
            )

        return VerifiedFileResult(
            filename=df.filename,
            relative_path=df.relative_path,
            absolute_path=df.absolute_path,
            extension=df.extension,
            detected_type=sig.detected_type,
            size_bytes=df.size_bytes,
            sha256=df.sha256,
            verification_status=VERIFIED,
            malware_scan_status=scan_res.status,
            malware_detail=scan_res.detail,
        )
