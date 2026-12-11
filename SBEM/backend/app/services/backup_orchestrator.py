"""Program 1: SBEM Backup & Encryption Manager Orchestrator."""
from __future__ import annotations

import shutil
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional

from app.core.config import FileSaveConfig, load_filesave_config
from app.core.exceptions import SBEMError
from app.services.audit.logger import AuditAndWorkflowLogger
from app.services.encryption.crypto_engine import DoubleLayerEncryptionEngine
from app.services.metadata.generator import MetadataGenerator
from app.services.packaging.zipper import ZipPackagingEngine
from app.services.scanner.discovery import FileDiscoveryEngine
from app.services.sftp.sftp_client import SFTPStorageClient
from app.services.storage.secure_storage import SecureStorageService
from app.services.verification.verifier import (
    MALWARE_DETECTED,
    SCAN_FAILED,
    SUSPICIOUS,
    VERIFIED,
    FileVerificationEngine,
    VerifiedFileResult,
)
from app.utils.secure_delete import secure_delete_file


@dataclass
class BackupRunSummary:
    backup_id: str
    source_server: str
    trigger_type: str
    initiated_by: str
    current_stage: str = "INITIALIZED"
    status: str = "RUNNING"
    total_discovered: int = 0
    verified_count: int = 0
    rejected_count: int = 0
    suspicious_count: int = 0
    malware_count: int = 0
    total_size_bytes: int = 0
    package_path: Optional[str] = None
    year_packages: Dict[str, str] = field(default_factory=dict)
    file_results: List[VerifiedFileResult] = field(default_factory=list)
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None


class BackupOrchestrator:
    """Executes the complete Program 1 pipeline from discovery to double-layer encryption and storage."""

    def __init__(self, config: Optional[FileSaveConfig] = None):
        self.config = config or load_filesave_config()
        self.storage = SecureStorageService(self.config.backup_destination)
        self.logger = AuditAndWorkflowLogger(self.storage.logs_dir)

    def _next_backup_id_and_version(self, year_folder: Optional[str] = None) -> tuple[str, int]:
        year_str = year_folder or str(datetime.now(timezone.utc).year)
        search_root = (self.storage.backups_dir / year_folder) if year_folder else self.storage.backups_dir
        existing_dirs = (
            [d.name for d in search_root.iterdir() if d.is_dir() and d.name.startswith(f"SBEM-{year_str}-")]
            if search_root.exists()
            else []
        )
        seq = len(existing_dirs) + 1
        while True:
            candidate = f"SBEM-{year_str}-{seq:05d}"
            if not (search_root / candidate).exists():
                return candidate, seq
            seq += 1

    def _package_encrypt_and_store(
        self,
        backup_id: str,
        version_num: int,
        files_group: List[VerifiedFileResult],
        actor: str,
        work_dir: Path,
        year_folder: Optional[str] = None,
    ) -> str:
        """Run Metadata -> Stage 1 ZIP -> Layer 1 -> Layer 2 -> Secure Storage for a file group."""
        group_work = work_dir / (year_folder or "all")
        group_work.mkdir(parents=True, exist_ok=True)

        metadata = MetadataGenerator.build_metadata(
            backup_id=backup_id,
            backup_version=version_num,
            source_server=self.config.source_server_id,
            verified_files=files_group,
        )
        metadata_path = group_work / "metadata.json"
        MetadataGenerator.write_metadata(metadata, metadata_path)
        self.logger.log_workflow("METADATA_GENERATED", "COMPLETED", "MetadataGenerator", actor, backup_id=backup_id)

        stage1_zip_path = group_work / "stage1_backup.zip"
        ZipPackagingEngine.create_stage1_zip(files_group, stage1_zip_path)
        self.logger.log_workflow("ZIP_CREATED", "COMPLETED", "ZipPackagingEngine", actor, backup_id=backup_id)
        ZipPackagingEngine.validate_stage1_output(stage1_zip_path, metadata)
        self.logger.log_workflow("ZIP_VALIDATED", "COMPLETED", "ZipPackagingEngine", actor, backup_id=backup_id)

        self.logger.log_workflow(
            "LAYER1_ENCRYPTION_STARTED", "STARTED", "DoubleLayerEncryptionEngine", actor, backup_id=backup_id, log_filename="encryption.log"
        )
        layer1_path = group_work / "layer1_package.enc"
        DoubleLayerEncryptionEngine.encrypt_layer1_client(
            stage1_zip_path=stage1_zip_path,
            client_public_key_path=Path(self.config.client_public_key_path),
            output_layer1_path=layer1_path,
        )
        secure_delete_file(stage1_zip_path)
        self.logger.log_workflow(
            "LAYER1_ENCRYPTION_COMPLETED", "COMPLETED", "DoubleLayerEncryptionEngine", actor, backup_id=backup_id, log_filename="encryption.log"
        )

        self.logger.log_workflow(
            "LAYER2_ENCRYPTION_STARTED", "STARTED", "DoubleLayerEncryptionEngine", actor, backup_id=backup_id, log_filename="encryption.log"
        )
        final_enc_path = group_work / "sbem_backup.zip.enc"
        DoubleLayerEncryptionEngine.encrypt_layer2_abm(
            layer1_package_path=layer1_path,
            metadata_json_path=metadata_path,
            abm_public_key_path=Path(self.config.abm_public_key_path),
            output_final_path=final_enc_path,
            work_dir=group_work,
        )
        secure_delete_file(layer1_path)
        secure_delete_file(metadata_path)
        self.logger.log_workflow(
            "LAYER2_ENCRYPTION_COMPLETED", "COMPLETED", "DoubleLayerEncryptionEngine", actor, backup_id=backup_id, log_filename="encryption.log"
        )

        self.logger.log_workflow(
            "STORAGE_TRANSFER_STARTED", "STARTED", "SecureStorageService", actor, backup_id=backup_id, log_filename="transfer.log"
        )
        stored = self.storage.publish_backup(
            backup_id=backup_id,
            version_number=version_num,
            source_server=self.config.source_server_id,
            encrypted_package_tmp=final_enc_path,
            file_count=len(files_group),
            metadata_sha256=metadata["metadata_sha256"],
            immutable=self.config.retention.immutable_policy,
            year_folder=year_folder,
        )
        self.storage.verify_stored_backup(backup_id, year_folder=year_folder)

        if self.config.sftp_destination.enabled:
            remote_id = f"{year_folder}/{backup_id}" if year_folder else backup_id
            SFTPStorageClient(self.config.sftp_destination).upload_and_verify(stored.package_path, remote_id)

        self.logger.log_workflow(
            "STORAGE_VERIFICATION_COMPLETED", "COMPLETED", "SecureStorageService", actor, backup_id=backup_id, log_filename="transfer.log"
        )
        return str(stored.package_path)

    def run_backup(
        self,
        actor: str = "system",
        trigger_type: str = "MANUAL",
        cancel_check: Optional[Callable[[], bool]] = None,
    ) -> BackupRunSummary:
        run_id, _ = self._next_backup_id_and_version()
        summary = BackupRunSummary(
            backup_id=run_id,
            source_server=self.config.source_server_id,
            trigger_type=trigger_type,
            initiated_by=actor,
            started_at=datetime.now(timezone.utc),
        )

        work_dir = Path(tempfile.mkdtemp(prefix=f"sbem_work_{run_id}_"))
        try:
            self.logger.log_workflow("BACKUP_JOB_STARTED", "STARTED", "Orchestrator", actor, backup_id=run_id)

            def _check_cancel() -> None:
                if cancel_check and cancel_check():
                    raise SBEMError("ERR_CANCELLED", "Backup job cancelled by operator")

            # 1. File Discovery
            _check_cancel()
            summary.current_stage = "DISCOVERY"
            discovery = FileDiscoveryEngine(self.config).discover()
            summary.total_discovered = discovery.total_files
            self.logger.log_workflow(
                "SOURCE_CONNECTED_AND_DISCOVERED",
                "COMPLETED",
                "FileDiscoveryEngine",
                actor,
                backup_id=run_id,
                file_reference=f"{discovery.total_files} files discovered",
            )

            # 2. File Verification & Malware Scanning
            _check_cancel()
            summary.current_stage = "VERIFICATION"
            ver_report = FileVerificationEngine(self.config).verify_all(discovery.files)

            verified_files = ver_report.verified_files
            rejected_files = ver_report.rejected_files

            summary.file_results = ver_report.results
            summary.verified_count = len(verified_files)
            summary.rejected_count = len(rejected_files)
            summary.suspicious_count = sum(1 for r in rejected_files if r.verification_status == SUSPICIOUS)
            summary.malware_count = sum(1 for r in rejected_files if r.verification_status == MALWARE_DETECTED)
            summary.total_size_bytes = sum(r.size_bytes for r in verified_files)

            for r in ver_report.results:
                if r.verification_status == VERIFIED:
                    self.logger.log_workflow(
                        "FILE_VERIFIED",
                        "VERIFIED",
                        "FileVerificationEngine",
                        actor,
                        backup_id=run_id,
                        file_reference=r.relative_path,
                        log_filename="verification.log",
                    )
                else:
                    severity = "CRITICAL" if r.verification_status in (MALWARE_DETECTED, SUSPICIOUS) else "HIGH"
                    self.logger.log_workflow(
                        "FILE_REJECTED",
                        r.verification_status,
                        "FileVerificationEngine",
                        actor,
                        backup_id=run_id,
                        file_reference=r.relative_path,
                        error_details=r.rejection_reason,
                        log_filename="verification.log",
                    )
                    self.logger.raise_alert(
                        severity=severity,
                        category=r.verification_status,
                        title=f"Rejected file: {r.filename} ({r.verification_status})",
                        description=r.rejection_reason or "File failed verification",
                        backup_id=run_id,
                        file_reference=r.relative_path,
                    )

            for deleted_path in ver_report.deleted_from_manifest:
                self.logger.raise_alert(
                    severity="MEDIUM",
                    category="MANIFEST_DELETION",
                    title=f"Authorized file missing from source: {deleted_path}",
                    description="File present in authorized manifest was not found on source server.",
                    backup_id=run_id,
                    file_reference=deleted_path,
                )

            if self.config.stop_on_corrupted_file and rejected_files:
                rejected_summary = ", ".join(f"{r.relative_path} ({r.verification_status})" for r in rejected_files[:5])
                raise SBEMError(
                    "ERR_VERIFICATION_STOPPED",
                    f"Backup stopped (Do Not Backup): {len(rejected_files)} file(s) failed verification",
                    details=rejected_summary,
                )

            if any(r.verification_status == SCAN_FAILED for r in ver_report.results) and self.config.malware_scanner.strict_mode:
                raise SBEMError("ERR_MALWARE_SCAN_FAILED", "Malware scanning failed in strict mode; aborting backup")

            if not verified_files:
                raise SBEMError("ERR_NO_VERIFIED_FILES", "Zero files passed verification; backup stopped")

            # 3. Package, Double-Layer Encrypt, and Store (Yearwise if yearly_folder_mode=True)
            _check_cancel()
            summary.current_stage = "ENCRYPTION_AND_STORAGE"
            if self.config.yearly_folder_mode:
                grouped: Dict[str, List[VerifiedFileResult]] = defaultdict(list)
                for vf in verified_files:
                    year_key = vf.relative_path.split("/")[0]
                    grouped[year_key].append(vf)

                for year_key in sorted(grouped.keys()):
                    _check_cancel()
                    y_backup_id, y_ver = self._next_backup_id_and_version(year_folder=year_key)
                    pkg_path = self._package_encrypt_and_store(
                        backup_id=y_backup_id,
                        version_num=y_ver,
                        files_group=grouped[year_key],
                        actor=actor,
                        work_dir=work_dir,
                        year_folder=year_key,
                    )
                    summary.year_packages[year_key] = pkg_path
                    summary.package_path = pkg_path
            else:
                b_id, b_ver = self._next_backup_id_and_version()
                summary.backup_id = b_id
                summary.package_path = self._package_encrypt_and_store(
                    backup_id=b_id,
                    version_num=b_ver,
                    files_group=verified_files,
                    actor=actor,
                    work_dir=work_dir,
                    year_folder=None,
                )

            summary.current_stage = "COMPLETED"
            summary.status = "COMPLETED"
            summary.completed_at = datetime.now(timezone.utc)
            self.logger.log_workflow("BACKUP_COMPLETED", "COMPLETED", "Orchestrator", actor, backup_id=summary.backup_id)
            self.logger.log_audit(
                category="BACKUP",
                actor=actor,
                action="BACKUP_COMPLETED",
                target=summary.backup_id,
                status="SUCCESS",
                details={
                    "verified_files": len(verified_files),
                    "rejected_files": len(rejected_files),
                    "year_packages": summary.year_packages,
                },
            )
            return summary

        except SBEMError as exc:
            summary.status = "CANCELLED" if exc.code == "ERR_CANCELLED" else "FAILED"
            summary.error_code = exc.code
            summary.error_message = str(exc)
            summary.completed_at = datetime.now(timezone.utc)
            self.logger.log_workflow(
                "BACKUP_STOPPED" if summary.status == "CANCELLED" else "BACKUP_FAILED",
                summary.status,
                "Orchestrator",
                actor,
                backup_id=summary.backup_id,
                error_details=str(exc),
            )
            self.logger.raise_alert(
                severity="HIGH",
                category=exc.code,
                title=f"Backup {summary.status.lower()}: {summary.backup_id}",
                description=str(exc),
                backup_id=summary.backup_id,
            )
            raise
        except Exception as exc:
            summary.status = "FAILED"
            summary.error_code = "ERR_UNEXPECTED"
            summary.error_message = str(exc)
            summary.completed_at = datetime.now(timezone.utc)
            self.logger.log_workflow(
                "BACKUP_FAILED",
                "FAILED",
                "Orchestrator",
                actor,
                backup_id=summary.backup_id,
                error_details=str(exc),
            )
            raise
        finally:
            if work_dir.exists():
                for f in work_dir.rglob("*"):
                    if f.is_file():
                        secure_delete_file(f)
                shutil.rmtree(work_dir, ignore_errors=True)
