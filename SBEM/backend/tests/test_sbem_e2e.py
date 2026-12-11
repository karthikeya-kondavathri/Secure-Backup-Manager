"""Automated test suite covering SBEM discovery, verification, double-layer encryption, storage, and logging."""
from __future__ import annotations

import hashlib
import io
import json
import shutil
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from app.core.exceptions import BackupTamperedError, DecryptionError, KeyErrorSBEM, SBEMError
from app.services.backup_orchestrator import BackupOrchestrator
from app.services.encryption.crypto_engine import DoubleLayerEncryptionEngine
from app.services.malware.scanner import EICAR_TEST_SIGNATURE, MalwareScanner, MalwareScanResult
from app.services.metadata.generator import MetadataGenerator
from app.services.packaging.zipper import ZipPackagingEngine
from app.services.scanner.discovery import FileDiscoveryEngine
from app.services.sftp.sftp_client import SFTPStorageClient
from app.services.verification.verifier import (
    CORRUPTED,
    MALWARE_DETECTED,
    SUSPICIOUS,
    UNAUTHORIZED,
    VERIFIED,
    FileVerificationEngine,
)
from app.utils.hashing import sha256_file


# TEST 1: Verify a legitimate PDF file
def test_01_verify_legitimate_pdf(sbem_env):
    cfg = sbem_env["config"]
    discovery = FileDiscoveryEngine(cfg).discover()
    report = FileVerificationEngine(cfg).verify_all(discovery.files)
    pdf_res = next(r for r in report.results if r.relative_path == "Reports/report1.pdf")
    assert pdf_res.verification_status == VERIFIED
    assert pdf_res.detected_type == "pdf"
    assert pdf_res.malware_scan_status == "CLEAN"


# TEST 2: Detect a file whose contents have changed
def test_02_detect_modified_file_contents(sbem_env):
    cfg = sbem_env["config"]
    target = sbem_env["source_dir"] / "Documents" / "notes.txt"
    target.write_text("TAMPERED CONTENT", encoding="utf-8")

    discovery = FileDiscoveryEngine(cfg).discover()
    report = FileVerificationEngine(cfg).verify_all(discovery.files)
    res = next(r for r in report.results if r.relative_path == "Documents/notes.txt")
    assert res.verification_status == SUSPICIOUS
    assert "mismatch" in (res.rejection_reason or "").lower()


# TEST 3: Detect a file whose extension does not match its actual type
def test_03_detect_extension_mismatch_executable_disguised_as_pdf(sbem_env):
    cfg = sbem_env["config"]
    spoofed = sbem_env["source_dir"] / "Reports" / "fake_invoice.pdf"
    spoofed.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00PE_HEADER_PAYLOAD")

    discovery = FileDiscoveryEngine(cfg).discover()
    report = FileVerificationEngine(cfg).verify_all(discovery.files)
    res = next(r for r in report.results if r.relative_path == "Reports/fake_invoice.pdf")
    assert res.verification_status == SUSPICIOUS
    assert "executable" in (res.rejection_reason or "").lower()


# TEST 4: Detect an unauthorized newly added file using the approved manifest
def test_04_detect_unauthorized_new_file(sbem_env):
    cfg = sbem_env["config"]
    rogue = sbem_env["source_dir"] / "Documents" / "rogue.txt"
    rogue.write_text("Syntactically valid but unauthorized text file", encoding="utf-8")

    discovery = FileDiscoveryEngine(cfg).discover()
    report = FileVerificationEngine(cfg).verify_all(discovery.files)
    res = next(r for r in report.results if r.relative_path == "Documents/rogue.txt")
    assert res.verification_status == UNAUTHORIZED


# TEST 5: Ensure corrupted files are excluded from ZIP (when stop_on_corrupted_file=False)
def test_05_corrupted_file_excluded_from_zip(sbem_env):
    cfg = sbem_env["config"]
    cfg.stop_on_corrupted_file = False
    corrupt_pdf = sbem_env["source_dir"] / "Reports" / "broken.pdf"
    corrupt_pdf.write_bytes(b"%PDF-1.4\nCORRUPTED_TRUNCATED_NO_EOF")

    summary = BackupOrchestrator(cfg).run_backup(actor="tester")
    broken_res = next(r for r in summary.file_results if r.relative_path == "Reports/broken.pdf")
    assert broken_res.verification_status == CORRUPTED
    assert summary.rejected_count >= 1


# TEST 6: Ensure malware-detected files are excluded (when stop_on_corrupted_file=False)
def test_06_malware_detected_file_excluded(sbem_env):
    cfg = sbem_env["config"]
    cfg.stop_on_corrupted_file = False
    infected = sbem_env["source_dir"] / "Documents" / "infected_doc.txt"
    infected.write_text("Benign placeholder on disk to avoid host AV quarantine", encoding="utf-8")

    scanner = MalwareScanner(cfg.malware_scanner)
    with patch.object(Path, "open", return_value=io.BytesIO(EICAR_TEST_SIGNATURE)):
        eicar_res = scanner.scan_file(infected)
        assert eicar_res.status == MALWARE_DETECTED

    def _mock_scan(self, file_path: Path) -> MalwareScanResult:
        if file_path.name == "infected_doc.txt":
            return MalwareScanResult(status="MALWARE_DETECTED", engine="TestAV", detail="EICAR test signature")
        return MalwareScanResult(status="CLEAN", engine="TestAV", detail="Clean")

    with patch.object(MalwareScanner, "scan_file", _mock_scan):
        summary = BackupOrchestrator(cfg).run_backup(actor="tester")

    inf_res = next(r for r in summary.file_results if r.relative_path == "Documents/infected_doc.txt")
    assert inf_res.verification_status == MALWARE_DETECTED
    assert summary.malware_count >= 1


# TEST 7 & TEST 8: Generate correct metadata and create/validate Stage 1 ZIP
def test_07_08_metadata_and_stage1_zip_validation(sbem_env):
    cfg = sbem_env["config"]
    discovery = FileDiscoveryEngine(cfg).discover()
    report = FileVerificationEngine(cfg).verify_all(discovery.files)

    metadata = MetadataGenerator.build_metadata(
        backup_id="SBEM-2026-99999",
        backup_version=1,
        source_server=cfg.source_server_id,
        verified_files=report.verified_files,
    )
    assert MetadataGenerator.verify_metadata_integrity(metadata) is True
    assert len(metadata["files"]) == 4

    zip_path = sbem_env["tmp_path"] / "stage1_backup.zip"
    ZipPackagingEngine.create_stage1_zip(report.verified_files, zip_path)
    ZipPackagingEngine.validate_stage1_output(zip_path, metadata)


# TEST 9, 10, 11, 12, 13: Layer 1 & Layer 2 encryption, key enforcement, and full 2-layer decryption
def test_09_to_13_double_layer_crypto_and_key_enforcement(sbem_env):
    tmp = sbem_env["tmp_path"]
    cfg = sbem_env["config"]
    discovery = FileDiscoveryEngine(cfg).discover()
    report = FileVerificationEngine(cfg).verify_all(discovery.files)

    metadata = MetadataGenerator.build_metadata("SBEM-2026-88888", 1, "TEST-DC", report.verified_files)
    meta_path = tmp / "metadata.json"
    MetadataGenerator.write_metadata(metadata, meta_path)

    zip_path = tmp / "stage1_backup.zip"
    ZipPackagingEngine.create_stage1_zip(report.verified_files, zip_path)

    l1_path = tmp / "layer1.enc"
    DoubleLayerEncryptionEngine.encrypt_layer1_client(zip_path, sbem_env["client_pub"], l1_path)
    assert l1_path.exists()

    l2_path = tmp / "sbem_backup.zip.enc"
    DoubleLayerEncryptionEngine.encrypt_layer2_abm(l1_path, meta_path, sbem_env["abm_pub"], l2_path, tmp)
    assert l2_path.exists()

    with pytest.raises((DecryptionError, KeyErrorSBEM)):
        DoubleLayerEncryptionEngine.decrypt_layer2_abm(
            l2_path, sbem_env["client_priv"], sbem_env["client_pass"], tmp / "bad_l2"
        )
    with pytest.raises(KeyErrorSBEM):
        DoubleLayerEncryptionEngine.decrypt_layer2_abm(
            l2_path, sbem_env["abm_priv"], "WrongPassphrase!", tmp / "bad_l2_pw"
        )

    dec_l1, dec_meta = DoubleLayerEncryptionEngine.decrypt_layer2_abm(
        l2_path, sbem_env["abm_priv"], sbem_env["abm_pass"], tmp / "ok_l2"
    )
    assert dec_meta.exists()
    with pytest.raises((DecryptionError, KeyErrorSBEM)):
        DoubleLayerEncryptionEngine.decrypt_layer1_client(
            dec_l1, sbem_env["abm_priv"], sbem_env["abm_pass"], tmp / "bad_l1.zip"
        )

    restored_zip = DoubleLayerEncryptionEngine.decrypt_layer1_client(
        dec_l1, sbem_env["client_priv"], sbem_env["client_pass"], tmp / "restored_stage1.zip"
    )
    assert zipfile.is_zipfile(restored_zip)


# TEST 14, 15, 16, 19, 20: Verify stored backup integrity, untouched package, no secrets in logs, and DC loss
def test_14_15_16_19_20_e2e_backup_dc_loss_and_crypto_verification(sbem_env):
    cfg = sbem_env["config"]
    summary = BackupOrchestrator(cfg).run_backup(actor="backup_op")
    assert summary.status == "COMPLETED"
    assert summary.verified_count == 4

    stored_pkg = sbem_env["storage_dir"] / "backups" / summary.backup_id / "sbem_backup.zip.enc"
    original_pkg_sha = sha256_file(stored_pkg)

    # Simulate complete DC unavailability
    shutil.rmtree(sbem_env["source_dir"])
    sbem_env["manifest_path"].unlink()

    work_dir = sbem_env["tmp_path"] / "verify_work"
    work_dir.mkdir(parents=True, exist_ok=True)
    l1_path, meta_path = DoubleLayerEncryptionEngine.decrypt_layer2_abm(
        stored_pkg, sbem_env["abm_priv"], sbem_env["abm_pass"], work_dir
    )
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert MetadataGenerator.verify_metadata_integrity(meta) is True
    assert len(meta["files"]) == 4

    restored_zip = DoubleLayerEncryptionEngine.decrypt_layer1_client(
        l1_path, sbem_env["client_priv"], sbem_env["client_pass"], work_dir / "stage1.zip"
    )
    with zipfile.ZipFile(restored_zip, "r") as zf:
        assert "Reports/report1.pdf" in zf.namelist()
        data = zf.read("Reports/report1.pdf")
        assert hashlib.sha256(data).hexdigest() == next(
            f["sha256"] for f in meta["files"] if f["relative_path"] == "Reports/report1.pdf"
        )

    assert sha256_file(stored_pkg) == original_pkg_sha

    logs_dir = sbem_env["storage_dir"] / "backup_logs"
    assert (logs_dir / "verification.log").exists()
    assert (logs_dir / "encryption.log").exists()
    assert (logs_dir / "transfer.log").exists()
    assert (logs_dir / "audit.log").exists()
    assert any(logs_dir.glob("backup_*.log"))

    all_log_text = "".join(p.read_text(encoding="utf-8") for p in logs_dir.glob("*.log"))
    assert sbem_env["abm_pass"] not in all_log_text
    assert sbem_env["client_pass"] not in all_log_text
    assert "BEGIN ENCRYPTED PRIVATE KEY" not in all_log_text


# TEST 17: Detect tampered ciphertext
def test_17_detect_tampered_ciphertext(sbem_env):
    cfg = sbem_env["config"]
    summary = BackupOrchestrator(cfg).run_backup(actor="backup_op")
    stored_pkg = sbem_env["storage_dir"] / "backups" / summary.backup_id / "sbem_backup.zip.enc"

    tampered_pkg = sbem_env["tmp_path"] / "tampered.zip.enc"
    data = bytearray(stored_pkg.read_bytes())
    data[-25] ^= 0xFF
    tampered_pkg.write_bytes(bytes(data))

    with pytest.raises(BackupTamperedError):
        DoubleLayerEncryptionEngine.decrypt_layer2_abm(
            tampered_pkg, sbem_env["abm_priv"], sbem_env["abm_pass"], sbem_env["tmp_path"] / "tamper_work"
        )


# TEST 18: SFTP upload and remote integrity verification
def test_18_sftp_upload_and_remote_integrity_verification(sbem_env):
    payload = b"ENCRYPTED_BACKUP_PAYLOAD_FOR_SFTP_TEST"
    local_pkg = sbem_env["tmp_path"] / "sftp_pkg.zip.enc"
    local_pkg.write_bytes(payload)

    from app.core.config import SFTPConfig

    sftp_cfg = SFTPConfig(
        enabled=True,
        host="127.0.0.1",
        port=2222,
        username="sbem_sftp",
        auth_method="password",
        password="test",
        remote_path="/sbem_backups",
    )
    client = SFTPStorageClient(sftp_cfg)

    mock_transport = MagicMock()
    mock_sftp = MagicMock()
    mock_sftp.stat.return_value = MagicMock(st_size=len(payload))
    mock_sftp.open.return_value.__enter__.return_value = io.BytesIO(payload)

    with patch.object(client, "_connect", return_value=(mock_transport, mock_sftp)):
        res = client.upload_and_verify(local_pkg, "SBEM-2026-00001")
        assert res.status == "VERIFIED"
        assert res.uploaded_size_bytes == len(payload)
        assert res.verified_sha256 == hashlib.sha256(payload).hexdigest()


# TEST 21: Infographic strict flow: File Corrupted? -> Yes -> Stop Backup (Do Not Backup)
def test_21_stop_backup_immediately_on_corrupted_file(sbem_env):
    cfg = sbem_env["config"]
    assert cfg.stop_on_corrupted_file is True
    corrupt_pdf = sbem_env["source_dir"] / "Reports" / "broken.pdf"
    corrupt_pdf.write_bytes(b"%PDF-1.4\nCORRUPTED_TRUNCATED_NO_EOF")

    with pytest.raises(SBEMError) as exc_info:
        BackupOrchestrator(cfg).run_backup(actor="tester")
    assert exc_info.value.code == "ERR_VERIFICATION_STOPPED"
    assert not any((sbem_env["storage_dir"] / "backups").iterdir())


# TEST 22: Yearly folder-wise discovery and backup (YYYY/...)
def test_22_yearly_folder_wise_discovery_and_backup(tmp_path: Path, sbem_env):
    from app.core.config import FileSaveConfig, MalwareScannerConfig, RetentionConfig, SFTPConfig

    yearly_src = tmp_path / "yearly_server"
    (yearly_src / "2024" / "Reports").mkdir(parents=True)
    (yearly_src / "2025" / "Reports").mkdir(parents=True)
    (yearly_src / "2026").mkdir(parents=True)

    f_2024 = yearly_src / "2024" / "Reports" / "old.pdf"
    f_2025 = yearly_src / "2025" / "Reports" / "mid.pdf"
    f_2026 = yearly_src / "2026" / "latest.txt"
    f_2024.write_bytes(b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n")
    f_2025.write_bytes(b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n")
    f_2026.write_text("2026 data", encoding="utf-8")

    manifest_path = tmp_path / "yearly_manifest.json"
    manifest_files = {}
    for rel, p in [
        ("2024/Reports/old.pdf", f_2024),
        ("2025/Reports/mid.pdf", f_2025),
        ("2026/latest.txt", f_2026),
    ]:
        data = p.read_bytes()
        manifest_files[rel] = {
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
        }
    manifest_path.write_text(json.dumps({"files": manifest_files}), encoding="utf-8")

    storage_dir = tmp_path / "yearly_storage"
    cfg = FileSaveConfig(
        source_server_id="YEARLY-DC",
        source_path=str(yearly_src),
        yearly_folder_mode=True,
        include_years=["2025", "2026"],
        include_directories=[],
        exclude_directories=["Temp"],
        include_extensions=[".pdf", ".txt"],
        backup_destination=str(storage_dir),
        sftp_destination=SFTPConfig(enabled=False),
        client_public_key_path=str(sbem_env["client_pub"]),
        abm_public_key_path=str(sbem_env["abm_pub"]),
        authorized_manifest_path=str(manifest_path),
        malware_scanner=MalwareScannerConfig(provider="heuristic", strict_mode=False),
        retention=RetentionConfig(keep_versions=5, immutable_policy=True),
    )

    summary = BackupOrchestrator(cfg).run_backup(actor="yearly_tester")
    assert summary.status == "COMPLETED"
    assert summary.total_discovered == 2
    assert summary.verified_count == 2
    rels = {r.relative_path for r in summary.file_results}
    assert rels == {"2025/Reports/mid.pdf", "2026/latest.txt"}
    assert set(summary.year_packages.keys()) == {"2025", "2026"}
    assert (storage_dir / "backups" / "2025" / "SBEM-2025-00001" / "sbem_backup.zip.enc").exists()
    assert (storage_dir / "backups" / "2026" / "SBEM-2026-00001" / "sbem_backup.zip.enc").exists()
