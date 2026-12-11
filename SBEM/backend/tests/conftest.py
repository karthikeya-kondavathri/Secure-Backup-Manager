"""Pytest fixtures for SBEM cryptographic, security, and backup tests."""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import FileSaveConfig, MalwareScannerConfig, RetentionConfig, SFTPConfig


def create_minimal_pdf(text: str) -> bytes:
    return (
        f"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        f"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
        f"% {text}\n%%EOF\n"
    ).encode("utf-8")


@pytest.fixture
def sbem_env(tmp_path: Path):
    """Create an isolated SBEM environment with source server, RSA-4096 keys, and secure storage."""
    source_dir = tmp_path / "source_server"
    (source_dir / "Reports").mkdir(parents=True)
    (source_dir / "Documents").mkdir(parents=True)
    (source_dir / "Database").mkdir(parents=True)

    storage_dir = tmp_path / "secure_storage"
    (storage_dir / "backups").mkdir(parents=True)
    (storage_dir / "backup_logs").mkdir(parents=True)

    keys_pub = tmp_path / "keys" / "public"
    keys_priv = tmp_path / "keys" / "private"
    keys_pub.mkdir(parents=True)
    keys_priv.mkdir(parents=True)

    client_pass = "ClientTestPass#2026"
    abm_pass = "ABMTestPass#2026"

    for name, pw in [("client", client_pass), ("abm", abm_pass)]:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=4096)
        (keys_priv / f"{name}_private.pem").write_bytes(
            priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(pw.encode("utf-8")),
            )
        )
        (keys_pub / f"{name}_public.pem").write_bytes(
            priv.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )

    f1 = source_dir / "Reports" / "report1.pdf"
    f2 = source_dir / "Reports" / "report2.pdf"
    f3 = source_dir / "Documents" / "notes.txt"
    f4 = source_dir / "Database" / "data.csv"

    f1.write_bytes(create_minimal_pdf("Legitimate Report 1"))
    f2.write_bytes(create_minimal_pdf("Legitimate Report 2"))
    f3.write_text("Approved operational notes", encoding="utf-8")
    f4.write_text("id,value\n1,100\n2,200\n", encoding="utf-8")

    manifest_path = tmp_path / "authorized_manifest.json"
    manifest_files = {}
    for rel, path_obj in [
        ("Reports/report1.pdf", f1),
        ("Reports/report2.pdf", f2),
        ("Documents/notes.txt", f3),
        ("Database/data.csv", f4),
    ]:
        data = path_obj.read_bytes()
        manifest_files[rel] = {
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
            "approved_by": "admin",
            "approved_at": datetime.now(timezone.utc).isoformat(),
        }

    manifest_path.write_text(
        json.dumps({"manifest_version": "1.0.0", "files": manifest_files}, indent=2),
        encoding="utf-8",
    )

    cfg = FileSaveConfig(
        source_server_id="TEST-DC",
        source_path=str(source_dir),
        yearly_folder_mode=False,
        include_directories=["Reports", "Documents", "Database"],
        exclude_directories=["Temp", "Cache"],
        include_extensions=[".pdf", ".txt", ".csv", ".docx", ".xlsx", ".jpg", ".zip"],
        exclude_extensions=[".exe", ".dll", ".ps1"],
        recursive=True,
        max_file_size_mb=50,
        stop_on_corrupted_file=True,
        backup_destination=str(storage_dir),
        sftp_destination=SFTPConfig(enabled=False),
        client_public_key_path=str(keys_pub / "client_public.pem"),
        abm_public_key_path=str(keys_pub / "abm_public.pem"),
        authorized_manifest_path=str(manifest_path),
        malware_scanner=MalwareScannerConfig(provider="heuristic", strict_mode=False),
        retention=RetentionConfig(keep_versions=5, immutable_policy=True),
    )

    yield {
        "tmp_path": tmp_path,
        "source_dir": source_dir,
        "storage_dir": storage_dir,
        "manifest_path": manifest_path,
        "client_pub": keys_pub / "client_public.pem",
        "client_priv": keys_priv / "client_private.pem",
        "client_pass": client_pass,
        "abm_pub": keys_pub / "abm_public.pem",
        "abm_priv": keys_priv / "abm_private.pem",
        "abm_pass": abm_pass,
        "config": cfg,
    }
