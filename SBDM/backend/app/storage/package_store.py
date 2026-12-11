"""Module G: Atomic Encrypted Package Storage (MySQL LONGBLOB or Encrypted Object Store)."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

from sqlalchemy.orm import Session

from backend.app.core.config import get_settings
from backend.app.encryption.crypto_engine import Stage1Result, Stage2Result
from backend.app.models.models import BackupFile, EncryptedPackage, EncryptionRecord


def store_encrypted_package(
    db: Session,
    *,
    backup_file: BackupFile,
    stage1: Stage1Result,
    stage2: Stage2Result,
) -> EncryptedPackage:
    """Atomically persist EncryptionRecord + EncryptedPackage in MySQL.
    Files <= DB_INLINE_BLOB_MAX_BYTES go directly into MySQL LONGBLOB.
    Larger files are atomically moved to ENCRYPTED_OBJECT_STORE_DIR with SHA-256 reference.
    """
    settings = get_settings()

    enc_rec = EncryptionRecord(
        backup_file_id=backup_file.id,
        stage1_key_id=stage1.key_id,
        stage1_algorithm=stage1.algorithm,
        stage1_nonce_b64=stage1.nonce_b64,
        stage1_wrapped_dek_b64=stage1.wrapped_dek_b64,
        stage1_tag_b64=stage1.tag_b64,
        stage1_chunk_size=stage1.chunk_size,
        stage1_chunk_count=stage1.chunk_count,
        stage1_encrypted_at=stage1.encrypted_at,
        stage2_key_id=stage2.key_id,
        stage2_algorithm=stage2.algorithm,
        stage2_nonce_b64=stage2.nonce_b64,
        stage2_wrapped_dek_b64=stage2.wrapped_dek_b64,
        stage2_tag_b64=stage2.tag_b64,
        stage2_chunk_size=stage2.chunk_size,
        stage2_chunk_count=stage2.chunk_count,
        stage2_encrypted_at=stage2.encrypted_at,
        metadata_schema_version="1.0",
        verified_metadata_sha256=stage2.verified_metadata_sha256,
    )
    db.add(enc_rec)
    db.flush()

    if stage2.package_size_bytes <= settings.DB_INLINE_BLOB_MAX_BYTES:
        blob = stage2.package_path.read_bytes()
        pkg = EncryptedPackage(
            package_uuid=stage2.package_uuid,
            backup_file_id=backup_file.id,
            encryption_record_id=enc_rec.id,
            storage_backend="MYSQL_LONGBLOB",
            package_blob=blob,
            object_path=None,
            package_size_bytes=stage2.package_size_bytes,
            package_sha256=stage2.package_sha256,
            is_immutable=True,
        )
    else:
        obj_dir = Path(settings.ENCRYPTED_OBJECT_STORE_DIR)
        obj_dir.mkdir(parents=True, exist_ok=True)
        dest_obj = obj_dir / f"{stage2.package_uuid}.sbem2"
        tmp_obj = obj_dir / f"{stage2.package_uuid}.sbem2.tmp"
        shutil.copyfile(stage2.package_path, tmp_obj)
        tmp_obj.replace(dest_obj)
        pkg = EncryptedPackage(
            package_uuid=stage2.package_uuid,
            backup_file_id=backup_file.id,
            encryption_record_id=enc_rec.id,
            storage_backend="OBJECT_STORE",
            package_blob=None,
            object_path=str(dest_obj.resolve()),
            package_size_bytes=stage2.package_size_bytes,
            package_sha256=stage2.package_sha256,
            is_immutable=True,
        )

    db.add(pkg)
    db.flush()
    return pkg


def materialize_encrypted_package_to_temp(pkg: EncryptedPackage, dest_path: Path) -> None:
    """Read-only extraction of the doubly encrypted package bytes for Program 2 recovery.
    Verifies package SHA-256 before returning. Never modifies the database record.
    """
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    if pkg.storage_backend == "MYSQL_LONGBLOB":
        if pkg.package_blob is None:
            raise ValueError("Encrypted package BLOB is missing.")
        dest_path.write_bytes(pkg.package_blob)
    elif pkg.storage_backend == "OBJECT_STORE":
        if not pkg.object_path or not Path(pkg.object_path).exists():
            raise FileNotFoundError(f"Encrypted object missing: {pkg.object_path}")
        shutil.copyfile(pkg.object_path, dest_path)
    else:
        raise ValueError(f"Unsupported storage backend: {pkg.storage_backend}")

    # Verify stored package integrity
    sha = hashlib.sha256()
    with dest_path.open("rb") as f:
        while True:
            buf = f.read(1024 * 1024)
            if not buf:
                break
            sha.update(buf)
    if sha.hexdigest() != pkg.package_sha256:
        raise ValueError("Encrypted package integrity check failed (package SHA-256 mismatch).")
