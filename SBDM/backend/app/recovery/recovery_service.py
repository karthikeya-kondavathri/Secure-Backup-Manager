"""Program 2 Orchestrator: Explicit Emergency Decryption & Recovery Engine.

CRITICAL SECURITY GUARANTEES:
- Never runs automatically or in the background.
- Requires explicit emergency authorization, reason, file selection, confirmation,
  and valid private-key passphrases.
- Never modifies, overwrites, or deletes encrypted records in the database.
- Writes recovered files only via temporary file + atomic rename to a safe destination.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tarfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sqlalchemy.orm import Session

from backend.app.audit.service import record_audit_event
from backend.app.connectors.server_connector import sanitize_relative_path
from backend.app.core.config import get_settings
from backend.app.encryption.crypto_engine import (
    decrypt_stage1_inner,
    decrypt_stage2_outer,
)
from backend.app.models.models import (
    BackupFile,
    EncryptedPackage,
    EncryptionRecord,
    RecoveryFile,
    RecoveryLog,
    RecoveryRequest,
)
from backend.app.security.key_manager import KeyManager
from backend.app.storage.package_store import materialize_encrypted_package_to_temp


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            buf = f.read(1024 * 1024)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def _log_recovery_step(
    db: Session,
    *,
    request_id: int,
    recovery_file_id: Optional[int],
    actor_user_id: int,
    event_type: str,
    status: str,
    message: str,
    details: Optional[dict] = None,
) -> None:
    db.add(
        RecoveryLog(
            recovery_request_id=request_id,
            recovery_file_id=recovery_file_id,
            actor_user_id=actor_user_id,
            event_type=event_type,
            status=status,
            message=message,
            details_json=json.dumps(details or {}, default=str),
        )
    )
    db.commit()


def execute_emergency_recovery(
    db: Session,
    *,
    actor_user_id: int,
    actor_username: str,
    emergency_reason: str,
    file_ids: list[int],
    destination_dir: str,
    confirmation_phrase: str,
    stage2_passphrase: str,
    stage1_passphrase: str,
    keys_dir: Optional[Path] = None,
    ip_address: str = "127.0.0.1",
) -> RecoveryRequest:
    if not emergency_reason or len(emergency_reason.strip()) < 10:
        raise ValueError("Emergency reason must be at least 10 characters.")
    if confirmation_phrase.strip() != "CONFIRM EMERGENCY RECOVERY":
        raise ValueError("Invalid confirmation phrase. Must be 'CONFIRM EMERGENCY RECOVERY'.")
    if not file_ids:
        raise ValueError("At least one encrypted file must be selected for recovery.")

    dest_root = Path(destination_dir).resolve()
    dest_root.mkdir(parents=True, exist_ok=True)

    # Unlock private keys ONLY inside this explicit recovery call
    km = KeyManager(keys_dir=keys_dir)
    stage2_priv = km.load_private_key("STAGE_2", stage2_passphrase)
    stage1_priv = km.load_private_key("STAGE_1", stage1_passphrase)

    req = RecoveryRequest(
        request_uuid=f"rec-{uuid.uuid4().hex[:12]}",
        requested_by=actor_user_id,
        emergency_reason=emergency_reason.strip(),
        destination_dir=str(dest_root),
        status="IN_PROGRESS",
        total_files=len(file_ids),
        confirmation_token_hash=hashlib.sha256(confirmation_phrase.encode("utf-8")).hexdigest(),
    )
    db.add(req)
    db.commit()
    db.refresh(req)

    _log_recovery_step(
        db,
        request_id=req.id,
        recovery_file_id=None,
        actor_user_id=actor_user_id,
        event_type="RECOVERY_INITIATED",
        status="SUCCESS",
        message=f"Emergency recovery initiated for {len(file_ids)} file(s).",
        details={"destination": str(dest_root), "reason": emergency_reason.strip()},
    )
    record_audit_event(
        db,
        program="PROGRAM_2",
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        action="EMERGENCY_RECOVERY_INITIATED",
        resource_type="recovery_request",
        resource_id=req.request_uuid,
        status="SUCCESS",
        ip_address=ip_address,
        details={"file_count": len(file_ids), "destination": str(dest_root)},
    )

    settings = get_settings()
    work_dir = Path(settings.TEMP_DIR) / req.request_uuid
    work_dir.mkdir(parents=True, exist_ok=True)

    try:
        for fid in file_ids:
            bfile = db.query(BackupFile).filter(BackupFile.id == fid).first()
            if not bfile or not bfile.encrypted_package or not bfile.encryption_record:
                req.failed_files += 1
                _log_recovery_step(
                    db,
                    request_id=req.id,
                    recovery_file_id=None,
                    actor_user_id=actor_user_id,
                    event_type="FILE_LOOKUP",
                    status="FAILED",
                    message=f"Encrypted package not found for backup_file_id={fid}.",
                )
                continue

            pkg: EncryptedPackage = bfile.encrypted_package
            enc_rec: EncryptionRecord = bfile.encryption_record

            rfile = RecoveryFile(
                recovery_request_id=req.id,
                backup_file_id=bfile.id,
                encrypted_package_id=pkg.id,
                status="PENDING",
            )
            db.add(rfile)
            db.commit()
            db.refresh(rfile)

            enc_tmp = work_dir / f"{bfile.file_uuid}.pkg.enc"
            inner_tmp = work_dir / f"{bfile.file_uuid}.inner.tmp"
            s1_tmp = work_dir / f"{bfile.file_uuid}.inner.s1.tmp"
            plain_tmp = work_dir / f"{bfile.file_uuid}.plain.tmp"

            try:
                # 1. Read-only extraction of encrypted package
                materialize_encrypted_package_to_temp(pkg, enc_tmp)

                # 2. Stage 1 Decryption (outer layer / Stage 2 private key)
                rfile.status = "DECRYPTING_OUTER"
                db.commit()
                envelope, s1_extracted = decrypt_stage2_outer(
                    enc_tmp,
                    inner_tmp,
                    package_uuid=pkg.package_uuid,
                    stage2_nonce_b64=enc_rec.stage2_nonce_b64,
                    stage2_wrapped_dek_b64=enc_rec.stage2_wrapped_dek_b64,
                    stage2_chunk_count=enc_rec.stage2_chunk_count,
                    stage2_private_key=stage2_priv,
                )
                s1_tmp = s1_extracted
                rfile.stage1_decrypt_ok = True
                db.commit()

                # Verify metadata integrity against DB record (detect metadata tampering)
                meta = envelope.get("verified_metadata", {})
                meta_bytes = json.dumps(meta, sort_keys=True).encode("utf-8")
                meta_sha = hashlib.sha256(meta_bytes).hexdigest()
                if meta_sha != enc_rec.verified_metadata_sha256:
                    raise ValueError("Metadata integrity check failed (verified metadata tampered).")

                is_bundle = meta.get("bundle_mode") == "SINGLE_PACKET_BATCH"
                if not is_bundle and (
                    meta.get("file_id") != bfile.file_uuid or meta.get("sha256_hash") != bfile.sha256_hash
                ):
                    raise ValueError("Metadata identity mismatch against database record.")

                # 3. Stage 2 Decryption (inner layer / Stage 1 private key)
                rfile.status = "DECRYPTING_INNER"
                db.commit()
                s1_crypto = envelope["stage1_crypto"]
                decrypt_stage1_inner(
                    s1_tmp,
                    plain_tmp,
                    file_uuid=meta["file_id"] if is_bundle else bfile.file_uuid,
                    stage1_nonce_b64=s1_crypto["nonce_b64"],
                    stage1_wrapped_dek_b64=s1_crypto["wrapped_dek_b64"],
                    stage1_chunk_count=int(s1_crypto["chunk_count"]),
                    stage1_private_key=stage1_priv,
                )
                rfile.stage2_decrypt_ok = True
                db.commit()

                # 4. Original File Verification (SHA-256 + Size) & 5. Atomic File Restoration
                rfile.status = "VERIFYING"
                db.commit()
                if is_bundle:
                    bundle_sha = _compute_file_sha256(plain_tmp)
                    if bundle_sha != meta.get("sha256_hash"):
                        raise ValueError("Decrypted bundle TAR SHA-256 mismatch.")
                    restored_paths: list[str] = []
                    with tarfile.open(plain_tmp, "r") as tf:
                        for member in tf.getmembers():
                            if not member.isfile():
                                continue
                            safe_rel = sanitize_relative_path(member.name)
                            target_path = (dest_root / safe_rel).resolve()
                            if not str(target_path).startswith(str(dest_root)):
                                raise PermissionError("Path traversal blocked during bundle extraction.")
                            target_path.parent.mkdir(parents=True, exist_ok=True)
                            if target_path.exists():
                                target_path = target_path.with_name(
                                    f"{target_path.stem}.recovered-{req.request_uuid}{target_path.suffix}"
                                )
                            src_f = tf.extractfile(member)
                            if src_f is not None:
                                staging = target_path.with_name(f".{target_path.name}.{uuid.uuid4().hex[:8]}.tmp")
                                with staging.open("wb") as fout:
                                    while True:
                                        buf = src_f.read(1024 * 1024)
                                        if not buf:
                                            break
                                        fout.write(buf)
                                staging.replace(target_path)
                                restored_paths.append(str(target_path))
                    rfile.size_verified_ok = True
                    rfile.hash_verified_ok = True
                    rfile.restored_sha256 = bundle_sha
                    rfile.restored_path = f"{dest_root} ({len(restored_paths)} files)"
                else:
                    restored_size = plain_tmp.stat().st_size
                    restored_sha = _compute_file_sha256(plain_tmp)
                    if restored_size != bfile.original_size:
                        raise ValueError(
                            f"Restored file size mismatch: expected {bfile.original_size}, got {restored_size}."
                        )
                    if restored_sha != bfile.sha256_hash:
                        raise ValueError(
                            f"Restored file SHA-256 mismatch: expected {bfile.sha256_hash}, got {restored_sha}."
                        )
                    rfile.size_verified_ok = True
                    rfile.hash_verified_ok = True
                    rfile.restored_sha256 = restored_sha

                    safe_rel = sanitize_relative_path(bfile.relative_path)
                    target_path = (dest_root / safe_rel).resolve()
                    if not str(target_path).startswith(str(dest_root)):
                        raise PermissionError("Path traversal blocked during restoration.")
                    target_path.parent.mkdir(parents=True, exist_ok=True)
                    if target_path.exists():
                        stem = target_path.stem
                        suffix = target_path.suffix
                        target_path = target_path.with_name(f"{stem}.recovered-{req.request_uuid}{suffix}")

                    staging_target = target_path.with_name(f".{target_path.name}.{uuid.uuid4().hex[:8]}.tmp")
                    staging_target.write_bytes(plain_tmp.read_bytes()) if plain_tmp.stat().st_size <= 8 * 1024 * 1024 else plain_tmp.replace(staging_target)
                    if staging_target.exists():
                        staging_target.replace(target_path)
                    try:
                        os.chmod(target_path, stat.S_IRUSR | stat.S_IWUSR)
                    except OSError:
                        pass
                    rfile.restored_path = str(target_path)

                rfile.status = "RESTORED"
                rfile.recovered_at = _utcnow()
                req.succeeded_files += 1
                db.commit()

                _log_recovery_step(
                    db,
                    request_id=req.id,
                    recovery_file_id=rfile.id,
                    actor_user_id=actor_user_id,
                    event_type="FILE_RESTORED",
                    status="SUCCESS",
                    message=f"Successfully verified & restored {bfile.original_name}",
                    details={"restored_path": rfile.restored_path, "sha256": rfile.restored_sha256},
                )

            except Exception as exc:
                rfile.status = "FAILED"
                rfile.error_message = str(exc)
                req.failed_files += 1
                db.commit()
                _log_recovery_step(
                    db,
                    request_id=req.id,
                    recovery_file_id=rfile.id,
                    actor_user_id=actor_user_id,
                    event_type="FILE_RECOVERY_FAILED",
                    status="FAILED",
                    message=str(exc),
                )
            finally:
                for p in (enc_tmp, inner_tmp, s1_tmp, plain_tmp):
                    if p.exists():
                        try:
                            p.unlink()
                        except OSError:
                            pass

        if req.succeeded_files == req.total_files and req.failed_files == 0:
            req.status = "COMPLETED"
        elif req.succeeded_files > 0:
            req.status = "PARTIAL_FAILURE"
        else:
            req.status = "FAILED"
        req.completed_at = _utcnow()
        db.commit()

        record_audit_event(
            db,
            program="PROGRAM_2",
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            action="EMERGENCY_RECOVERY_COMPLETED",
            resource_type="recovery_request",
            resource_id=req.request_uuid,
            status=req.status,
            ip_address=ip_address,
            details={
                "succeeded": req.succeeded_files,
                "failed": req.failed_files,
                "destination": str(dest_root),
            },
        )
        return req
    finally:
        if work_dir.exists():
            for leftover in work_dir.glob("*"):
                try:
                    leftover.unlink()
                except OSError:
                    pass
            try:
                work_dir.rmdir()
            except OSError:
                pass
