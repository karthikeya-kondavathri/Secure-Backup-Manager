"""Program 2 API Routes: Encrypted File Explorer & Explicit Emergency Recovery."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.app.api.deps import require_permission
from backend.app.audit.service import verify_audit_chain
from backend.app.core.rate_limiter import rate_limit_recovery
from backend.app.database.session import get_db
from backend.app.models.models import (
    AuditLog,
    BackupBatch,
    BackupFile,
    EncryptedPackage,
    RecoveryFile,
    RecoveryLog,
    RecoveryRequest,
    User,
)
from backend.app.recovery.recovery_service import execute_emergency_recovery
from backend.app.schemas.schemas import (
    AuditLogOut,
    InitiateRecoveryRequest,
    RecoveryFileOut,
    RecoveryRequestOut,
)

router = APIRouter(prefix="/api/recovery", tags=["Program 2 - Emergency Recovery"])


@router.get("/overview")
def recovery_overview(
    db: Session = Depends(get_db),
    _: User = Depends(require_permission("recovery:explore")),
) -> dict:
    total_encrypted = db.query(func.count(EncryptedPackage.id)).scalar() or 0
    total_requests = db.query(func.count(RecoveryRequest.id)).scalar() or 0
    successful_recoveries = (
        db.query(func.count(RecoveryRequest.id))
        .filter(RecoveryRequest.status == "COMPLETED")
        .scalar()
        or 0
    )
    failed_recoveries = (
        db.query(func.count(RecoveryRequest.id))
        .filter(RecoveryRequest.status.in_(["FAILED", "PARTIAL_FAILURE"]))
        .scalar()
        or 0
    )
    last_req = db.query(RecoveryRequest).order_by(RecoveryRequest.id.desc()).first()
    return {
        "total_encrypted_files": int(total_encrypted),
        "available_recovery_records": int(total_encrypted),
        "total_recovery_requests": int(total_requests),
        "successful_recoveries": int(successful_recoveries),
        "failed_recoveries": int(failed_recoveries),
        "last_recovery_at": last_req.created_at if last_req else None,
        "last_recovery_status": last_req.status if last_req else None,
    }


@router.get("/explorer")
def explore_encrypted_files(
    search: Optional[str] = Query(default=None),
    batch_uuid: Optional[str] = Query(default=None),
    mime_type: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    _: User = Depends(require_permission("recovery:explore")),
) -> list[dict]:
    """Browse encrypted file metadata WITHOUT decrypting file contents."""
    q = (
        db.query(BackupFile, EncryptedPackage, BackupBatch)
        .join(EncryptedPackage, EncryptedPackage.backup_file_id == BackupFile.id)
        .join(BackupBatch, BackupBatch.id == BackupFile.batch_id)
        .filter(BackupFile.status == "STORED", BackupFile.deleted_at.is_(None))
    )
    if search:
        like = f"%{search.strip()}%"
        q = q.filter(
            (BackupFile.original_name.ilike(like))
            | (BackupFile.file_uuid.ilike(like))
            | (BackupFile.relative_path.ilike(like))
        )
    if batch_uuid:
        q = q.filter(BackupBatch.batch_uuid == batch_uuid.strip())
    if mime_type:
        q = q.filter(BackupFile.mime_type.ilike(f"%{mime_type.strip()}%"))

    rows = q.order_by(BackupFile.id.desc()).limit(250).all()
    results = []
    for bf, pkg, batch in rows:
        results.append(
            {
                "id": bf.id,
                "file_uuid": bf.file_uuid,
                "original_name": bf.original_name,
                "relative_path": bf.relative_path,
                "original_size": bf.original_size,
                "mime_type": bf.mime_type,
                "file_extension": bf.file_extension,
                "sha256_hash": bf.sha256_hash,
                "backup_date": bf.stored_at or bf.discovered_at,
                "verification_status": "VERIFIED" if bf.verified_at else bf.status,
                "encryption_status": "DOUBLE_ENCRYPTED_IMMUTABLE",
                "backup_batch_uuid": batch.batch_uuid,
                "package_uuid": pkg.package_uuid,
                "package_size_bytes": pkg.package_size_bytes,
                "storage_backend": pkg.storage_backend,
                "recovery_eligible": pkg.is_immutable and bf.status == "STORED",
            }
        )
    return results


@router.get("/explorer/{file_id}")
def get_encrypted_file_details(
    file_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(require_permission("recovery:explore")),
) -> dict:
    bf = db.query(BackupFile).filter(BackupFile.id == file_id).first()
    if not bf or not bf.encrypted_package or not bf.encryption_record:
        raise HTTPException(status_code=404, detail="Encrypted backup file not found.")
    enc = bf.encryption_record
    pkg = bf.encrypted_package
    return {
        "id": bf.id,
        "file_uuid": bf.file_uuid,
        "original_name": bf.original_name,
        "relative_path": bf.relative_path,
        "mime_type": bf.mime_type,
        "original_size": bf.original_size,
        "sha256_hash": bf.sha256_hash,
        "status": bf.status,
        "verification": {
            "passed": bf.verification_log.passed if bf.verification_log else False,
            "verified_at": bf.verified_at,
            "duplicate_detected": bf.is_duplicate,
        },
        "stage1_encryption": {
            "key_id": enc.stage1_key_id,
            "algorithm": enc.stage1_algorithm,
            "chunk_count": enc.stage1_chunk_count,
            "encrypted_at": enc.stage1_encrypted_at,
        },
        "stage2_encryption": {
            "key_id": enc.stage2_key_id,
            "algorithm": enc.stage2_algorithm,
            "chunk_count": enc.stage2_chunk_count,
            "encrypted_at": enc.stage2_encrypted_at,
        },
        "package": {
            "package_uuid": pkg.package_uuid,
            "storage_backend": pkg.storage_backend,
            "package_size_bytes": pkg.package_size_bytes,
            "package_sha256": pkg.package_sha256,
            "is_immutable": pkg.is_immutable,
        },
    }


@router.post(
    "/initiate",
    response_model=RecoveryRequestOut,
    dependencies=[Depends(rate_limit_recovery)],
)
def initiate_emergency_recovery(
    body: InitiateRecoveryRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("recovery:initiate")),
) -> RecoveryRequestOut:
    """Explicitly initiate emergency decryption & recovery for selected files only."""
    try:
        req = execute_emergency_recovery(
            db,
            actor_user_id=user.id,
            actor_username=user.username,
            emergency_reason=body.emergency_reason,
            file_ids=body.file_ids,
            destination_dir=body.destination_dir,
            confirmation_phrase=body.confirmation_phrase,
            stage2_passphrase=body.stage2_passphrase,
            stage1_passphrase=body.stage1_passphrase,
            ip_address=request.client.host if request.client else "127.0.0.1",
        )
        return RecoveryRequestOut.model_validate(req, from_attributes=True)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Emergency recovery error: {exc}")


@router.get("/requests", response_model=list[RecoveryRequestOut])
def list_recovery_requests(
    db: Session = Depends(get_db),
    _: User = Depends(require_permission("recovery:explore")),
) -> list[RecoveryRequestOut]:
    rows = db.query(RecoveryRequest).order_by(RecoveryRequest.id.desc()).limit(50).all()
    return [RecoveryRequestOut.model_validate(r, from_attributes=True) for r in rows]


@router.get("/requests/{request_uuid}")
def get_recovery_report(
    request_uuid: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_permission("recovery:explore")),
) -> dict:
    req = db.query(RecoveryRequest).filter(RecoveryRequest.request_uuid == request_uuid).first()
    if not req:
        raise HTTPException(status_code=404, detail="Recovery request not found.")
    files = db.query(RecoveryFile).filter(RecoveryFile.recovery_request_id == req.id).all()
    logs = (
        db.query(RecoveryLog)
        .filter(RecoveryLog.recovery_request_id == req.id)
        .order_by(RecoveryLog.id.asc())
        .all()
    )
    return {
        "request": RecoveryRequestOut.model_validate(req, from_attributes=True),
        "files": [RecoveryFileOut.model_validate(f, from_attributes=True) for f in files],
        "logs": [
            {
                "id": l.id,
                "event_type": l.event_type,
                "status": l.status,
                "message": l.message,
                "created_at": l.created_at,
            }
            for l in logs
        ],
    }


@router.get("/audit-logs", response_model=list[AuditLogOut])
def recovery_audit_logs(
    limit: int = 100,
    db: Session = Depends(get_db),
    _: User = Depends(require_permission("audit:view")),
) -> list[AuditLogOut]:
    rows = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(min(limit, 500)).all()
    return [AuditLogOut.model_validate(r, from_attributes=True) for r in rows]


@router.get("/audit-logs/verify")
def verify_audit_integrity(
    db: Session = Depends(get_db),
    _: User = Depends(require_permission("audit:view")),
) -> dict:
    valid, checked, broken_id = verify_audit_chain(db)
    return {
        "chain_valid": valid,
        "entries_checked": checked,
        "first_broken_id": broken_id,
    }
