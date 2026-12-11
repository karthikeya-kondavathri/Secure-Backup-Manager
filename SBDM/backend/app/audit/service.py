"""Tamper-evident hash-chained audit logging service."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.models.models import AuditLog

GENESIS_HASH = "0" * 64


def _compute_entry_hash(
    *,
    program: str,
    actor_username: str,
    action: str,
    resource_type: str,
    resource_id: str,
    status: str,
    details_json: str,
    prev_hash: str,
    created_at_iso: str,
) -> str:
    payload = "|".join(
        [
            program,
            actor_username,
            action,
            resource_type,
            resource_id,
            status,
            details_json,
            prev_hash,
            created_at_iso,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def record_audit_event(
    db: Session,
    *,
    program: str,
    action: str,
    resource_type: str,
    status: str,
    resource_id: str = "",
    actor_user_id: Optional[int] = None,
    actor_username: str = "system",
    ip_address: str = "127.0.0.1",
    details: Optional[dict[str, Any]] = None,
    commit: bool = True,
) -> AuditLog:
    last = db.query(AuditLog).order_by(desc(AuditLog.id)).first()
    prev_hash = last.entry_hash if last else GENESIS_HASH

    now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    details_json = json.dumps(details or {}, sort_keys=True, default=str)
    entry_hash = _compute_entry_hash(
        program=program,
        actor_username=actor_username,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id),
        status=status,
        details_json=details_json,
        prev_hash=prev_hash,
        created_at_iso=now.isoformat(),
    )

    entry = AuditLog(
        program=program,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id),
        status=status,
        ip_address=ip_address,
        details_json=details_json,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        created_at=now,
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    else:
        db.flush()
    return entry


def verify_audit_chain(db: Session) -> tuple[bool, int, Optional[int]]:
    """Verify integrity of the entire audit log hash chain.
    Returns (is_valid, total_checked, first_broken_id).
    """
    rows = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
    expected_prev = GENESIS_HASH
    for row in rows:
        if row.prev_hash != expected_prev:
            return False, len(rows), row.id
        recomputed = _compute_entry_hash(
            program=row.program,
            actor_username=row.actor_username,
            action=row.action,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            status=row.status,
            details_json=row.details_json,
            prev_hash=row.prev_hash,
            created_at_iso=row.created_at.isoformat(),
        )
        if recomputed != row.entry_hash:
            return False, len(rows), row.id
        expected_prev = row.entry_hash
    return True, len(rows), None
