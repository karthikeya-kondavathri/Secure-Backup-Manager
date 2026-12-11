"""Structured Workflow Logging & Security Audit Engine (file-based JSON logs)."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

SENSITIVE_KEYWORDS = ("private_key", "passphrase", "aes_key", "password", "secret", "wrapped_key", "token")


def _redact_text(text: Optional[str]) -> Optional[str]:
    if not text:
        return text
    lower = text.lower()
    if "-----begin" in lower and "private key-----" in lower:
        return "[REDACTED_PRIVATE_KEY]"
    for kw in ("passphrase=", "password=", "aes_key="):
        if kw in lower:
            return "[REDACTED_SENSITIVE_VALUE]"
    return text


def _redact_dict(data: Dict[str, Any]) -> Dict[str, Any]:
    cleaned: Dict[str, Any] = {}
    for k, v in data.items():
        if any(sk in k.lower() for sk in SENSITIVE_KEYWORDS):
            cleaned[k] = "[REDACTED]"
        elif isinstance(v, dict):
            cleaned[k] = _redact_dict(v)
        elif isinstance(v, str):
            cleaned[k] = _redact_text(v)
        else:
            cleaned[k] = v
    return cleaned


class AuditAndWorkflowLogger:
    """Writes structured JSON logs directly to `secure_storage/backup_logs/`."""

    def __init__(self, logs_dir: str | Path):
        self.logs_dir = Path(logs_dir)
        self.logs_dir.mkdir(parents=True, exist_ok=True)

    def _append_json_log(self, filename: str, entry: Dict[str, Any]) -> None:
        log_file = self.logs_dir / filename
        line = json.dumps(entry, default=str) + "\n"
        with log_file.open("a", encoding="utf-8") as f:
            f.write(line)

    def log_workflow(
        self,
        operation: str,
        status: str,
        component: str,
        actor: str,
        backup_id: Optional[str] = None,
        file_reference: Optional[str] = None,
        error_details: Optional[str] = None,
        log_filename: Optional[str] = None,
    ) -> Dict[str, Any]:
        event_id = f"EVT-{uuid.uuid4().hex[:12].upper()}"
        now = datetime.now(timezone.utc)
        json_entry = {
            "event_id": event_id,
            "backup_id": backup_id,
            "timestamp": now.isoformat(),
            "operation": operation,
            "file_reference": file_reference,
            "status": status,
            "error_details": _redact_text(error_details),
            "component": component,
            "actor": actor,
        }
        day_file = log_filename or f"backup_{now.strftime('%Y-%m-%d')}.log"
        self._append_json_log(day_file, json_entry)
        return json_entry

    def log_audit(
        self,
        category: str,
        actor: str,
        action: str,
        status: str,
        target: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        event_id = f"AUD-{uuid.uuid4().hex[:12].upper()}"
        now = datetime.now(timezone.utc)
        entry = {
            "event_id": event_id,
            "timestamp": now.isoformat(),
            "category": category,
            "actor": actor,
            "action": action,
            "target": target,
            "status": status,
            "details": _redact_dict(details or {}),
        }
        self._append_json_log("audit.log", entry)
        return entry

    def raise_alert(
        self,
        severity: str,
        category: str,
        title: str,
        description: str,
        backup_id: Optional[str] = None,
        file_reference: Optional[str] = None,
    ) -> Dict[str, Any]:
        alert_id = f"ALT-{uuid.uuid4().hex[:12].upper()}"
        now = datetime.now(timezone.utc)
        entry = {
            "alert_id": alert_id,
            "timestamp": now.isoformat(),
            "backup_id": backup_id,
            "severity": severity,
            "category": category,
            "title": title,
            "description": _redact_text(description) or "",
            "file_reference": file_reference,
        }
        self._append_json_log("alerts.log", entry)
        return entry
