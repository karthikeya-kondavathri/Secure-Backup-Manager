"""Pydantic v2 request and response schemas for Program 1 and Program 2."""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=8, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    user: UserOut


class UserOut(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    role: str
    permissions: list[str]


class BootstrapAdminRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    email: str = Field(..., min_length=5, max_length=255)
    full_name: str = Field(..., min_length=2, max_length=128)
    password: str = Field(..., min_length=10, max_length=128)


class SourceServerCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    protocol: str = Field(..., pattern="^(local|sftp|smb|https)$")
    host: str = Field(..., min_length=1, max_length=255)
    port: Optional[int] = Field(default=None, ge=1, le=65535)
    username: Optional[str] = Field(default=None, max_length=128)
    password: Optional[str] = Field(default=None, max_length=512)
    base_path: str = Field(..., min_length=1, max_length=512)
    verify_tls: bool = True


class SourceServerOut(BaseModel):
    id: int
    name: str
    protocol: str
    host: str
    port: Optional[int]
    username: Optional[str]
    base_path: str
    verify_tls: bool
    status: str
    last_tested_at: Optional[datetime]
    last_error: Optional[str]


class RunBackupRequest(BaseModel):
    source_server_id: int
    skip_duplicates: bool = False


class BackupBatchOut(BaseModel):
    id: int
    batch_uuid: str
    source_server_id: int
    status: str
    total_discovered: int
    verified_count: int
    failed_count: int
    encrypted_count: int
    stored_count: int
    total_encrypted_bytes: int
    started_at: datetime
    completed_at: Optional[datetime]
    error_summary: Optional[str]


class BackupFileOut(BaseModel):
    id: int
    file_uuid: str
    batch_id: int
    source_server_id: int
    original_name: str
    relative_path: str
    file_extension: str
    mime_type: str
    original_size: int
    sha256_hash: Optional[str]
    status: str
    is_duplicate: bool
    failure_reason: Optional[str]
    discovered_at: datetime
    verified_at: Optional[datetime]
    encrypted_at: Optional[datetime]
    stored_at: Optional[datetime]


class InitiateRecoveryRequest(BaseModel):
    emergency_reason: str = Field(..., min_length=10, max_length=1000)
    file_ids: list[int] = Field(..., min_length=1)
    destination_dir: str = Field(..., min_length=1, max_length=512)
    confirmation_phrase: str = Field(..., min_length=5, max_length=64)
    stage2_passphrase: str = Field(..., min_length=1, max_length=256)
    stage1_passphrase: str = Field(..., min_length=1, max_length=256)


class RecoveryFileOut(BaseModel):
    id: int
    backup_file_id: int
    status: str
    stage1_decrypt_ok: bool
    stage2_decrypt_ok: bool
    hash_verified_ok: bool
    size_verified_ok: bool
    restored_path: Optional[str]
    restored_sha256: Optional[str]
    error_message: Optional[str]
    recovered_at: Optional[datetime]


class RecoveryRequestOut(BaseModel):
    id: int
    request_uuid: str
    requested_by: int
    emergency_reason: str
    destination_dir: str
    status: str
    total_files: int
    succeeded_files: int
    failed_files: int
    created_at: datetime
    completed_at: Optional[datetime]


class AuditLogOut(BaseModel):
    id: int
    program: str
    actor_username: str
    action: str
    resource_type: str
    resource_id: str
    status: str
    ip_address: str
    details_json: str
    prev_hash: str
    entry_hash: str
    created_at: datetime
