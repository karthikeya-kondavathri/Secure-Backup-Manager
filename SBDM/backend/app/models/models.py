"""Normalized 15-table SQLAlchemy ORM schema for SBEM."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.mysql import LONGBLOB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.database.base import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


# Use LONGBLOB on MySQL, generic LargeBinary on SQLite for unit tests
LongBlobType = LargeBinary().with_variant(LONGBLOB, "mysql")


class Role(Base):
    __tablename__ = "roles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    description: Mapped[Optional[str]] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)

    permissions: Mapped[list["Permission"]] = relationship(
        back_populates="role", cascade="all, delete-orphan"
    )
    users: Mapped[list["User"]] = relationship(back_populates="role")


class Permission(Base):
    __tablename__ = "permissions"
    __table_args__ = (UniqueConstraint("role_id", "code", name="uq_role_permission_code"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id", ondelete="CASCADE"), nullable=False)
    code: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    description: Mapped[Optional[str]] = mapped_column(String(255))

    role: Mapped["Role"] = relationship(back_populates="permissions")


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(128), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id"), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=utcnow, onupdate=utcnow, nullable=False
    )
    deleted_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    role: Mapped["Role"] = relationship(back_populates="users")


class SourceServer(Base):
    __tablename__ = "source_servers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False)  # sftp, smb, https, local
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    username: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    encrypted_credentials: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    base_path: Mapped[str] = mapped_column(String(512), nullable=False)
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="CONFIGURED", nullable=False)
    last_tested_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_error: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    created_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=utcnow, onupdate=utcnow, nullable=False
    )
    deleted_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)


class BackupBatch(Base):
    __tablename__ = "backup_batches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    batch_uuid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    source_server_id: Mapped[int] = mapped_column(
        ForeignKey("source_servers.id"), nullable=False, index=True
    )
    triggered_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="RUNNING", nullable=False, index=True)
    total_discovered: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    verified_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    encrypted_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    stored_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_encrypted_bytes: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    error_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    source_server: Mapped["SourceServer"] = relationship()
    files: Mapped[list["BackupFile"]] = relationship(back_populates="batch")


class BackupFile(Base):
    __tablename__ = "backup_files"
    __table_args__ = (
        Index("ix_backup_files_sha256_status", "sha256_hash", "status"),
        Index("ix_backup_files_batch_status", "batch_id", "status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    file_uuid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    batch_id: Mapped[int] = mapped_column(ForeignKey("backup_batches.id"), nullable=False)
    source_server_id: Mapped[int] = mapped_column(ForeignKey("source_servers.id"), nullable=False)
    original_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    relative_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    file_extension: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    mime_type: Mapped[str] = mapped_column(
        String(128), default="application/octet-stream", nullable=False
    )
    original_size: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    sha256_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(32), default="DISCOVERED", nullable=False, index=True)
    is_duplicate: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    duplicate_of_file_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("backup_files.id"), nullable=True
    )
    failure_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    discovered_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    encrypted_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    stored_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    deleted_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    batch: Mapped["BackupBatch"] = relationship(back_populates="files")
    verification_log: Mapped[Optional["FileVerificationLog"]] = relationship(
        back_populates="backup_file", uselist=False
    )
    encryption_record: Mapped[Optional["EncryptionRecord"]] = relationship(
        back_populates="backup_file", uselist=False
    )
    encrypted_package: Mapped[Optional["EncryptedPackage"]] = relationship(
        back_populates="backup_file", uselist=False
    )


class FileVerificationLog(Base):
    __tablename__ = "file_verification_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    backup_file_id: Mapped[int] = mapped_column(
        ForeignKey("backup_files.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    exists_ok: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    readable_ok: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    size_ok: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    format_ok: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    integrity_ok: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    permissions_ok: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    detected_mime: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    computed_sha256: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    duplicate_detected: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    passed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    verified_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)

    backup_file: Mapped["BackupFile"] = relationship(back_populates="verification_log")


class EncryptionKey(Base):
    """Stores ONLY public keys, key IDs, fingerprints, and lifecycle state.
    Private keys are NEVER stored in the database.
    """

    __tablename__ = "encryption_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    key_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    layer: Mapped[str] = mapped_column(String(16), nullable=False, index=True)  # STAGE_1, STAGE_2
    algorithm: Mapped[str] = mapped_column(
        String(64), default="RSA-4096-OAEP-SHA256", nullable=False
    )
    public_key_pem: Mapped[str] = mapped_column(Text, nullable=False)
    fingerprint_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), default="ACTIVE", nullable=False, index=True
    )  # ACTIVE, ROTATED, REVOKED
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    rotated_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)


class EncryptionRecord(Base):
    __tablename__ = "encryption_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    backup_file_id: Mapped[int] = mapped_column(
        ForeignKey("backup_files.id", ondelete="CASCADE"), unique=True, nullable=False
    )

    # Stage 1 details
    stage1_key_id: Mapped[str] = mapped_column(String(64), nullable=False)
    stage1_algorithm: Mapped[str] = mapped_column(
        String(64), default="AES-256-GCM+RSA-4096-OAEP", nullable=False
    )
    stage1_nonce_b64: Mapped[str] = mapped_column(String(64), nullable=False)
    stage1_wrapped_dek_b64: Mapped[str] = mapped_column(Text, nullable=False)
    stage1_tag_b64: Mapped[str] = mapped_column(String(64), nullable=False)
    stage1_chunk_size: Mapped[int] = mapped_column(Integer, nullable=False)
    stage1_chunk_count: Mapped[int] = mapped_column(Integer, nullable=False)
    stage1_encrypted_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)

    # Stage 2 details
    stage2_key_id: Mapped[str] = mapped_column(String(64), nullable=False)
    stage2_algorithm: Mapped[str] = mapped_column(
        String(64), default="AES-256-GCM+RSA-4096-OAEP", nullable=False
    )
    stage2_nonce_b64: Mapped[str] = mapped_column(String(64), nullable=False)
    stage2_wrapped_dek_b64: Mapped[str] = mapped_column(Text, nullable=False)
    stage2_tag_b64: Mapped[str] = mapped_column(String(64), nullable=False)
    stage2_chunk_size: Mapped[int] = mapped_column(Integer, nullable=False)
    stage2_chunk_count: Mapped[int] = mapped_column(Integer, nullable=False)
    stage2_encrypted_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)

    metadata_schema_version: Mapped[str] = mapped_column(String(16), default="1.0", nullable=False)
    verified_metadata_sha256: Mapped[str] = mapped_column(String(64), nullable=False)

    backup_file: Mapped["BackupFile"] = relationship(back_populates="encryption_record")


class EncryptedPackage(Base):
    __tablename__ = "encrypted_packages"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    package_uuid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    backup_file_id: Mapped[int] = mapped_column(
        ForeignKey("backup_files.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    encryption_record_id: Mapped[int] = mapped_column(
        ForeignKey("encryption_records.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    storage_backend: Mapped[str] = mapped_column(
        String(32), default="MYSQL_LONGBLOB", nullable=False
    )  # MYSQL_LONGBLOB or OBJECT_STORE
    package_blob: Mapped[Optional[bytes]] = mapped_column(LongBlobType, nullable=True)
    object_path: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    package_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    package_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    is_immutable: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)

    backup_file: Mapped["BackupFile"] = relationship(back_populates="encrypted_package")


class RecoveryRequest(Base):
    __tablename__ = "recovery_requests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_uuid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    requested_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    emergency_reason: Mapped[str] = mapped_column(Text, nullable=False)
    destination_dir: Mapped[str] = mapped_column(String(512), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False, index=True)
    total_files: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    succeeded_files: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed_files: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    confirmation_token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    user: Mapped["User"] = relationship()
    files: Mapped[list["RecoveryFile"]] = relationship(back_populates="recovery_request")


class RecoveryFile(Base):
    __tablename__ = "recovery_files"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    recovery_request_id: Mapped[int] = mapped_column(
        ForeignKey("recovery_requests.id", ondelete="CASCADE"), nullable=False, index=True
    )
    backup_file_id: Mapped[int] = mapped_column(ForeignKey("backup_files.id"), nullable=False)
    encrypted_package_id: Mapped[int] = mapped_column(
        ForeignKey("encrypted_packages.id"), nullable=False
    )
    status: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False)
    stage1_decrypt_ok: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    stage2_decrypt_ok: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    hash_verified_ok: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    size_verified_ok: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    restored_path: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    restored_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    recovered_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    recovery_request: Mapped["RecoveryRequest"] = relationship(back_populates="files")
    backup_file: Mapped["BackupFile"] = relationship()


class RecoveryLog(Base):
    __tablename__ = "recovery_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    recovery_request_id: Mapped[int] = mapped_column(
        ForeignKey("recovery_requests.id", ondelete="CASCADE"), nullable=False, index=True
    )
    recovery_file_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("recovery_files.id", ondelete="SET NULL"), nullable=True
    )
    actor_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    message: Mapped[str] = mapped_column(String(512), nullable=False)
    details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class AuditLog(Base):
    """Tamper-evident hash-chained audit trail."""

    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_logs_program_created", "program", "created_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    program: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    actor_user_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    actor_username: Mapped[str] = mapped_column(String(64), default="system", nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), default="127.0.0.1", nullable=False)
    details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class ApplicationSetting(Base):
    __tablename__ = "application_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    setting_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    setting_value: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    updated_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=utcnow, onupdate=utcnow, nullable=False
    )
