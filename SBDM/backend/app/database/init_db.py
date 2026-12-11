"""Database creation, schema migration, and seed data initialization."""

from __future__ import annotations

from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from backend.app.core.config import get_settings
from backend.app.database.base import Base
from backend.app.database.session import get_engine, get_session_factory
from backend.app.models.models import ApplicationSetting, Permission, Role

DEFAULT_ROLES_PERMISSIONS: dict[str, tuple[str, list[tuple[str, str]]]] = {
    "admin": (
        "Full system administrator for ingestion, key lifecycle, and emergency recovery",
        [
            ("ingestion:manage_servers", "Configure and test source servers"),
            ("ingestion:run_backup", "Execute file discovery, verification, and backup"),
            ("ingestion:view", "View ingestion dashboards and backup history"),
            ("recovery:explore", "Browse encrypted file records"),
            ("recovery:initiate", "Initiate explicit emergency recovery"),
            ("keys:manage", "Generate, rotate, and revoke cryptographic keys"),
            ("audit:view", "View tamper-evident audit logs"),
            ("users:manage", "Manage users and roles"),
        ],
    ),
    "ingestion_operator": (
        "Authorized to manage source servers and run encrypted backups (cannot decrypt)",
        [
            ("ingestion:manage_servers", "Configure and test source servers"),
            ("ingestion:run_backup", "Execute file discovery, verification, and backup"),
            ("ingestion:view", "View ingestion dashboards and backup history"),
            ("audit:view", "View ingestion audit logs"),
        ],
    ),
    "recovery_officer": (
        "Authorized to inspect encrypted records and execute emergency recovery",
        [
            ("recovery:explore", "Browse encrypted file records"),
            ("recovery:initiate", "Initiate explicit emergency recovery"),
            ("audit:view", "View recovery audit logs"),
        ],
    ),
    "auditor": (
        "Read-only access to audit trails, verification reports, and history",
        [
            ("ingestion:view", "View backup history"),
            ("recovery:explore", "Browse encrypted file metadata"),
            ("audit:view", "View tamper-evident audit logs"),
        ],
    ),
}


def ensure_database_exists() -> None:
    """Create `secure_backup_manager` if it does not already exist (never drops/overwrites)."""
    settings = get_settings()
    server_engine = create_engine(settings.database_server_url, future=True)
    try:
        with server_engine.connect() as conn:
            conn.execute(
                text(
                    f"CREATE DATABASE IF NOT EXISTS `{settings.DB_NAME}` "
                    "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
                )
            )
            conn.commit()
    finally:
        server_engine.dispose()


def create_tables() -> None:
    """Create all ORM tables if they do not exist."""
    import backend.app.models.models  # noqa: F401

    engine = get_engine()
    Base.metadata.create_all(bind=engine)


def seed_roles_and_settings(db: Session) -> None:
    """Idempotently seed default roles, permissions, and application settings."""
    for role_name, (desc, perms) in DEFAULT_ROLES_PERMISSIONS.items():
        role = db.query(Role).filter(Role.name == role_name).first()
        if role is None:
            role = Role(name=role_name, description=desc)
            db.add(role)
            db.flush()

        existing_codes = {p.code for p in role.permissions}
        for code, p_desc in perms:
            if code not in existing_codes:
                db.add(Permission(role_id=role.id, code=code, description=p_desc))

    default_settings = {
        "auto_decryption_enabled": ("false", "Must always remain false for security compliance"),
        "immutable_backup_mode": ("true", "Encrypted database records cannot be modified on recovery"),
        "metadata_schema_version": ("1.0", "Active verified metadata JSON schema version"),
    }
    for key, (val, desc) in default_settings.items():
        if db.query(ApplicationSetting).filter(ApplicationSetting.setting_key == key).first() is None:
            db.add(ApplicationSetting(setting_key=key, setting_value=val, description=desc))

    db.commit()


def initialize_database(create_db: bool = True) -> None:
    if create_db:
        ensure_database_exists()
    create_tables()
    SessionLocal = get_session_factory()
    with SessionLocal() as db:
        seed_roles_and_settings(db)
