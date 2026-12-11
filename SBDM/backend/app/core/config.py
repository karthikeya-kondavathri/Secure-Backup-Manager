"""Core configuration for SBEM (Program 1 & Program 2)."""

from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables / .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "Enterprise Secure Backup & Emergency Recovery System"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: str = "development"

    # Database (MySQL / MariaDB)
    DB_HOST: str = "127.0.0.1"
    DB_PORT: int = 3307
    DB_USER: str = "root"
    DB_PASSWORD: str = ""
    DB_NAME: str = "secure_backup_manager"
    DB_POOL_SIZE: int = 10
    DB_MAX_OVERFLOW: int = 20

    # Program 1: Ingestion
    INGESTION_HOST: str = "127.0.0.1"
    INGESTION_PORT: int = 8001
    INGESTION_CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"
    INGESTION_NO_LOGIN: bool = True
    INGESTION_AUTO_ENABLED: bool = True
    INGESTION_AUTO_INTERVAL_SECONDS: int = 30

    # Program 2: Recovery
    RECOVERY_HOST: str = "127.0.0.1"
    RECOVERY_PORT: int = 8002
    RECOVERY_CORS_ORIGINS: str = "http://localhost:5174,http://127.0.0.1:5174"

    # Security & Auth
    JWT_SECRET_KEY: str = Field(default_factory=lambda: secrets.token_hex(32))
    CREDENTIAL_ENCRYPTION_KEY: str = ""
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    MAX_LOGIN_ATTEMPTS: int = 5
    LOCKOUT_MINUTES: int = 15

    # Keys
    KEYS_DIR: Path = Path("./keys")
    STAGE1_PUBLIC_KEY_PATH: Path = Path("./keys/stage1_public.pem")
    STAGE2_PUBLIC_KEY_PATH: Path = Path("./keys/stage2_public.pem")
    STAGE1_PRIVATE_KEY_PATH: Path = Path("./keys/stage1_private.enc.pem")
    STAGE2_PRIVATE_KEY_PATH: Path = Path("./keys/stage2_private.enc.pem")

    # Storage & Streaming
    DB_INLINE_BLOB_MAX_BYTES: int = 16 * 1024 * 1024  # 16 MiB
    ENCRYPTED_OBJECT_STORE_DIR: Path = Path("./encrypted_objects")
    CHUNK_SIZE_BYTES: int = 1024 * 1024  # 1 MiB
    TEMP_DIR: Path = Path("./temp_work")
    DEFAULT_RECOVERY_DIR: Path = Path("./recovered_files")
    SBEM_BACKUPS_DIR: Path = Path("../SBEM/secure_storage/backups")

    @property
    def database_url(self) -> str:
        from urllib.parse import quote_plus

        user = quote_plus(self.DB_USER)
        password = quote_plus(self.DB_PASSWORD)
        return (
            f"mysql+pymysql://{user}:{password}@{self.DB_HOST}:{self.DB_PORT}"
            f"/{self.DB_NAME}?charset=utf8mb4"
        )

    @property
    def database_server_url(self) -> str:
        from urllib.parse import quote_plus

        user = quote_plus(self.DB_USER)
        password = quote_plus(self.DB_PASSWORD)
        return f"mysql+pymysql://{user}:{password}@{self.DB_HOST}:{self.DB_PORT}/?charset=utf8mb4"

    def parse_cors(self, origins: str) -> List[str]:
        return [o.strip() for o in origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
