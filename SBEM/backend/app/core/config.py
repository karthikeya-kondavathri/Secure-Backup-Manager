"""Core configuration loader for SBEM."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import List, Optional

from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_FILESAVE_PATH = PROJECT_ROOT / "config" / "filesave.json"


class SFTPConfig(BaseModel):
    enabled: bool = False
    host: str = "127.0.0.1"
    port: int = 22
    username: str = "sbem_sftp"
    auth_method: str = "key"  # "key" or "password"
    password: str = ""
    private_key_path: str = ""
    remote_path: str = "/sbem_backups"
    delete_local_after_verified_upload: bool = False


class MalwareScannerConfig(BaseModel):
    provider: str = "auto"  # "auto", "defender", "clamav", "heuristic"
    defender_path: str = "C:/Program Files/Windows Defender/MpCmdRun.exe"
    clamscan_path: str = "clamscan"
    strict_mode: bool = False
    enable_eicar_and_heuristic_check: bool = True
    timeout_seconds: int = 60


class RetentionConfig(BaseModel):
    keep_versions: int = 10
    immutable_policy: bool = True


class SchedulerConfig(BaseModel):
    enabled: bool = False
    frequency: str = "daily"  # manual, daily, weekly, monthly
    time_utc: str = "02:00"
    max_retries: int = 2


class FileSaveConfig(BaseModel):
    source_server_id: str = "PRODUCTION-DC"
    source_path: str = str(PROJECT_ROOT / "sample_data" / "source_server")
    yearly_folder_mode: bool = True
    include_years: List[str] = Field(default_factory=list)
    include_directories: List[str] = Field(default_factory=list)
    exclude_directories: List[str] = Field(default_factory=lambda: ["Temp", "Cache", ".git"])
    include_extensions: List[str] = Field(
        default_factory=lambda: [".pdf", ".docx", ".xlsx", ".jpg", ".png", ".txt", ".csv", ".json", ".zip"]
    )
    exclude_extensions: List[str] = Field(
        default_factory=lambda: [".exe", ".dll", ".bat", ".ps1", ".vbs", ".tmp"]
    )
    recursive: bool = True
    max_file_size_mb: int = 500
    stop_on_corrupted_file: bool = True
    backup_destination: str = str(PROJECT_ROOT / "secure_storage")
    sftp_destination: SFTPConfig = Field(default_factory=SFTPConfig)
    client_public_key_path: str = str(PROJECT_ROOT / "keys" / "public" / "client_public.pem")
    abm_public_key_path: str = str(PROJECT_ROOT / "keys" / "public" / "abm_public.pem")
    authorized_manifest_path: str = str(PROJECT_ROOT / "config" / "authorized_manifest.json")
    malware_scanner: MalwareScannerConfig = Field(default_factory=MalwareScannerConfig)
    retention: RetentionConfig = Field(default_factory=RetentionConfig)
    scheduler: SchedulerConfig = Field(default_factory=SchedulerConfig)


class AppSettings(BaseSettings):
    app_name: str = "SBEM - Secure Backup Encryption Manager"
    app_version: str = "1.0.0"
    filesave_config_path: str = str(DEFAULT_FILESAVE_PATH)


settings = AppSettings()


def load_filesave_config(path: Optional[Path] = None) -> FileSaveConfig:
    cfg_path = Path(path or settings.filesave_config_path)
    if not cfg_path.exists():
        cfg = FileSaveConfig()
        save_filesave_config(cfg, cfg_path)
        return cfg
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    return FileSaveConfig(**data)


def save_filesave_config(config: FileSaveConfig, path: Optional[Path] = None) -> Path:
    cfg_path = Path(path or settings.filesave_config_path)
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = cfg_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(config.model_dump(), indent=2), encoding="utf-8")
    os.replace(tmp_path, cfg_path)
    return cfg_path
