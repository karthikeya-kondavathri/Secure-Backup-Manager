"""Independent SFTP Backup Storage Client using Paramiko (Section 5)."""
from __future__ import annotations

import posixpath
from dataclasses import dataclass
from pathlib import Path

import paramiko

from app.core.config import SFTPConfig
from app.core.exceptions import SFTPError
from app.utils.hashing import sha256_file


@dataclass
class SFTPUploadResult:
    remote_path: str
    uploaded_size_bytes: int
    verified_sha256: str
    status: str


class SFTPStorageClient:
    """Uploads final encrypted backup packages to an independent SFTP server and verifies integrity."""

    def __init__(self, config: SFTPConfig):
        self.config = config

    def _connect(self) -> tuple[paramiko.Transport, paramiko.SFTPClient]:
        try:
            transport = paramiko.Transport((self.config.host, self.config.port))
            if self.config.auth_method == "key" and self.config.private_key_path:
                pkey = paramiko.RSAKey.from_private_key_file(self.config.private_key_path)
                transport.connect(username=self.config.username, pkey=pkey)
            else:
                transport.connect(username=self.config.username, password=self.config.password)
            sftp = paramiko.SFTPClient.from_transport(transport)
            if sftp is None:
                raise SFTPError("Failed to open SFTP subsystem")
            return transport, sftp
        except Exception as exc:
            raise SFTPError(f"SFTP connection failed ({self.config.host}:{self.config.port}): {exc}") from exc

    def _ensure_remote_dir(self, sftp: paramiko.SFTPClient, remote_dir: str) -> None:
        parts = [p for p in remote_dir.split("/") if p]
        current = "/" if remote_dir.startswith("/") else ""
        for part in parts:
            current = posixpath.join(current, part) if current else part
            try:
                sftp.stat(current)
            except FileNotFoundError:
                sftp.mkdir(current)

    def upload_and_verify(
        self,
        local_package_path: Path,
        backup_id: str,
    ) -> SFTPUploadResult:
        if not self.config.enabled:
            raise SFTPError("SFTP destination is disabled in configuration")
        if not local_package_path.exists():
            raise SFTPError(f"Local encrypted package not found: {local_package_path}")

        local_sha = sha256_file(local_package_path)
        local_size = local_package_path.stat().st_size

        remote_dir = posixpath.join(self.config.remote_path, backup_id)
        remote_file = posixpath.join(remote_dir, "sbem_backup.zip.enc")

        transport, sftp = self._connect()
        try:
            self._ensure_remote_dir(sftp, remote_dir)
            sftp.put(str(local_package_path), remote_file)

            remote_stat = sftp.stat(remote_file)
            if remote_stat.st_size != local_size:
                raise SFTPError(
                    f"Remote SFTP size mismatch: local={local_size}, remote={remote_stat.st_size}"
                )

            # Verify remote SHA-256 by streaming back from SFTP
            import hashlib
            h = hashlib.sha256()
            with sftp.open(remote_file, "rb") as rf:
                while True:
                    chunk = rf.read(1024 * 1024)
                    if not chunk:
                        break
                    h.update(chunk)
            remote_sha = h.hexdigest()
            if remote_sha != local_sha:
                raise SFTPError(f"Remote SFTP SHA-256 mismatch: local={local_sha}, remote={remote_sha}")

            return SFTPUploadResult(
                remote_path=remote_file,
                uploaded_size_bytes=local_size,
                verified_sha256=remote_sha,
                status="VERIFIED",
            )
        except SFTPError:
            raise
        except Exception as exc:
            raise SFTPError(f"SFTP upload/verification failed: {exc}") from exc
        finally:
            sftp.close()
            transport.close()
