"""Server connectors for Local, SFTP, SMB, and HTTPS endpoints.

Supports connection testing, recursive file discovery, and streaming download
without loading entire files into RAM, with strict path-traversal protection.
"""

from __future__ import annotations

import os
import posixpath
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import urljoin, urlparse

import httpx
import paramiko


@dataclass
class DiscoveredFile:
    original_name: str
    relative_path: str
    remote_locator: str
    size_bytes: int


def sanitize_relative_path(rel_path: str) -> str:
    """Normalize relative path and block any path traversal (`..`, drive letters, leading slashes)."""
    cleaned = rel_path.replace("\\", "/").lstrip("/")
    parts = [p for p in posixpath.normpath(cleaned).split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts) or not parts:
        raise ValueError(f"Unsafe relative path rejected: {rel_path!r}")
    if ":" in parts[0]:
        raise ValueError(f"Drive-prefixed path rejected: {rel_path!r}")
    return "/".join(parts)


class BaseConnector:
    def test_connection(self) -> tuple[bool, str]:
        raise NotImplementedError

    def discover_files(self) -> list[DiscoveredFile]:
        raise NotImplementedError

    def stream_to_file(
        self,
        remote_locator: str,
        dest_path: Path,
        chunk_size: int = 1024 * 1024,
        progress_cb: Optional[Callable[[int], None]] = None,
    ) -> int:
        raise NotImplementedError


class LocalConnector(BaseConnector):
    def __init__(self, base_path: str) -> None:
        self.base_dir = Path(base_path).resolve()

    def test_connection(self) -> tuple[bool, str]:
        if not self.base_dir.exists():
            return False, f"Directory does not exist: {self.base_dir}"
        if not self.base_dir.is_dir():
            return False, f"Path is not a directory: {self.base_dir}"
        if not os.access(self.base_dir, os.R_OK):
            return False, f"Directory is not readable: {self.base_dir}"
        return True, f"Local directory accessible ({self.base_dir})"

    def discover_files(self) -> list[DiscoveredFile]:
        ok, msg = self.test_connection()
        if not ok:
            raise ConnectionError(msg)
        results: list[DiscoveredFile] = []
        for root, _, files in os.walk(self.base_dir):
            root_path = Path(root).resolve()
            # Ensure symlink traversal does not escape base_dir
            if not str(root_path).startswith(str(self.base_dir)):
                continue
            for name in sorted(files):
                full_path = (root_path / name).resolve()
                if not str(full_path).startswith(str(self.base_dir)):
                    continue
                if full_path.is_file():
                    rel = sanitize_relative_path(str(full_path.relative_to(self.base_dir)))
                    results.append(
                        DiscoveredFile(
                            original_name=name,
                            relative_path=rel,
                            remote_locator=str(full_path),
                            size_bytes=full_path.stat().st_size,
                        )
                    )
        return sorted(results, key=lambda item: item.relative_path)

    def stream_to_file(
        self,
        remote_locator: str,
        dest_path: Path,
        chunk_size: int = 1024 * 1024,
        progress_cb: Optional[Callable[[int], None]] = None,
    ) -> int:
        src = Path(remote_locator).resolve()
        if not str(src).startswith(str(self.base_dir)):
            raise PermissionError("Path traversal attempt outside base directory.")
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        total = 0
        with src.open("rb") as fin, dest_path.open("wb") as fout:
            while True:
                chunk = fin.read(chunk_size)
                if not chunk:
                    break
                fout.write(chunk)
                total += len(chunk)
                if progress_cb:
                    progress_cb(total)
        return total


class SFTPConnector(BaseConnector):
    def __init__(
        self,
        host: str,
        port: int = 22,
        username: str = "",
        password: Optional[str] = None,
        ssh_private_key_pem: Optional[str] = None,
        base_path: str = "/",
    ) -> None:
        self.host = host
        self.port = port or 22
        self.username = username
        self.password = password
        self.ssh_private_key_pem = ssh_private_key_pem
        self.base_path = base_path or "/"

    def _connect(self) -> tuple[paramiko.SSHClient, paramiko.SFTPClient]:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        pkey = None
        if self.ssh_private_key_pem:
            import io

            pkey = paramiko.RSAKey.from_private_key(io.StringIO(self.ssh_private_key_pem))
        client.connect(
            hostname=self.host,
            port=self.port,
            username=self.username,
            password=self.password,
            pkey=pkey,
            timeout=15,
            allow_agent=False,
            look_for_keys=False,
        )
        return client, client.open_sftp()

    def test_connection(self) -> tuple[bool, str]:
        client = None
        try:
            client, sftp = self._connect()
            sftp.stat(self.base_path)
            sftp.close()
            return True, f"SFTP connected to {self.host}:{self.port}"
        except Exception as exc:
            return False, f"SFTP connection failed: {exc}"
        finally:
            if client:
                client.close()

    def discover_files(self) -> list[DiscoveredFile]:
        import stat

        client, sftp = self._connect()
        results: list[DiscoveredFile] = []
        try:
            def _walk(remote_dir: str, rel_prefix: str) -> None:
                for attr in sftp.listdir_attr(remote_dir):
                    rpath = posixpath.join(remote_dir, attr.filename)
                    rel = posixpath.join(rel_prefix, attr.filename) if rel_prefix else attr.filename
                    if stat.S_ISDIR(attr.st_mode or 0):
                        _walk(rpath, rel)
                    elif stat.S_ISREG(attr.st_mode or 0):
                        results.append(
                            DiscoveredFile(
                                original_name=attr.filename,
                                relative_path=sanitize_relative_path(rel),
                                remote_locator=rpath,
                                size_bytes=int(attr.st_size or 0),
                            )
                        )

            _walk(self.base_path, "")
            return sorted(results, key=lambda item: item.relative_path)
        finally:
            sftp.close()
            client.close()

    def stream_to_file(
        self,
        remote_locator: str,
        dest_path: Path,
        chunk_size: int = 1024 * 1024,
        progress_cb: Optional[Callable[[int], None]] = None,
    ) -> int:
        client, sftp = self._connect()
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        total = 0
        try:
            with sftp.open(remote_locator, "rb") as fin, dest_path.open("wb") as fout:
                while True:
                    chunk = fin.read(chunk_size)
                    if not chunk:
                        break
                    fout.write(chunk)
                    total += len(chunk)
                    if progress_cb:
                        progress_cb(total)
            return total
        finally:
            sftp.close()
            client.close()


class SMBConnector(BaseConnector):
    def __init__(
        self,
        host: str,
        port: int = 445,
        username: str = "",
        password: str = "",
        base_path: str = "",
    ) -> None:
        self.host = host
        self.port = port or 445
        self.username = username
        self.password = password
        self.base_path = base_path.strip("\\/")

    def _unc_root(self) -> str:
        return f"\\\\{self.host}\\{self.base_path}".replace("/", "\\")

    def test_connection(self) -> tuple[bool, str]:
        try:
            import smbclient

            smbclient.register_session(
                self.host, username=self.username, password=self.password, port=self.port
            )
            smbclient.listdir(self._unc_root())
            return True, f"SMB share accessible: {self._unc_root()}"
        except Exception as exc:
            return False, f"SMB connection failed: {exc}"

    def discover_files(self) -> list[DiscoveredFile]:
        import smbclient

        smbclient.register_session(
            self.host, username=self.username, password=self.password, port=self.port
        )
        root_unc = self._unc_root()
        results: list[DiscoveredFile] = []
        for dirpath, _, filenames in smbclient.walk(root_unc):
            rel_dir = dirpath[len(root_unc) :].strip("\\/")
            for fname in sorted(filenames):
                full_unc = f"{dirpath}\\{fname}"
                rel = f"{rel_dir}/{fname}" if rel_dir else fname
                st = smbclient.stat(full_unc)
                results.append(
                    DiscoveredFile(
                        original_name=fname,
                        relative_path=sanitize_relative_path(rel),
                        remote_locator=full_unc,
                        size_bytes=int(st.st_size),
                    )
                )
        return sorted(results, key=lambda item: item.relative_path)

    def stream_to_file(
        self,
        remote_locator: str,
        dest_path: Path,
        chunk_size: int = 1024 * 1024,
        progress_cb: Optional[Callable[[int], None]] = None,
    ) -> int:
        import smbclient

        smbclient.register_session(
            self.host, username=self.username, password=self.password, port=self.port
        )
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        total = 0
        with smbclient.open_file(remote_locator, mode="rb") as fin, dest_path.open("wb") as fout:
            while True:
                chunk = fin.read(chunk_size)
                if not chunk:
                    break
                fout.write(chunk)
                total += len(chunk)
                if progress_cb:
                    progress_cb(total)
        return total


class HTTPSConnector(BaseConnector):
    """Connects to an HTTPS file index/manifest endpoint (JSON list or direct file URLs)."""

    def __init__(
        self,
        host: str,
        port: Optional[int] = 443,
        username: Optional[str] = None,
        password: Optional[str] = None,
        base_path: str = "/",
        verify_tls: bool = True,
    ) -> None:
        scheme = "https"
        if host.startswith("http://") or host.startswith("https://"):
            parsed = urlparse(host)
            scheme = parsed.scheme
            netloc = parsed.netloc
        else:
            netloc = f"{host}:{port}" if port and port not in (80, 443) else host
        self.base_url = f"{scheme}://{netloc}/{base_path.lstrip('/')}"
        self.auth = (username, password) if username and password else None
        self.verify_tls = verify_tls

    def test_connection(self) -> tuple[bool, str]:
        try:
            with httpx.Client(verify=self.verify_tls, timeout=10.0, auth=self.auth) as client:
                resp = client.get(self.base_url)
                if resp.status_code < 400:
                    return True, f"HTTPS endpoint reachable ({resp.status_code})"
                return False, f"HTTPS returned status {resp.status_code}"
        except Exception as exc:
            return False, f"HTTPS connection failed: {exc}"

    def discover_files(self) -> list[DiscoveredFile]:
        with httpx.Client(verify=self.verify_tls, timeout=15.0, auth=self.auth) as client:
            resp = client.get(self.base_url)
            resp.raise_for_status()
            data = resp.json()
            items = data.get("files", data) if isinstance(data, dict) else data
            results: list[DiscoveredFile] = []
            for item in items:
                if isinstance(item, str):
                    rel = sanitize_relative_path(item)
                    results.append(
                        DiscoveredFile(
                            original_name=posixpath.basename(rel),
                            relative_path=rel,
                            remote_locator=urljoin(self.base_url.rstrip("/") + "/", rel),
                            size_bytes=0,
                        )
                    )
                elif isinstance(item, dict):
                    rel = sanitize_relative_path(item.get("path") or item["name"])
                    results.append(
                        DiscoveredFile(
                            original_name=item.get("name") or posixpath.basename(rel),
                            relative_path=rel,
                            remote_locator=item.get("url")
                            or urljoin(self.base_url.rstrip("/") + "/", rel),
                            size_bytes=int(item.get("size", 0)),
                        )
                    )
            return sorted(results, key=lambda item: item.relative_path)

    def stream_to_file(
        self,
        remote_locator: str,
        dest_path: Path,
        chunk_size: int = 1024 * 1024,
        progress_cb: Optional[Callable[[int], None]] = None,
    ) -> int:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        total = 0
        with httpx.Client(verify=self.verify_tls, timeout=60.0, auth=self.auth) as client:
            with client.stream("GET", remote_locator) as resp:
                resp.raise_for_status()
                with dest_path.open("wb") as fout:
                    for chunk in resp.iter_bytes(chunk_size=chunk_size):
                        fout.write(chunk)
                        total += len(chunk)
                        if progress_cb:
                            progress_cb(total)
        return total


def build_connector(
    *,
    protocol: str,
    host: str,
    port: Optional[int],
    username: Optional[str],
    password: Optional[str],
    base_path: str,
    verify_tls: bool = True,
) -> BaseConnector:
    proto = protocol.lower().strip()
    if proto == "local":
        return LocalConnector(base_path=base_path)
    if proto == "sftp":
        return SFTPConnector(
            host=host,
            port=port or 22,
            username=username or "",
            password=password,
            base_path=base_path,
        )
    if proto == "smb":
        return SMBConnector(
            host=host,
            port=port or 445,
            username=username or "",
            password=password or "",
            base_path=base_path,
        )
    if proto == "https":
        return HTTPSConnector(
            host=host,
            port=port,
            username=username,
            password=password,
            base_path=base_path,
            verify_tls=verify_tls,
        )
    raise ValueError(f"Unsupported protocol: {protocol}")
