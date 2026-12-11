"""Domain-specific exceptions with structured error codes for SBEM."""
from __future__ import annotations


class SBEMError(Exception):
    """Base exception for all SBEM errors."""

    def __init__(self, code: str, message: str, details: str = ""):
        self.code = code
        self.message = message
        self.details = details
        super().__init__(f"[{code}] {message}" + (f" ({details})" if details else ""))


class SourceUnavailableError(SBEMError):
    def __init__(self, message: str, details: str = ""):
        super().__init__("ERR_SOURCE_UNAVAILABLE", message, details)


class PermissionDeniedError(SBEMError):
    def __init__(self, message: str, details: str = ""):
        super().__init__("ERR_PERMISSION_DENIED", message, details)


class FileCorruptedError(SBEMError):
    def __init__(self, message: str, details: str = ""):
        super().__init__("ERR_FILE_CORRUPTED", message, details)


class MalwareDetectedError(SBEMError):
    def __init__(self, message: str, details: str = ""):
        super().__init__("ERR_MALWARE_DETECTED", message, details)


class ManifestMismatchError(SBEMError):
    def __init__(self, message: str, details: str = ""):
        super().__init__("ERR_MANIFEST_MISMATCH", message, details)


class ZipPackagingError(SBEMError):
    def __init__(self, message: str, details: str = ""):
        super().__init__("ERR_ZIP_PACKAGING", message, details)


class MetadataGenerationError(SBEMError):
    def __init__(self, message: str, details: str = ""):
        super().__init__("ERR_METADATA_GENERATION", message, details)


class KeyErrorSBEM(SBEMError):
    def __init__(self, code: str, message: str, details: str = ""):
        super().__init__(code, message, details)


class EncryptionError(SBEMError):
    def __init__(self, message: str, details: str = ""):
        super().__init__("ERR_ENCRYPTION_FAILED", message, details)


class DecryptionError(SBEMError):
    def __init__(self, code: str, message: str, details: str = ""):
        super().__init__(code, message, details)


class StorageError(SBEMError):
    def __init__(self, message: str, details: str = ""):
        super().__init__("ERR_STORAGE_FAILED", message, details)


class SFTPError(SBEMError):
    def __init__(self, message: str, details: str = ""):
        super().__init__("ERR_SFTP_FAILED", message, details)


class BackupTamperedError(SBEMError):
    def __init__(self, message: str, details: str = ""):
        super().__init__("ERR_BACKUP_TAMPERED", message, details)


class RecoveryError(SBEMError):
    def __init__(self, code: str, message: str, details: str = ""):
        super().__init__(code, message, details)
