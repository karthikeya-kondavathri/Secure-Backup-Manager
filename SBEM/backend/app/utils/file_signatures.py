"""Actual file signature (magic bytes) inspection — never trust extension alone."""
from __future__ import annotations

import zipfile
from dataclasses import dataclass
from pathlib import Path


@dataclass
class SignatureResult:
    detected_type: str
    matches_extension: bool
    is_executable_or_script: bool
    reason: str = ""


# Magic byte prefixes
_MAGIC_SIGNATURES = [
    (b"%PDF-", "pdf"),
    (b"\xff\xd8\xff", "jpg"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"PK\x03\x04", "zip_container"),
    (b"PK\x05\x06", "zip_container"),
    (b"MZ", "pe_executable"),
    (b"\x7fELF", "elf_executable"),
    (b"#!", "shell_script"),
]

_EXTENSION_TO_EXPECTED_TYPES = {
    ".pdf": {"pdf"},
    ".jpg": {"jpg"},
    ".jpeg": {"jpg"},
    ".png": {"png"},
    ".zip": {"zip_container"},
    ".docx": {"zip_container"},
    ".xlsx": {"zip_container"},
    ".pptx": {"zip_container"},
    ".txt": {"text"},
    ".csv": {"text"},
    ".json": {"text"},
    ".log": {"text"},
}


def _is_mostly_text(sample: bytes) -> bool:
    if not sample:
        return True
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def inspect_file_signature(file_path: Path, extension: str) -> SignatureResult:
    """Inspect file header bytes and structure to determine true file type."""
    ext = extension.lower()
    with file_path.open("rb") as f:
        header = f.read(4096)

    if len(header) == 0:
        return SignatureResult(
            detected_type="empty",
            matches_extension=False,
            is_executable_or_script=False,
            reason="Empty zero-byte file",
        )

    detected = None
    for magic, ftype in _MAGIC_SIGNATURES:
        if header.startswith(magic):
            detected = ftype
            break

    if detected in ("pe_executable", "elf_executable", "shell_script"):
        return SignatureResult(
            detected_type=detected,
            matches_extension=False,
            is_executable_or_script=True,
            reason=f"Executable/script signature detected ({detected}) disguised as {ext}",
        )

    if detected is None:
        if _is_mostly_text(header):
            detected = "text"
        else:
            detected = "binary_unknown"

    # Additional structural validation for PDF and ZIP/Office containers
    if detected == "pdf":
        # Check PDF has EOF marker or reasonable structure
        file_size = file_path.stat().st_size
        tail_read = min(1024, file_size)
        with file_path.open("rb") as f:
            f.seek(max(0, file_size - tail_read))
            tail = f.read(tail_read)
        if b"%%EOF" not in tail and b"endobj" not in header:
            return SignatureResult(
                detected_type="corrupted_pdf",
                matches_extension=False,
                is_executable_or_script=False,
                reason="PDF header present but missing PDF structural markers (%%EOF/endobj)",
            )

    if detected == "zip_container" and ext in (".zip", ".docx", ".xlsx", ".pptx"):
        if not zipfile.is_zipfile(file_path):
            return SignatureResult(
                detected_type="corrupted_zip",
                matches_extension=False,
                is_executable_or_script=False,
                reason="ZIP/Office magic bytes present but archive structure is corrupted",
            )
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                names = zf.namelist()
                if ext == ".docx" and not any(n.startswith("word/") or n == "[Content_Types].xml" for n in names):
                    return SignatureResult(
                        detected_type="mismatched_zip",
                        matches_extension=False,
                        is_executable_or_script=False,
                        reason="ZIP archive does not contain DOCX structure",
                    )
                if ext == ".xlsx" and not any(n.startswith("xl/") or n == "[Content_Types].xml" for n in names):
                    return SignatureResult(
                        detected_type="mismatched_zip",
                        matches_extension=False,
                        is_executable_or_script=False,
                        reason="ZIP archive does not contain XLSX structure",
                    )
        except Exception as exc:
            return SignatureResult(
                detected_type="corrupted_zip",
                matches_extension=False,
                is_executable_or_script=False,
                reason=f"Corrupted ZIP/Office container: {exc}",
            )

    expected = _EXTENSION_TO_EXPECTED_TYPES.get(ext)
    if expected is None:
        return SignatureResult(
            detected_type=detected,
            matches_extension=False,
            is_executable_or_script=False,
            reason=f"Unsupported or unmapped extension {ext}",
        )

    matches = detected in expected
    reason = "" if matches else f"Extension {ext} expects {sorted(expected)}, but signature is {detected}"
    return SignatureResult(
        detected_type=detected,
        matches_extension=matches,
        is_executable_or_script=False,
        reason=reason,
    )
