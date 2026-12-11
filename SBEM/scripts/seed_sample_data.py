"""Create realistic yearly folder-wise sample source files and authorized manifest."""
from __future__ import annotations

import hashlib
import io
import json
import shutil
import zipfile
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_SOURCE = PROJECT_ROOT / "sample_data" / "source_server"
MANIFEST_PATH = PROJECT_ROOT / "config" / "authorized_manifest.json"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def create_minimal_pdf(text: str) -> bytes:
    body = (
        f"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        f"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
        f"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n"
        f"% {text}\n%%EOF\n"
    )
    return body.encode("utf-8")


def create_minimal_zip_office(content_name: str, payload: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types></Types>")
        zf.writestr(content_name, payload)
    return buf.getvalue()


def create_minimal_jpeg() -> bytes:
    return b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"


def main() -> None:
    if SAMPLE_SOURCE.exists():
        shutil.rmtree(SAMPLE_SOURCE, ignore_errors=True)
    SAMPLE_SOURCE.mkdir(parents=True, exist_ok=True)

    files_to_create = {
        "2024/Reports/annual_audit_2024.pdf": create_minimal_pdf("SBEM Annual Audit 2024"),
        "2024/Database/ledger_2024.csv": b"id,year,amount\n1,2024,12000.00\n",
        "2025/Reports/q4_financial_2025.pdf": create_minimal_pdf("SBEM Q4 Financial Report 2025"),
        "2025/Documents/incident_plan_2025.docx": create_minimal_zip_office("word/document.xml", "<w:document>IR 2025</w:document>"),
        "2026/Reports/compliance_audit_2026.pdf": create_minimal_pdf("SBEM Compliance Audit 2026"),
        "2026/Documents/network_topology_2026.jpg": create_minimal_jpeg(),
        "2026/Database/customer_ledger_2026.xlsx": create_minimal_zip_office("xl/workbook.xml", "<workbook>2026</workbook>"),
    }

    manifest_entries = {}
    for rel_path, content in files_to_create.items():
        full_path = SAMPLE_SOURCE / rel_path
        full_path.parent.mkdir(parents=True, exist_ok=True)
        full_path.write_bytes(content)
        manifest_entries[rel_path] = {
            "sha256": sha256_bytes(content),
            "size": len(content),
            "approved_by": "admin",
            "approved_at": datetime.now(timezone.utc).isoformat(),
        }

    # Excluded temp folder inside a year
    temp_dir = SAMPLE_SOURCE / "2026" / "Temp"
    temp_dir.mkdir(parents=True, exist_ok=True)
    (temp_dir / "scratch.tmp").write_bytes(b"temporary cache data")

    MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST_PATH.write_text(
        json.dumps(
            {
                "manifest_version": "1.0.0",
                "source_server_id": "PRODUCTION-DC",
                "updated_at": datetime.now(timezone.utc).isoformat(),
                "files": manifest_entries,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"[SAMPLE] Created {len(files_to_create)} yearly sample files (2024/2025/2026) and manifest at {MANIFEST_PATH}")


if __name__ == "__main__":
    main()
