"""Generate or update config/authorized_manifest.json from the configured source_path."""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.core.config import load_filesave_config
from app.services.manifest.fim import AuthorizedManifestService
from app.services.scanner.discovery import FileDiscoveryEngine


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate Authorized File Manifest from source_path.")
    parser.add_argument("--config", default=None, help="Optional path to filesave.json")
    parser.add_argument("--approver", default="admin", help="Approver identity")
    args = parser.parse_args()

    cfg = load_filesave_config(Path(args.config) if args.config else None)
    report = FileDiscoveryEngine(cfg).discover()
    now_iso = datetime.now(timezone.utc).isoformat()

    manifest_files = {}
    for df in report.files:
        if not df.accessible or not df.sha256:
            continue
        manifest_files[df.relative_path] = {
            "sha256": df.sha256,
            "size": df.size_bytes,
            "approved_by": args.approver,
            "approved_at": now_iso,
        }

    svc = AuthorizedManifestService(cfg.authorized_manifest_path)
    out = svc.save(manifest_files, source_server_id=cfg.source_server_id)
    print(f"[MANIFEST] Saved {len(manifest_files)} authorized file(s) to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
