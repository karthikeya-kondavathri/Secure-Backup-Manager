"""PROGRAM 1: SBEM Backup & Encryption Manager (Standalone CLI)."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.core.config import load_filesave_config
from app.core.exceptions import SBEMError
from app.services.backup_orchestrator import BackupOrchestrator


def main() -> int:
    parser = argparse.ArgumentParser(description="SBEM Backup & Encryption Manager")
    parser.add_argument("--actor", default="backup_operator", help="Operator identity for workflow logs")
    parser.add_argument("--config", default=None, help="Optional path to filesave.json")
    args = parser.parse_args()

    cfg = load_filesave_config(Path(args.config) if args.config else None)
    print("=" * 70)
    print("SBEM - BACKUP & ENCRYPTION MANAGER")
    print("=" * 70)
    print(f"Source Server : {cfg.source_server_id} ({cfg.source_path})")
    print(f"Yearly Mode   : {cfg.yearly_folder_mode}")
    print(f"Secure Storage: {cfg.backup_destination}")
    print(f"Stop on Error : {cfg.stop_on_corrupted_file}")
    print("-" * 70)

    try:
        orchestrator = BackupOrchestrator(config=cfg)
        summary = orchestrator.run_backup(actor=args.actor, trigger_type="CLI")

        print(f"[SUCCESS] Status         : {summary.status}")
        print(f"          Discovered     : {summary.total_discovered}")
        print(f"          Verified       : {summary.verified_count}")
        print(f"          Rejected       : {summary.rejected_count}")
        if summary.year_packages:
            print("          Yearwise Encrypted Packages:")
            for yr, pkg in summary.year_packages.items():
                print(f"            - [{yr}] {pkg}")
        else:
            print(f"          Output Package : {summary.package_path}")
        print(f"          Workflow Logs  : {Path(cfg.backup_destination) / 'backup_logs'}")
        return 0
    except SBEMError as exc:
        print(f"[STOPPED] {exc}")
        print(f"          Check logs at  : {Path(cfg.backup_destination) / 'backup_logs'}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
