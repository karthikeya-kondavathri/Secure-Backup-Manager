"""Automated Backup Scheduler with job locking, retries, and cancellation."""
from __future__ import annotations

import threading
from datetime import timezone
from typing import Optional

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger

from app.core.config import load_filesave_config
from app.services.backup_orchestrator import BackupOrchestrator


class BackupSchedulerService:
    """Manages manual and scheduled backups with a mutex lock to prevent overlapping runs."""

    def __init__(self):
        self._scheduler = BackgroundScheduler(timezone="UTC")
        self._job_lock = threading.Lock()
        self._cancel_flag = threading.Event()
        self._is_running = False
        self._started = False

    @property
    def is_running(self) -> bool:
        return self._is_running

    def start(self) -> None:
        if not self._started:
            self._scheduler.start()
            self._started = True
            self.reload_schedule()

    def shutdown(self) -> None:
        if self._started:
            self._scheduler.shutdown(wait=False)
            self._started = False

    def request_cancel(self) -> bool:
        if not self._is_running:
            return False
        self._cancel_flag.set()
        return True

    def reload_schedule(self) -> None:
        if not self._started:
            return
        self._scheduler.remove_all_jobs()
        cfg = load_filesave_config()
        sched = cfg.scheduler
        if not sched.enabled or sched.frequency == "manual":
            return

        hour, minute = 2, 0
        try:
            parts = sched.time_utc.split(":")
            hour = int(parts[0])
            minute = int(parts[1])
        except Exception:
            pass

        if sched.frequency == "daily":
            trigger = CronTrigger(hour=hour, minute=minute, timezone="UTC")
        elif sched.frequency == "weekly":
            trigger = CronTrigger(day_of_week="sun", hour=hour, minute=minute, timezone="UTC")
        elif sched.frequency == "monthly":
            trigger = CronTrigger(day=1, hour=hour, minute=minute, timezone="UTC")
        else:
            return

        self._scheduler.add_job(
            self.run_scheduled_backup,
            trigger=trigger,
            id="sbem_automated_backup",
            replace_existing=True,
        )

    def run_scheduled_backup(self) -> None:
        cfg = load_filesave_config()
        max_retries = max(0, cfg.scheduler.max_retries)
        for attempt in range(max_retries + 1):
            try:
                self.execute_locked_backup(actor="scheduler", trigger_type="SCHEDULED")
                return
            except RuntimeError:
                return
            except Exception:
                if attempt >= max_retries:
                    return

    def execute_locked_backup(self, actor: str, trigger_type: str = "MANUAL") -> dict:
        if not self._job_lock.acquire(blocking=False):
            raise RuntimeError("A backup job is already running (job lock active)")
        self._is_running = True
        self._cancel_flag.clear()
        try:
            orchestrator = BackupOrchestrator()
            summary = orchestrator.run_backup(
                actor=actor,
                trigger_type=trigger_type,
                cancel_check=self._cancel_flag.is_set,
            )
            return {
                "backup_id": summary.backup_id,
                "status": summary.status,
                "current_stage": summary.current_stage,
                "total_discovered": summary.total_discovered,
                "verified_count": summary.verified_count,
                "rejected_count": summary.rejected_count,
                "malware_count": summary.malware_count,
                "total_size_bytes": summary.total_size_bytes,
            }
        finally:
            self._is_running = False
            self._cancel_flag.clear()
            self._job_lock.release()

    def status(self) -> dict:
        cfg = load_filesave_config()
        next_run: Optional[str] = None
        if self._started:
            job = self._scheduler.get_job("sbem_automated_backup")
            if job and job.next_run_time:
                next_run = job.next_run_time.astimezone(timezone.utc).isoformat()
        return {
            "scheduler_started": self._started,
            "enabled": cfg.scheduler.enabled,
            "frequency": cfg.scheduler.frequency,
            "time_utc": cfg.scheduler.time_utc,
            "max_retries": cfg.scheduler.max_retries,
            "job_running": self._is_running,
            "next_run_utc": next_run,
        }


backup_scheduler = BackupSchedulerService()
