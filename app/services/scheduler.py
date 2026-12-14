"""APScheduler AsyncIOScheduler integration for periodic site integrity scans."""

import logging

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from sqlalchemy import select

from app.core.config import get_scheduler_timezone
from app.core.database import SessionLocal
from app.models.domain import MonitoredSite
from app.services.scanner_service import create_scan_execution, execute_scan_background

logger = logging.getLogger(__name__)


async def _scheduled_scan_job(site_id: int) -> None:
    """APScheduler job entrypoint triggering a scheduled scan for a monitored site."""
    db = SessionLocal()
    try:
        site = db.execute(
            select(MonitoredSite).where(MonitoredSite.id == site_id)
        ).scalar_one_or_none()
        if site is None or not site.is_active:
            logger.info("Skipping scheduled scan for inactive/missing site %s", site_id)
            return
        scan = create_scan_execution(db=db, site=site, triggered_by="scheduler")
        scan_id = scan.id
    finally:
        db.close()

    await execute_scan_background(scan_id)


class SentinelScheduler:
    """Manages periodic APScheduler jobs synchronized with MonitoredSite records."""

    def __init__(self) -> None:
        self.scheduler = AsyncIOScheduler(timezone=get_scheduler_timezone())

    @staticmethod
    def _job_id(site_id: int) -> str:
        return f"ogs_site_scan_{site_id}"

    def start(self) -> None:
        """Start AsyncIOScheduler and load all active monitored sites."""
        if not self.scheduler.running:
            self.scheduler.start()
        self.sync_all_jobs()

    def shutdown(self) -> None:
        """Gracefully shut down APScheduler."""
        if self.scheduler.running:
            self.scheduler.shutdown(wait=False)

    def sync_site_job(self, site: MonitoredSite) -> None:
        """Create, update, or remove the periodic job for a single MonitoredSite."""
        if not self.scheduler.running:
            return
        job_id = self._job_id(site.id)
        if not site.is_active:
            self.remove_site_job(site.id)
            return

        trigger = CronTrigger(
            minute=site.cron_minute or "0", hour=site.cron_hour or "*",
            day=site.cron_day or "*", month=site.cron_month or "*",
            day_of_week=site.cron_day_of_week or "*", timezone=self.scheduler.timezone,
        )
        self.scheduler.add_job(
            _scheduled_scan_job,
            trigger=trigger,
            id=job_id,
            args=[site.id],
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )

    def remove_site_job(self, site_id: int) -> None:
        """Remove a periodic job when a site is deleted."""
        if not self.scheduler.running:
            return
        job_id = self._job_id(site_id)
        if self.scheduler.get_job(job_id) is not None:
            self.scheduler.remove_job(job_id)

    def sync_all_jobs(self) -> None:
        """Synchronize all APScheduler jobs with active MonitoredSite rows in DB."""
        if not self.scheduler.running:
            return
        db = SessionLocal()
        try:
            sites = db.execute(select(MonitoredSite)).scalars().all()
            active_job_ids: set[str] = set()
            for site in sites:
                if site.is_active:
                    active_job_ids.add(self._job_id(site.id))
                    self.sync_site_job(site)
                else:
                    self.remove_site_job(site.id)

            for job in self.scheduler.get_jobs():
                if job.id.startswith("ogs_site_scan_") and job.id not in active_job_ids:
                    self.scheduler.remove_job(job.id)
        finally:
            db.close()


sentinel_scheduler = SentinelScheduler()
