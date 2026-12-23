"""REST API v1 endpoints for MonitoredSite CRUD, locale catalog, and immediate scan triggering."""

import logging

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Response, status
from sqlalchemy import delete, desc, func, or_, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.core.locales import (
    DEFAULT_RANDOM_LANGUAGES_COUNT,
    DEFAULT_STATIC_LANGUAGE,
    SUPPORTED_LOCALES,
)
from app.core.security import AuthenticatedUser, get_current_user, require_roles
from app.models.domain import (
    DistributionList,
    MonitoredSite,
    PageBaseline,
    ScanExecution,
    ScanPageResult,
)
from app.schemas.site import (
    CleanupHistoryRequest,
    CleanupHistoryResponse,
    CleanupSelectionItem,
    CleanupSelectionResponse,
    DeleteBaselinesResponse,
    LocaleOption,
    ScanStopResponse,
    ScanTriggerResponse,
    SiteCreate,
    SiteResponse,
    SiteUpdate,
    _validate_cron_fields,
)
from app.services.crawler import normalize_fixed_pages, normalize_never_monitor_pages
from app.services.artifact_cleanup import (
    ArtifactCleanup,
    ArtifactCleanupBusy,
    ArtifactCleanupError,
    ArtifactCleanupPreflightError,
)
from app.services.scanner_service import (
    create_scan_execution,
    execute_scan_background,
    request_site_scan_stop,
)
from app.services.scheduler import sentinel_scheduler

router = APIRouter(prefix="/sites", tags=["Monitored Sites"])
logger = logging.getLogger(__name__)


def _baseline_source_predicate(site_id: int):
    """Match result artifacts referenced by a current baseline for the site."""
    current_baseline_source = (
        select(PageBaseline.id)
        .where(
            PageBaseline.site_id == site_id,
            PageBaseline.page_url == ScanPageResult.page_url,
            or_(
                PageBaseline.raw_html_path == ScanPageResult.raw_html_path,
                PageBaseline.normalized_text_path == ScanPageResult.normalized_text_path,
                PageBaseline.screenshot_path == ScanPageResult.screenshot_path,
            ),
        )
        .exists()
    )
    return current_baseline_source


def _protected_scan_ids(db: Session, site_id: int) -> set[int]:
    """Protect baseline source scans only while the site has current baselines."""
    if db.scalar(
        select(PageBaseline.id).where(PageBaseline.site_id == site_id).limit(1)
    ) is None:
        return set()
    return set(
        db.execute(
            select(ScanPageResult.scan_id)
            .join(ScanExecution, ScanExecution.id == ScanPageResult.scan_id)
            .where(ScanExecution.site_id == site_id, _baseline_source_predicate(site_id))
            .distinct()
        ).scalars()
    )


def _enrich_site_response(db: Session, site: MonitoredSite) -> SiteResponse:
    """Attach the latest ScanExecution summary fields to a MonitoredSite response."""
    latest_scan = db.execute(
        select(ScanExecution)
        .where(ScanExecution.site_id == site.id)
        .order_by(desc(ScanExecution.id))
        .limit(1)
    ).scalar_one_or_none()

    static_lang = str(site.static_language or DEFAULT_STATIC_LANGUAGE).strip() or DEFAULT_STATIC_LANGUAGE
    random_count = (
        int(site.random_languages_count)
        if site.random_languages_count is not None
        else DEFAULT_RANDOM_LANGUAGES_COUNT
    )

    return SiteResponse(
        id=site.id,
        name=site.name,
        root_url=site.root_url,
        context_description=str(site.context_description or ""),
        static_language=static_lang,
        random_languages_count=random_count,
        simulated_agents_count=site.simulated_agents_count,
        simulated_referers_count=site.simulated_referers_count,
        save_coherent_as_baseline=site.save_coherent_as_baseline,
        consider_suspicious_with_anomalies=bool(site.consider_suspicious_with_anomalies),
        security_check_policy=site.security_check_policy,
        evaluate_random_languages_with_llm=bool(site.evaluate_random_languages_with_llm),
        is_active=bool(site.is_active),
        scan_interval_minutes=site.scan_interval_minutes,
        cron_minute=str(site.cron_minute or "0").strip() or "0",
        cron_hour=str(site.cron_hour or "*").strip() or "*",
        cron_day=str(site.cron_day or "*").strip() or "*",
        cron_month=str(site.cron_month or "*").strip() or "*",
        cron_day_of_week=str(site.cron_day_of_week or "*").strip() or "*",
        max_pages=site.max_pages,
        fixed_pages=list(site.fixed_pages or []),
        never_monitor_pages=list(site.never_monitor_pages or []),
        notification_list_id=site.notification_list_id,
        notification_list_name=site.notification_list.name if site.notification_list else None,
        crawl_depth=site.crawl_depth,
        diff_threshold=site.diff_threshold,
        phash_threshold=site.phash_threshold,
        last_scan_at=site.last_scan_at,
        created_at=site.created_at,
        last_scan_id=latest_scan.id if latest_scan else None,
        last_scan_status=latest_scan.status if latest_scan else None,
        last_scan_has_notification_preview=bool(latest_scan and latest_scan.notification_preview_html),
        last_overall_verdict=latest_scan.overall_verdict if latest_scan else None,
        last_pages_scanned=latest_scan.pages_scanned if latest_scan else None,
    )


@router.get("/languages", response_model=list[LocaleOption])
def list_supported_languages(
    _: AuthenticatedUser = Depends(get_current_user),
) -> list[LocaleOption]:
    """Return the full catalog of supported BCP-47 language-region pairs."""
    return [LocaleOption(**item) for item in SUPPORTED_LOCALES]


@router.get("", response_model=list[SiteResponse])
def list_sites(
    db: Session = Depends(get_db),
    _: AuthenticatedUser = Depends(get_current_user),
) -> list[SiteResponse]:
    """List all monitored institutional sites with their latest scan status."""
    sites = db.execute(select(MonitoredSite).order_by(MonitoredSite.id.asc())).scalars().all()
    return [_enrich_site_response(db, site) for site in sites]


@router.get("/{site_id}", response_model=SiteResponse)
def get_site(
    site_id: int,
    db: Session = Depends(get_db),
    _: AuthenticatedUser = Depends(get_current_user),
) -> SiteResponse:
    """Retrieve a single monitored institutional site and its latest scan summary."""
    site = db.execute(
        select(MonitoredSite).where(MonitoredSite.id == site_id)
    ).scalar_one_or_none()
    if site is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"MonitoredSite {site_id} not found.",
        )
    return _enrich_site_response(db, site)


@router.get(
    "/{site_id}/scans/cleanup-selection",
    response_model=CleanupSelectionResponse,
)
def list_cleanup_selection(
    site_id: int,
    db: Session = Depends(get_db),
    _: AuthenticatedUser = Depends(get_current_user),
) -> CleanupSelectionResponse:
    """List every site's scans with cleanup eligibility for the history selector."""
    site = db.get(MonitoredSite, site_id)
    if site is None:
        raise HTTPException(status_code=404, detail=f"MonitoredSite {site_id} not found.")

    scans = db.execute(
        select(ScanExecution.id, ScanExecution.status)
        .where(ScanExecution.site_id == site_id)
        .order_by(desc(ScanExecution.id))
    ).all()
    protected_scan_ids = _protected_scan_ids(db, site_id)
    items: list[CleanupSelectionItem] = []
    for scan_id, scan_status in scans:
        reason = None
        if scan_status == "RUNNING":
            reason = "Scansione in corso."
        elif scan_id in protected_scan_ids:
            reason = "La scansione contiene pagine che rappresentano o hanno rappresentato una baseline."
        items.append(
            CleanupSelectionItem(
                scan_id=scan_id,
                status=scan_status,
                selectable=reason is None,
                reason=reason,
            )
        )
    return CleanupSelectionResponse(site_id=site_id, items=items)


@router.post(
    "/{site_id}/cleanup-history",
    response_model=CleanupHistoryResponse,
)
def cleanup_site_history(
    site_id: int,
    payload: CleanupHistoryRequest,
    db: Session = Depends(get_db),
    _: AuthenticatedUser = Depends(require_roles(["Admin"])),
) -> CleanupHistoryResponse:
    """Atomically delete eligible scan history while preserving baseline-bearing scans."""
    artifact_cleanup = ArtifactCleanup(
        db,
        site_id=site_id,
        scan_ids=set(),
        artifacts_dir=get_settings().artifacts_base_path,
    )
    try:
        artifact_cleanup.acquire()
    except ArtifactCleanupBusy as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Pulizia artifact già in corso; riprovare più tardi.",
        ) from exc
    try:
        site = db.execute(
            select(MonitoredSite)
            .where(MonitoredSite.id == site_id)
            .with_for_update()
        ).scalar_one_or_none()
        if site is None:
            raise HTTPException(status_code=404, detail=f"MonitoredSite {site_id} not found.")

        query = select(ScanExecution).where(ScanExecution.site_id == site_id)
        if payload.mode == "selected":
            query = query.where(ScanExecution.id.in_(payload.scan_ids or []))
        scans = db.execute(
            query.order_by(ScanExecution.id.asc()).with_for_update()
        ).scalars().all()
        if payload.mode == "selected" and len(scans) != len(payload.scan_ids or []):
            raise HTTPException(
                status_code=404,
                detail="Una o più scansioni selezionate non appartengono al sito o non esistono.",
            )

        protected_scan_ids = _protected_scan_ids(db, site_id)
        requested_scan_ids = [scan.id for scan in scans]
        protected_candidate_ids = [
            scan.id
            for scan in scans
            if scan.status != "RUNNING" and scan.id in protected_scan_ids
        ]
        protected_page_urls: set[str] = set()
        if protected_candidate_ids:
            protected_page_urls = set(
                db.execute(
                    select(ScanPageResult.page_url)
                    .where(
                        ScanPageResult.scan_id.in_(protected_candidate_ids),
                        _baseline_source_predicate(site_id),
                    )
                    .distinct()
                ).scalars()
            )
        skipped_protected = 0
        skipped_running = 0
        deletable_scan_ids: set[int] = set()
        for scan in scans:
            if scan.status == "RUNNING":
                skipped_running += 1
            elif scan.id in protected_scan_ids:
                skipped_protected += 1
            else:
                deletable_scan_ids.add(scan.id)

        artifact_cleanup.scan_ids = deletable_scan_ids
        try:
            artifact_cleanup.stage()
            for scan in scans:
                if scan.id in deletable_scan_ids:
                    db.delete(scan)
            db.commit()
        except ArtifactCleanupPreflightError as exc:
            db.rollback()
            artifact_cleanup.restore()
            logger.warning(
                "History cleanup preflight rejected for site %s: %s", site_id, exc
            )
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    "Pulizia interrotta: alcuni artifact hanno path relative non "
                    "risolvibili. Nessuna scansione è stata eliminata."
                ),
            ) from exc
        except ArtifactCleanupError as exc:
            db.rollback()
            artifact_cleanup.restore()
            logger.exception(
                "History cleanup staging failed for site %s.", site_id
            )
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Impossibile completare la pulizia dello storico.",
            ) from exc
        except (OSError, SQLAlchemyError) as exc:
            db.rollback()
            artifact_cleanup.restore()
            logger.exception("History cleanup failed for site %s.", site_id)
            raise HTTPException(
                status_code=500,
                detail="Impossibile completare la pulizia dello storico.",
            ) from exc

        try:
            if artifact_cleanup.purge_staged():
                artifact_cleanup.finalize()
            else:
                logger.error("cleanup_pending: history cleanup for site %s.", site_id)
        except Exception:
            logger.exception("cleanup_pending: history cleanup for site %s.", site_id)

        return CleanupHistoryResponse(
            site_id=site_id,
            mode=payload.mode,
            requested=len(requested_scan_ids),
            deleted=len(deletable_scan_ids),
            skipped_protected=skipped_protected,
            skipped_running=skipped_running,
            protected_pages=len(protected_page_urls),
        )
    finally:
        artifact_cleanup.release()


@router.post(
    "/{site_id}/delete-baselines",
    response_model=DeleteBaselinesResponse,
)
def delete_site_baselines(
    site_id: int,
    db: Session = Depends(get_db),
    _: AuthenticatedUser = Depends(require_roles(["Admin"])),
) -> DeleteBaselinesResponse:
    """Delete the current baseline rows for a site without changing scan history or artifacts."""
    site = db.get(MonitoredSite, site_id)
    if site is None:
        raise HTTPException(status_code=404, detail=f"MonitoredSite {site_id} not found.")

    try:
        pages_count = int(
            db.scalar(
                select(func.count(func.distinct(PageBaseline.page_url))).where(
                    PageBaseline.site_id == site_id
                )
            )
            or 0
        )
        scans_unchanged = int(
            db.scalar(
                select(func.count(ScanExecution.id)).where(
                    ScanExecution.site_id == site_id
                )
            )
            or 0
        )
        deletion = db.execute(
            delete(PageBaseline).where(PageBaseline.site_id == site_id)
        )
        deleted_count = int(deletion.rowcount or 0)
        remaining_baselines = int(
            db.scalar(
                select(func.count(PageBaseline.id)).where(
                    PageBaseline.site_id == site_id
                )
            )
            or 0
        )
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        logger.exception("Baseline deletion failed for site %s.", site_id)
        raise HTTPException(
            status_code=500,
            detail="Impossibile eliminare le baseline del sito.",
        ) from exc

    return DeleteBaselinesResponse(
        site_id=site_id,
        deleted_count=deleted_count,
        pages_count=pages_count,
        scans_unchanged=scans_unchanged,
        remaining_baselines=remaining_baselines,
    )


@router.post("", response_model=SiteResponse, status_code=status.HTTP_201_CREATED)
def create_site(
    payload: SiteCreate,
    db: Session = Depends(get_db),
    _: AuthenticatedUser = Depends(require_roles(["Admin"])),
) -> SiteResponse:
    """Register a new monitored website and schedule periodic integrity checks."""
    if payload.notification_list_id is not None and db.get(DistributionList, payload.notification_list_id) is None:
        raise HTTPException(status_code=422, detail="Lista di distribuzione inesistente.")
    site = MonitoredSite(
        name=str(payload.name or "").strip(),
        root_url=payload.root_url,
        context_description=str(payload.context_description or "").strip(),
        static_language=str(payload.static_language or DEFAULT_STATIC_LANGUAGE).strip(),
        random_languages_count=int(payload.random_languages_count),
        simulated_agents_count=payload.simulated_agents_count,
        simulated_referers_count=payload.simulated_referers_count,
        save_coherent_as_baseline=payload.save_coherent_as_baseline,
        consider_suspicious_with_anomalies=bool(payload.consider_suspicious_with_anomalies),
        security_check_policy=payload.security_check_policy,
        evaluate_random_languages_with_llm=bool(payload.evaluate_random_languages_with_llm),
        is_active=bool(payload.is_active),
        scan_interval_minutes=payload.scan_interval_minutes,
        cron_minute=payload.cron_minute,
        cron_hour=payload.cron_hour,
        cron_day=payload.cron_day,
        cron_month=payload.cron_month,
        cron_day_of_week=payload.cron_day_of_week,
        max_pages=payload.max_pages,
        fixed_pages=list(payload.fixed_pages),
        never_monitor_pages=list(payload.never_monitor_pages),
        notification_list_id=payload.notification_list_id,
        crawl_depth=payload.crawl_depth,
        diff_threshold=payload.diff_threshold,
        phash_threshold=payload.phash_threshold,
    )
    db.add(site)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        if payload.notification_list_id is not None and db.get(DistributionList, payload.notification_list_id) is None:
            raise HTTPException(status_code=422, detail="Lista di distribuzione inesistente.") from exc
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"A monitored site with root_url '{payload.root_url}' already exists.",
        ) from exc

    db.refresh(site)
    sentinel_scheduler.sync_site_job(site)
    return _enrich_site_response(db, site)


@router.patch("/{site_id}", response_model=SiteResponse)
def update_site(
    site_id: int,
    payload: SiteUpdate,
    db: Session = Depends(get_db),
    _: AuthenticatedUser = Depends(require_roles(["Admin", "Operator"])),
) -> SiteResponse:
    """Update configuration of an existing monitored website."""
    site = db.execute(
        select(MonitoredSite).where(MonitoredSite.id == site_id)
    ).scalar_one_or_none()
    if site is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"MonitoredSite {site_id} not found.",
        )

    update_data = payload.model_dump(exclude_unset=True)
    if "security_check_policy" in update_data and update_data["security_check_policy"] is None:
        raise HTTPException(status_code=422, detail="security_check_policy non può essere null.")
    cron_fields = ("cron_minute", "cron_hour", "cron_day", "cron_month", "cron_day_of_week")
    for field in cron_fields:
        if field in update_data and update_data[field] is None:
            del update_data[field]
    try:
        _validate_cron_fields(*(update_data.get(field, getattr(site, field)) for field in cron_fields))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    list_id = update_data.get("notification_list_id")
    if list_id is not None and db.get(DistributionList, list_id) is None:
        raise HTTPException(status_code=422, detail="Lista di distribuzione inesistente.")
    if "root_url" in update_data or "fixed_pages" in update_data or "never_monitor_pages" in update_data:
        if ("root_url" in update_data and update_data["root_url"] is None) or (
            "fixed_pages" in update_data and update_data["fixed_pages"] is None
        ) or (
            "never_monitor_pages" in update_data and update_data["never_monitor_pages"] is None
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="URL radice, pagine fisse e pagine escluse non possono essere null.",
            )
        effective_root_url = update_data.get("root_url", site.root_url)
        candidate_fixed_pages = update_data.get("fixed_pages", site.fixed_pages or [])
        candidate_never_monitor_pages = update_data.get(
            "never_monitor_pages", site.never_monitor_pages or []
        )
        try:
            update_data["fixed_pages"] = normalize_fixed_pages(
                effective_root_url, candidate_fixed_pages
            )
            update_data["never_monitor_pages"] = normalize_never_monitor_pages(
                effective_root_url, candidate_never_monitor_pages
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc
    for field_name, value in update_data.items():
        if field_name in {"name", "context_description", "static_language", *cron_fields}:
            if value is None:
                continue
            value = str(value).strip()
        elif field_name in {"random_languages_count", "simulated_agents_count", "simulated_referers_count"}:
            if value is None:
                continue
            value = int(value)
        elif field_name in {
            "evaluate_random_languages_with_llm", "save_coherent_as_baseline",
            "consider_suspicious_with_anomalies",
        }:
            if value is None:
                continue
            value = bool(value)
        elif field_name == "is_active" and value is not None:
            value = bool(value)
        setattr(site, field_name, value)

    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        if list_id is not None and db.get(DistributionList, list_id) is None:
            raise HTTPException(status_code=422, detail="Lista di distribuzione inesistente.") from exc
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Duplicate root_url conflict.",
        ) from exc

    db.refresh(site)
    sentinel_scheduler.sync_site_job(site)
    return _enrich_site_response(db, site)


@router.delete("/{site_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_site(
    site_id: int,
    db: Session = Depends(get_db),
    _: AuthenticatedUser = Depends(require_roles(["Admin"])),
) -> Response:
    """Delete a monitored site along with all associated baselines, scans, and results."""
    artifact_cleanup = ArtifactCleanup(
        db,
        site_id=site_id,
        scan_ids=set(),
        delete_site=True,
        artifacts_dir=get_settings().artifacts_base_path,
    )
    try:
        artifact_cleanup.acquire()
    except ArtifactCleanupBusy as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Pulizia artifact già in corso; riprovare più tardi.",
        ) from exc
    try:
        site = db.execute(
            select(MonitoredSite)
            .where(MonitoredSite.id == site_id)
            .with_for_update()
        ).scalar_one_or_none()
        if site is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"MonitoredSite {site_id} not found.",
            )

        scans = db.execute(
            select(ScanExecution).where(ScanExecution.site_id == site_id).with_for_update()
        ).scalars().all()
        if any(scan.status == "RUNNING" for scan in scans):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Impossibile eliminare un sito con una scansione in corso.",
            )
        artifact_cleanup.scan_ids = {scan.id for scan in scans}
        try:
            artifact_cleanup.stage()
            db.delete(site)
            db.commit()
        except ArtifactCleanupPreflightError as exc:
            db.rollback()
            artifact_cleanup.restore()
            logger.warning(
                "Site deletion preflight rejected for site %s: %s", site_id, exc
            )
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    "Cancellazione interrotta: alcuni artifact hanno path relative "
                    "non risolvibili. Il sito non è stato eliminato."
                ),
            ) from exc
        except ArtifactCleanupError as exc:
            db.rollback()
            artifact_cleanup.restore()
            logger.exception(
                "Site deletion staging failed for site %s.", site_id
            )
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=(
                    "Impossibile completare la cancellazione del sito e dei "
                    "relativi artifact."
                ),
            ) from exc
        except (OSError, SQLAlchemyError) as exc:
            db.rollback()
            artifact_cleanup.restore()
            logger.exception("Site deletion failed for site %s.", site_id)
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Impossibile completare la cancellazione del sito e dei relativi artifact.",
            ) from exc

        try:
            if artifact_cleanup.purge_staged():
                artifact_cleanup.finalize()
            else:
                logger.error("cleanup_pending: site deletion for site %s.", site_id)
        except Exception:
            logger.exception("cleanup_pending: site deletion for site %s.", site_id)
    finally:
        artifact_cleanup.release()
    sentinel_scheduler.remove_site_job(site_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/{site_id}/scan",
    response_model=ScanTriggerResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def trigger_site_scan(
    site_id: int,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: AuthenticatedUser = Depends(require_roles(["Admin", "Operator"])),
) -> ScanTriggerResponse:
    """Start an asynchronous multi-language scan in background and immediately return scan_id."""
    site = db.execute(
        select(MonitoredSite).where(MonitoredSite.id == site_id)
    ).scalar_one_or_none()
    if site is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"MonitoredSite {site_id} not found.",
        )

    running_scan = db.execute(
        select(ScanExecution.id)
        .where(ScanExecution.site_id == site.id, ScanExecution.status == "RUNNING")
        .limit(1)
    ).scalar_one_or_none()
    if running_scan is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="È già in corso una scansione per questo sito.",
        )

    trigger_source = "api" if current_user.auth_method == "api_key" else "manual"
    scan = create_scan_execution(db=db, site=site, triggered_by=trigger_source)
    background_tasks.add_task(execute_scan_background, scan.id)

    return ScanTriggerResponse(
        scan_id=scan.id,
        site_id=site.id,
        status=scan.status,
        triggered_by=scan.triggered_by,
        languages_used=list(scan.languages_used or []),
        static_language=scan.static_language or site.static_language,
        random_languages_count=scan.random_languages_count or 0,
        simulated_agents_count=scan.simulated_agents_count or 0,
        simulated_referers_count=scan.simulated_referers_count or 0,
        message="Scansione avviata in background.",
    )


@router.post(
    "/{site_id}/scan/stop",
    response_model=ScanStopResponse,
)
def stop_site_scan(
    site_id: int,
    db: Session = Depends(get_db),
    _: AuthenticatedUser = Depends(require_roles(["Admin", "Operator"])),
) -> ScanStopResponse:
    """Request cancellation of the latest running scan for a monitored site."""
    site = db.execute(
        select(MonitoredSite).where(MonitoredSite.id == site_id)
    ).scalar_one_or_none()
    if site is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"MonitoredSite {site_id} not found.",
        )

    try:
        scan = request_site_scan_stop(db, site_id)
    except LookupError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Nessuna scansione in corso per questo sito.",
        ) from exc

    return ScanStopResponse(
        scan_id=scan.id,
        site_id=scan.site_id,
        status=scan.status,
        message="Richiesta di interruzione scansione inviata.",
    )