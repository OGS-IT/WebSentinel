"""REST API v1 endpoints for MonitoredSite CRUD, locale catalog, and immediate scan triggering."""

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Response, status
from sqlalchemy import desc, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.locales import (
    DEFAULT_RANDOM_LANGUAGES_COUNT,
    DEFAULT_STATIC_LANGUAGE,
    SUPPORTED_LOCALES,
)
from app.core.security import AuthenticatedUser, get_current_user, require_roles
from app.models.domain import DistributionList, MonitoredSite, ScanExecution
from app.schemas.site import (
    LocaleOption,
    ScanStopResponse,
    ScanTriggerResponse,
    SiteCreate,
    SiteResponse,
    SiteUpdate,
    _validate_cron_fields,
)
from app.services.crawler import normalize_fixed_pages
from app.services.scanner_service import (
    create_scan_execution,
    execute_scan_background,
    request_site_scan_stop,
)
from app.services.scheduler import sentinel_scheduler

router = APIRouter(prefix="/sites", tags=["Monitored Sites"])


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


@router.post("", response_model=SiteResponse, status_code=status.HTTP_201_CREATED)
def create_site(
    payload: SiteCreate,
    db: Session = Depends(get_db),
    _: AuthenticatedUser = Depends(require_roles(["Admin", "Operator"])),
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
    if "root_url" in update_data or "fixed_pages" in update_data:
        if ("root_url" in update_data and update_data["root_url"] is None) or (
            "fixed_pages" in update_data and update_data["fixed_pages"] is None
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="URL radice e pagine fisse non possono essere null.",
            )
        effective_root_url = update_data.get("root_url", site.root_url)
        candidate_fixed_pages = update_data.get("fixed_pages", site.fixed_pages or [])
        try:
            update_data["fixed_pages"] = normalize_fixed_pages(
                effective_root_url, candidate_fixed_pages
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
        elif field_name in {"evaluate_random_languages_with_llm", "save_coherent_as_baseline"}:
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
    site = db.execute(
        select(MonitoredSite).where(MonitoredSite.id == site_id)
    ).scalar_one_or_none()
    if site is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"MonitoredSite {site_id} not found.",
        )

    sentinel_scheduler.remove_site_job(site.id)
    db.delete(site)
    db.commit()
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