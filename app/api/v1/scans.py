"""REST API v1 endpoints for scan history, scan inspection, baseline approval, and artifacts."""

from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import FileResponse, PlainTextResponse, Response
from sqlalchemy import case, desc, func, or_, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.locales import DEFAULT_STATIC_LANGUAGE
from app.core.security import AuthenticatedUser, get_current_user, require_roles
from app.models.domain import (
    MonitoredSite,
    PageBaseline,
    ScanExecution,
    ScanPageResult,
)
from app.schemas.scan import (
    BaselineApproveResponse,
    PaginatedScansResponse,
    ScanDetailResponse,
    ScanNotificationPreviewResponse,
    ScanPageResultResponse,
    ScanSummaryResponse,
)
from app.schemas.site import ScanStopResponse
from app.services.detector import save_static_baseline
from app.services.scanner_service import compute_overall_verdict, request_scan_stop

router = APIRouter(tags=["Scans & Artifacts"])


@router.get("/sites/{site_id}/scans", response_model=PaginatedScansResponse)
def list_site_scans(
    site_id: int,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=15, ge=1, le=100),
    db: Session = Depends(get_db),
    _: AuthenticatedUser = Depends(get_current_user),
) -> PaginatedScansResponse:
    """Return paginated scan execution history for a monitored site."""
    site = db.execute(
        select(MonitoredSite).where(MonitoredSite.id == site_id)
    ).scalar_one_or_none()
    if site is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"MonitoredSite {site_id} not found.",
        )

    total = (
        db.execute(
            select(func.count(ScanExecution.id)).where(ScanExecution.site_id == site_id)
        ).scalar()
        or 0
    )

    offset = (page - 1) * page_size
    scans = (
        db.execute(
            select(ScanExecution)
            .where(ScanExecution.site_id == site_id)
            .order_by(desc(ScanExecution.id))
            .offset(offset)
            .limit(page_size)
        )
        .scalars()
        .all()
    )

    scan_ids = [scan.id for scan in scans]
    parameter_counts: dict[int, tuple[int | None, int | None, int | None]] = {}
    if scan_ids:
        normalized_language = func.nullif(func.trim(ScanPageResult.language), "")
        normalized_agent = func.nullif(func.trim(ScanPageResult.simulated_agent), "")
        normalized_referer = func.nullif(func.trim(ScanPageResult.simulated_referer), "")
        valid_language = case(
            (func.upper(normalized_language) == "N/D", None),
            else_=normalized_language,
        )
        valid_agent = case(
            (
                or_(
                    normalized_agent.is_(None),
                    func.upper(normalized_agent) == "N/D",
                ),
                None,
            ),
            else_=normalized_agent,
        )
        valid_referer = normalized_referer
        language_token = case(
            (valid_language.is_(None), None),
            else_=func.hex(valid_language),
        )
        agent_token = case(
            (valid_agent.is_(None), None),
            else_=func.hex(valid_agent),
        )
        referer_token = case(
            (valid_referer.is_(None), None),
            else_=func.hex(valid_referer),
        )
        has_direct_referer = func.max(
            case(
                (
                    or_(
                        ScanPageResult.simulated_referer.is_(None),
                        func.trim(ScanPageResult.simulated_referer) == "",
                    ),
                    1,
                ),
                else_=0,
            )
        )
        aggregate_rows = db.execute(
            select(
                ScanPageResult.scan_id,
                func.count(func.distinct(language_token)),
                func.count(func.distinct(agent_token)),
                func.count(func.distinct(referer_token)) + has_direct_referer,
            )
            .where(ScanPageResult.scan_id.in_(scan_ids))
            .group_by(ScanPageResult.scan_id)
        ).all()
        parameter_counts = {
            scan_id: (
                int(language_count) or None,
                int(agent_count) or None,
                int(referer_count) or None,
            )
            for scan_id, language_count, agent_count, referer_count in aggregate_rows
        }

    return PaginatedScansResponse(
        site_id=site.id,
        site_name=site.name,
        site_root_url=site.root_url,
        page=page,
        page_size=page_size,
        total=total,
        items=[
            ScanSummaryResponse.model_validate(s).model_copy(
                update={
                    "site_static_language": s.static_language or site.static_language,
                    "random_languages_count": s.random_languages_count,
                    "simulated_agents_count": s.simulated_agents_count,
                    "simulated_referers_count": s.simulated_referers_count,
                    "unique_languages_count": parameter_counts.get(
                        s.id, (None, None, None)
                    )[0],
                    "unique_agents_count": parameter_counts.get(
                        s.id, (None, None, None)
                    )[1],
                    "unique_referers_count": parameter_counts.get(
                        s.id, (None, None, None)
                    )[2],
                    "has_notification_preview": bool(
                        s.notification_preview_html and s.notification_preview_html.strip()
                    ),
                }
            )
            for s in scans
        ],
    )


@router.get("/scans/{scan_id}", response_model=ScanDetailResponse)
def get_scan_detail(
    scan_id: int,
    db: Session = Depends(get_db),
    _: AuthenticatedUser = Depends(get_current_user),
) -> ScanDetailResponse:
    """Return full details of a scan execution along with all analyzed page/language rows."""
    scan = db.execute(
        select(ScanExecution).where(ScanExecution.id == scan_id)
    ).scalar_one_or_none()
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"ScanExecution {scan_id} not found.",
        )

    site = db.execute(
        select(MonitoredSite).where(MonitoredSite.id == scan.site_id)
    ).scalar_one()
    site_static_lang = (
        str(scan.static_language or site.static_language or DEFAULT_STATIC_LANGUAGE).strip()
        or DEFAULT_STATIC_LANGUAGE
    )

    baselines = (
        db.execute(select(PageBaseline).where(PageBaseline.site_id == scan.site_id))
        .scalars()
        .all()
    )
    baseline_map: dict[tuple[str, str], PageBaseline] = {
        (b.page_url, b.language): b for b in baselines
    }

    raw_results = (
        db.execute(
            select(ScanPageResult)
            .where(ScanPageResult.scan_id == scan.id)
            .order_by(ScanPageResult.id.asc())
        )
        .scalars()
        .all()
    )

    enriched_results: list[ScanPageResultResponse] = []
    for item in raw_results:
        matched_baseline = baseline_map.get((item.page_url, site_static_lang))
        if matched_baseline is None and item.language != site_static_lang:
            matched_baseline = baseline_map.get((item.page_url, item.language))

        is_static = item.language == site_static_lang
        compared_lang = (
            matched_baseline.language if matched_baseline is not None else site_static_lang
        )
        has_baseline_snapshot = any(
            (
                item.baseline_screenshot_path,
                item.baseline_raw_html_path,
                item.baseline_normalized_text_path,
                item.baseline_content_hash,
            )
        )

        enriched_results.append(
            ScanPageResultResponse(
                id=item.id,
                scan_id=item.scan_id,
                page_url=item.page_url,
                language=item.language,
                simulated_agent=item.simulated_agent,
                simulated_referer=item.simulated_referer,
                is_static_language=is_static,
                compared_baseline_language=compared_lang,
                http_status=item.http_status,
                is_baseline_created=item.is_baseline_created,
                baseline_promoted=item.baseline_promoted,
                heuristic_changed=item.heuristic_changed,
                diff_ratio=item.diff_ratio,
                visual_diff_distance=item.visual_diff_distance,
                llm_invoked=item.llm_invoked,
                llm_verdict=item.llm_verdict,
                llm_risk_score=item.llm_risk_score,
                llm_reasoning=item.llm_reasoning,
                llm_anomalies=item.llm_anomalies,
                security_check=item.security_check,
                final_verdict=item.final_verdict,
                raw_html_path=item.raw_html_path,
                normalized_text_path=item.normalized_text_path,
                screenshot_path=item.screenshot_path,
                diff_patch_path=item.diff_patch_path,
                baseline_screenshot_path=item.baseline_screenshot_path,
                baseline_raw_html_path=item.baseline_raw_html_path,
                baseline_normalized_text_path=item.baseline_normalized_text_path,
                baseline_content_hash=item.baseline_content_hash
                or (matched_baseline.content_hash if matched_baseline else None),
                has_baseline=has_baseline_snapshot or matched_baseline is not None,
                baseline_updated_at=item.baseline_updated_at
                or (matched_baseline.updated_at if matched_baseline else None),
                baseline_approved_by=item.baseline_approved_by
                or (matched_baseline.approved_by if matched_baseline else None),
                created_at=item.created_at,
            )
        )

    return ScanDetailResponse(
        id=scan.id,
        site_id=scan.site_id,
        site_name=site.name,
        site_root_url=site.root_url,
        triggered_by=scan.triggered_by,
        status=scan.status,
        overall_verdict=scan.overall_verdict,
        languages_used=list(scan.languages_used or []),
        site_static_language=site_static_lang,
        random_languages_count=scan.random_languages_count,
        simulated_agents_count=scan.simulated_agents_count,
        simulated_referers_count=scan.simulated_referers_count,
        simulated_agents=scan.simulated_agents,
        simulated_referers=scan.simulated_referers,
        pages_scanned=scan.pages_scanned,
        started_at=scan.started_at,
        finished_at=scan.finished_at,
        error_message=scan.error_message,
        has_notification_preview=bool(scan.notification_preview_html and scan.notification_preview_html.strip()),
        page_results=enriched_results,
    )


@router.get("/scans/{scan_id}/notification-preview", response_model=ScanNotificationPreviewResponse)
def get_notification_preview(
    scan_id: int,
    db: Session = Depends(get_db),
    _: AuthenticatedUser = Depends(get_current_user),
) -> ScanNotificationPreviewResponse:
    scan = db.get(ScanExecution, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"ScanExecution {scan_id} not found.")
    if not scan.notification_preview_html or not scan.notification_preview_html.strip():
        raise HTTPException(status_code=404, detail="Nessuna anteprima email disponibile per questa scansione.")
    site = db.get(MonitoredSite, scan.site_id)
    if site is None:
        raise HTTPException(status_code=404, detail=f"MonitoredSite {scan.site_id} not found.")
    return ScanNotificationPreviewResponse(
        scan_id=scan.id, site_id=site.id, site_name=site.name,
        overall_verdict=scan.overall_verdict,
        subject=scan.notification_preview_subject or "",
        recipients=list(scan.notification_preview_recipients or []),
        html_body=scan.notification_preview_html,
        text_body=scan.notification_preview_text or "",
    )


@router.post("/scans/{scan_id}/stop", response_model=ScanStopResponse)
def stop_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    _: AuthenticatedUser = Depends(require_roles(["Admin", "Operator"])),
) -> ScanStopResponse:
    """Request cancellation of the specified running scan."""
    try:
        scan = request_scan_stop(db, scan_id)
    except LookupError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"ScanExecution {scan_id} not found.",
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="La scansione specificata non è in corso.",
        ) from exc
    return ScanStopResponse(
        scan_id=scan.id,
        site_id=scan.site_id,
        status=scan.status,
        message="Richiesta di interruzione scansione inviata.",
    )


@router.post(
    "/scans/pages/{page_result_id}/approve-baseline",
    response_model=BaselineApproveResponse,
)
def approve_page_as_baseline(
    page_result_id: int,
    db: Session = Depends(get_db),
    current_user: AuthenticatedUser = Depends(require_roles(["Admin", "Operator"])),
) -> BaselineApproveResponse:
    """Promote captured artifacts to the site's static-language baseline."""
    page_result = db.execute(
        select(ScanPageResult).where(ScanPageResult.id == page_result_id)
    ).scalar_one_or_none()
    if page_result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"ScanPageResult {page_result_id} not found.",
        )

    scan = db.execute(
        select(ScanExecution).where(ScanExecution.id == page_result.scan_id)
    ).scalar_one()

    site = db.execute(
        select(MonitoredSite).where(MonitoredSite.id == scan.site_id)
    ).scalar_one()
    if (
        page_result.is_baseline_created
        or (page_result.llm_reasoning or "").startswith("Contenuto approvato manualmente")
        or (
            not page_result.heuristic_changed
            and float(page_result.diff_ratio or 0.0) == 0.0
            and (
                page_result.visual_diff_distance is None
                or int(page_result.visual_diff_distance) == 0
            )
            and not (
                page_result.security_check
                and any(page_result.security_check.get(key) for key in ("severe", "informational", "removed"))
            )
        )
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Impossibile approvare la baseline: la pagina ha già determinato il salvataggio "
                "della baseline iniziale, non presenta modifiche rispetto alla baseline "
                "di riferimento oppure è già stata approvata manualmente."
            ),
        )

    for path in (page_result.normalized_text_path, page_result.raw_html_path, page_result.screenshot_path):
        if not path or not Path(path).is_file():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Artifact file not found on filesystem.")
    normalized_text = Path(page_result.normalized_text_path).read_text(encoding="utf-8")
    baseline = save_static_baseline(db, site, page_result, normalized_text, current_user.email)

    # Mark this page result as approved/coherent and recalculate parent scan verdict
    page_result.heuristic_changed = False
    page_result.baseline_promoted = True
    page_result.llm_verdict = "COHERENT"
    page_result.llm_risk_score = 0
    page_result.llm_reasoning = (
        f"Contenuto approvato manualmente come nuova baseline da {current_user.email}."
    )
    page_result.llm_anomalies = []
    if page_result.security_check:
        page_result.security_check = {
            **page_result.security_check,
            "manually_approved": True,
            "severe_override": False,
            "force_suspicious": False,
        }
    db.flush()

    sibling_results = (
        db.execute(
            select(ScanPageResult).where(ScanPageResult.scan_id == scan.id)
        )
        .scalars()
        .all()
    )
    if scan.status == "COMPLETED":
        scan.overall_verdict = compute_overall_verdict(list(sibling_results))

    db.commit()
    db.refresh(baseline)

    return BaselineApproveResponse(
        baseline_id=baseline.id,
        site_id=baseline.site_id,
        page_url=baseline.page_url,
        language=baseline.language,
        content_hash=baseline.content_hash,
        approved_by=baseline.approved_by,
        updated_at=baseline.updated_at,
        message="Artefatti promossi con successo a nuova baseline approvata.",
    )


@router.get("/artifacts/{page_result_id}/{artifact_type}")
def get_page_artifact(
    page_result_id: int,
    artifact_type: Literal["screenshot", "diff", "raw_html", "normalized_text"],
    source: Literal["current", "baseline"] = Query(default="current"),
    db: Session = Depends(get_db),
    _: AuthenticatedUser = Depends(get_current_user),
) -> Response:
    """Serve current artifacts or the comparison baseline snapshot for authenticated users."""
    page_result = db.execute(
        select(ScanPageResult).where(ScanPageResult.id == page_result_id)
    ).scalar_one_or_none()
    if page_result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"ScanPageResult {page_result_id} not found.",
        )

    target_path_str: str | None = None

    if source == "baseline":
        if artifact_type == "diff":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Diff artifact is only available for source=current.",
            )
        snapshot_paths = {
            "screenshot": page_result.baseline_screenshot_path,
            "raw_html": page_result.baseline_raw_html_path,
            "normalized_text": page_result.baseline_normalized_text_path,
        }
        target_path_str = snapshot_paths[artifact_type]
        if target_path_str is None:
            scan = db.execute(
                select(ScanExecution).where(ScanExecution.id == page_result.scan_id)
            ).scalar_one()
            site = db.execute(
                select(MonitoredSite).where(MonitoredSite.id == scan.site_id)
            ).scalar_one()
            site_static_lang = (
                str(scan.static_language or site.static_language or DEFAULT_STATIC_LANGUAGE).strip()
                or DEFAULT_STATIC_LANGUAGE
            )

            baseline = db.execute(
                select(PageBaseline).where(
                    PageBaseline.site_id == scan.site_id,
                    PageBaseline.page_url == page_result.page_url,
                    PageBaseline.language == site_static_lang,
                )
            ).scalar_one_or_none()

            if baseline is None and page_result.language != site_static_lang:
                baseline = db.execute(
                    select(PageBaseline).where(
                        PageBaseline.site_id == scan.site_id,
                        PageBaseline.page_url == page_result.page_url,
                        PageBaseline.language == page_result.language,
                    )
                ).scalar_one_or_none()

            if baseline is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="No static baseline stored yet for this page.",
                )
            baseline_paths = {
                "screenshot": baseline.screenshot_path,
                "raw_html": baseline.raw_html_path,
                "normalized_text": baseline.normalized_text_path,
            }
            target_path_str = baseline_paths[artifact_type]
    else:
        current_paths = {
            "screenshot": page_result.screenshot_path,
            "diff": page_result.diff_patch_path,
            "raw_html": page_result.raw_html_path,
            "normalized_text": page_result.normalized_text_path,
        }
        target_path_str = current_paths[artifact_type]

    if not target_path_str:
        if artifact_type == "diff":
            return PlainTextResponse(
                content="Nessuna differenza rilevata rispetto alla baseline.\n",
                media_type="text/plain; charset=utf-8",
            )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Artifact '{artifact_type}' is not available.",
        )

    file_path = Path(target_path_str)
    if not file_path.exists() or not file_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Artifact file not found on disk: {file_path.as_posix()}",
        )

    if artifact_type == "screenshot":
        return FileResponse(path=str(file_path), media_type="image/png")

    content = file_path.read_text(encoding="utf-8", errors="replace")
    if artifact_type == "raw_html":
        return Response(content=content, media_type="text/html; charset=utf-8")

    return PlainTextResponse(content=content, media_type="text/plain; charset=utf-8")