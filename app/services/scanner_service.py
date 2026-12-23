"""Scan orchestration service coordinating multi-language crawling, Tier 1 diff, and Tier 2 Qwen."""

import asyncio
import logging
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import SessionLocal
from app.core.config import get_settings
from app.core.locales import DEFAULT_STATIC_LANGUAGE, is_supported_locale
from app.models.domain import DistributionList, MonitoredSite, ScanExecution, ScanPageResult, utcnow
from app.services.crawler import crawl_site
from app.services.detector import evaluate_page_against_baseline, save_static_baseline
from app.services.content_risk_features import MAX_INPUT_CHARS
from app.services.email_notifier import send_scan_alert_email, should_send_scan_notification
from app.services.llm_analyzer import analyze_security_with_qwen, analyze_with_qwen
from app.services.security_check import check_page_security

logger = logging.getLogger(__name__)
ACTIVE_SCAN_CANCEL_EVENTS: dict[int, asyncio.Event] = {}
CANCELLED_SCAN_MESSAGE = "Scansione interrotta manualmente dall'operatore."


def _read_security_html(path: str | None) -> str | None:
    if not path:
        return None
    try:
        with Path(path).open("r", encoding="utf-8") as file:
            return file.read(MAX_INPUT_CHARS + 1)
    except (OSError, UnicodeError) as exc:
        logger.warning("HTML security non disponibile %s: %s", path, exc)
        return None


def compute_overall_verdict(page_results: list[ScanPageResult]) -> str:
    """Aggregate individual page results into CLEAN | WARNING | ALERT."""
    has_warning = False
    for res in page_results:
        if res.final_verdict == "DEFACED":
            return "ALERT"
        if res.final_verdict == "SUSPICIOUS":
            has_warning = True
        elif res.heuristic_changed and res.final_verdict != "COHERENT":
            has_warning = True
    return "WARNING" if has_warning else "CLEAN"


async def _notify_scan_if_needed(
    db: Session,
    site: MonitoredSite,
    scan: ScanExecution,
    page_results: list[ScanPageResult] | None = None,
) -> bool:
    if site.notification_list_id is None:
        return False
    distribution_list = db.get(DistributionList, site.notification_list_id)
    if distribution_list is None:
        logger.warning("Lista di notifica %s inesistente.", site.notification_list_id)
        return False
    recipients = list(distribution_list.recipients or [])
    if not should_send_scan_notification(site, scan, recipients):
        return False
    results = page_results
    if results is None:
        results = list(
            db.execute(
                select(ScanPageResult)
                .where(ScanPageResult.scan_id == scan.id)
                .order_by(ScanPageResult.id.asc())
            ).scalars()
        )
    try:
        return await send_scan_alert_email(
            site=site,
            scan=scan,
            page_results=results,
            recipients=recipients,
            settings=get_settings(),
        )
    except Exception:
        logger.exception("Notifica fallita per scansione %s.", scan.id)
        return False


def create_scan_execution(
    db: Session,
    site: MonitoredSite,
    triggered_by: str = "manual",
) -> ScanExecution:
    """Create and persist a RUNNING ScanExecution record so callers immediately get scan_id."""
    static_language = str(site.static_language or "").strip()
    if not is_supported_locale(static_language):
        static_language = DEFAULT_STATIC_LANGUAGE
    scan = ScanExecution(
        site_id=site.id,
        triggered_by=triggered_by,
        status="RUNNING",
        overall_verdict="CLEAN",
        languages_used=[],
        static_language=static_language,
        random_languages_count=site.random_languages_count,
        simulated_agents_count=site.simulated_agents_count,
        simulated_referers_count=site.simulated_referers_count,
        simulated_agents=None,
        simulated_referers=None,
        pages_scanned=0,
        started_at=utcnow(),
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


def is_scan_cancellation_requested(db: Session, scan_id: int) -> bool:
    """Check both the in-process cancellation signal and the persisted cancellation flag."""
    event = ACTIVE_SCAN_CANCEL_EVENTS.get(scan_id)
    if event is not None and event.is_set():
        return True
    requested = db.execute(
        select(ScanExecution.cancel_requested).where(ScanExecution.id == scan_id)
    ).scalar_one_or_none()
    return bool(requested)


def _request_running_scan_stop(db: Session, scan: ScanExecution) -> ScanExecution:
    scan.cancel_requested = True
    event = ACTIVE_SCAN_CANCEL_EVENTS.get(scan.id)
    if event is not None:
        event.set()
    else:
        scan.status = "CANCELLED"
        scan.finished_at = utcnow()
        scan.error_message = CANCELLED_SCAN_MESSAGE
    db.commit()
    db.refresh(scan)
    return scan


def request_scan_stop(db: Session, scan_id: int) -> ScanExecution:
    """Request cancellation of a specific running scan."""
    scan = db.execute(
        select(ScanExecution).where(ScanExecution.id == scan_id)
    ).scalar_one_or_none()
    if scan is None:
        raise LookupError(f"ScanExecution {scan_id} not found.")
    if scan.status != "RUNNING":
        raise ValueError(f"ScanExecution {scan_id} is not running.")
    return _request_running_scan_stop(db, scan)


def request_site_scan_stop(db: Session, site_id: int) -> ScanExecution:
    """Request cancellation of the latest running scan for a site."""
    scan = db.execute(
        select(ScanExecution)
        .where(ScanExecution.site_id == site_id, ScanExecution.status == "RUNNING")
        .order_by(ScanExecution.id.desc())
        .limit(1)
    ).scalar_one_or_none()
    if scan is None:
        raise LookupError(f"No running scan found for site {site_id}.")
    return _request_running_scan_stop(db, scan)


def cleanup_stale_running_scans(db: Session) -> int:
    """Mark scans left running by a prior server process as failed."""
    stale_scans = (
        db.execute(
            select(ScanExecution).where(ScanExecution.status == "RUNNING")
        )
        .scalars()
        .all()
    )
    if not stale_scans:
        return 0

    now = utcnow()
    for scan in stale_scans:
        scan.status = "FAILED"
        scan.finished_at = now
        scan.error_message = "Scansione terminata in modo anomalo dopo il riavvio del server."
    db.commit()
    logger.warning("Marked %s stale RUNNING scans as FAILED during startup.", len(stale_scans))
    return len(stale_scans)


async def execute_scan_background(scan_id: int) -> None:
    """Run the complete two-tier detection pipeline asynchronously for a ScanExecution."""
    cancel_event = asyncio.Event()
    ACTIVE_SCAN_CANCEL_EVENTS[scan_id] = cancel_event
    db = SessionLocal()
    try:
        scan = db.execute(
            select(ScanExecution).where(ScanExecution.id == scan_id)
        ).scalar_one_or_none()
        if scan is None:
            logger.error("ScanExecution %s not found; aborting background scan.", scan_id)
            return
        if scan.status != "RUNNING":
            return

        site = db.execute(
            select(MonitoredSite).where(MonitoredSite.id == scan.site_id)
        ).scalar_one_or_none()
        if site is None:
            scan.status = "FAILED"
            scan.overall_verdict = "ALERT"
            scan.error_message = f"MonitoredSite {scan.site_id} not found."
            scan.finished_at = utcnow()
            db.commit()
            return

        async def cancel_if_requested() -> bool:
            if not is_scan_cancellation_requested(db, scan.id):
                return False
            scan.status = "CANCELLED"
            scan.finished_at = utcnow()
            scan.error_message = CANCELLED_SCAN_MESSAGE
            await _notify_scan_if_needed(db, site, scan)
            db.commit()
            logger.info("ScanExecution %s was cancelled by an operator.", scan.id)
            return True

        if await cancel_if_requested():
            return

        reference_language = (
            str(scan.static_language or site.static_language or DEFAULT_STATIC_LANGUAGE).strip()
            or DEFAULT_STATIC_LANGUAGE
        )
        artifacts = await crawl_site(
            site_id=site.id,
            scan_id=scan.id,
            root_url=site.root_url,
            max_pages=site.max_pages,
            crawl_depth=site.crawl_depth,
            static_language=reference_language,
            random_languages_count=(
                scan.random_languages_count
                if scan.random_languages_count is not None
                else site.random_languages_count
            ),
            simulated_agents_count=(
                scan.simulated_agents_count
                if scan.simulated_agents_count is not None
                else site.simulated_agents_count
            ),
            simulated_referers_count=(
                scan.simulated_referers_count
                if scan.simulated_referers_count is not None
                else site.simulated_referers_count
            ),
            should_stop=lambda: is_scan_cancellation_requested(db, scan.id),
            fixed_pages=list(site.fixed_pages or []),
            never_monitor_pages=list(site.never_monitor_pages or []),
        )
        if await cancel_if_requested():
            return

        created_results: list[ScanPageResult] = []
        for artifact in artifacts:
            if await cancel_if_requested():
                return
            evaluation = evaluate_page_against_baseline(db=db, site=site, artifact=artifact)

            security_report = None
            if site.security_check_policy != "disabled":
                current_html = _read_security_html(artifact.raw_html_path)
                baseline_expected = not evaluation.is_baseline_created and bool(
                    evaluation.baseline_raw_html_path or evaluation.baseline_content_hash
                )
                baseline_html = (
                    _read_security_html(evaluation.baseline_raw_html_path)
                    if baseline_expected else None
                )
                security_report = check_page_security(
                    policy=site.security_check_policy,
                    page_url=artifact.page_url,
                    current_html=current_html,
                    baseline_html=baseline_html,
                    baseline_unavailable=baseline_expected and baseline_html is None,
                )
                if security_report and security_report["fallback_required"]:
                    if await cancel_if_requested():
                        return
                    try:
                        security_analysis = await analyze_security_with_qwen(
                            page_url=artifact.page_url, report=security_report,
                            current_html=current_html, baseline_html=baseline_html,
                        )
                        security_report["fallback_verdict"] = security_analysis.verdict
                        security_report["fallback_reasons"] = security_analysis.reasons
                        if site.security_check_policy in ("autonomous", "autonomous_evidence_only") and security_analysis.verdict == "SUSPICIOUS":
                            security_report["force_suspicious"] = True
                    except Exception as exc:
                        logger.exception("Fallback security fallito per %s [%s]", artifact.page_url, artifact.language)
                        security_report["fallback_error"] = type(exc).__name__
                        security_report["fallback_reasons"] = ["Fallback security non disponibile: revisione manuale."]
                        if site.security_check_policy in ("autonomous", "autonomous_evidence_only"):
                            security_report["force_suspicious"] = True
                    if await cancel_if_requested():
                        return
                logger.info(
                    "Security scan=%s pagina=%s policy=%s forcing=%s",
                    scan.id, artifact.page_url, site.security_check_policy,
                    bool(security_report and security_report["force_suspicious"]),
                )

            llm_verdict: str | None = None
            llm_risk_score: int | None = None
            llm_reasoning: str | None = None
            llm_anomalies: list[str] | None = None

            security_needs_semantic = bool(
                security_report and site.security_check_policy == "evidence_only"
                and (security_report["severe"] or security_report["requires_review_with_removals"])
            )
            semantic_invoked = evaluation.should_invoke_llm or security_needs_semantic
            if semantic_invoked:
                if await cancel_if_requested():
                    return
                is_random_comparison = artifact.language != reference_language
                llm_analysis = await analyze_with_qwen(
                    site_name=site.name,
                    root_url=site.root_url,
                    page_url=artifact.page_url,
                    language=artifact.language,
                    reference_language=reference_language,
                    normalized_text=artifact.normalized_text,
                    raw_html_path=artifact.raw_html_path,
                    consider_suspicious_with_anomalies=site.consider_suspicious_with_anomalies,
                    diff_ratio=evaluation.diff_ratio,
                    visual_diff_distance=evaluation.visual_diff_distance,
                    new_external_domains=evaluation.new_external_domains,
                    site_context_description=site.context_description or "",
                    diff_patch_text=evaluation.diff_patch_text,
                    is_initial_cloaking_check=evaluation.is_baseline_created,
                    is_random_language_comparison=is_random_comparison,
                    security_evidence=security_report,
                )
                llm_verdict = llm_analysis.verdict
                llm_risk_score = llm_analysis.risk_score
                llm_reasoning = llm_analysis.reasoning
                llm_anomalies = llm_analysis.anomalies
                if await cancel_if_requested():
                    return

            if security_report and security_report["severe"]:
                policy = site.security_check_policy
                original_semantic_verdict = llm_verdict
                if semantic_invoked:
                    security_report["semantic_llm_verdict"] = original_semantic_verdict

                if policy == "autonomous_evidence_only":
                    security_report["severe_override"] = True
                    security_report["llm_override_reason"] = (
                        "Evidenza security grave: la policy impone almeno SUSPICIOUS; "
                        "DEFACED mantiene la priorità."
                    )
                    security_report["force_suspicious"] = True
                    if original_semantic_verdict != "DEFACED":
                        llm_verdict = "SUSPICIOUS"
                        llm_risk_score = 100
                        explanation = (
                            "Verdetto SUSPICIOUS imposto da un'evidenza security grave; "
                            "non è una decisione del modello semantico."
                        )
                        llm_reasoning = (
                            f"{llm_reasoning} {explanation}".strip()
                            if llm_reasoning
                            else explanation
                        )
                elif policy == "severe_only_llm":
                    fallback_verdict = security_report.get("fallback_verdict")
                    fallback_failed = bool(security_report.get("fallback_error"))
                    if original_semantic_verdict == "DEFACED":
                        llm_verdict = "DEFACED"
                        explanation = (
                            "DEFACED del modello semantico mantenuto; l'esito del fallback "
                            "security è conservato separatamente."
                        )
                    elif fallback_failed or fallback_verdict not in {"CLEAN", "SUSPICIOUS"}:
                        llm_verdict = "SUSPICIOUS"
                        llm_risk_score = 100
                        security_report["requires_review"] = True
                        security_report["requires_review_with_removals"] = True
                        explanation = (
                            "Evidenza security grave: il fallback security non ha prodotto "
                            "un verdetto valido; SUSPICIOUS imposto in modalità fail-closed."
                        )
                    else:
                        llm_verdict = "COHERENT" if fallback_verdict == "CLEAN" else "SUSPICIOUS"
                        llm_risk_score = 0 if llm_verdict == "COHERENT" else 100
                        explanation = (
                            "Verdetto determinato dal fallback security per evidenza grave: "
                            f"{fallback_verdict}."
                        )
                    llm_reasoning = (
                        f"{llm_reasoning} {explanation}".strip()
                        if llm_reasoning
                        else explanation
                    )

            page_result = ScanPageResult(
                scan_id=scan.id,
                page_url=artifact.page_url,
                language=artifact.language,
                simulated_agent=artifact.simulated_agent,
                simulated_referer=artifact.simulated_referer,
                http_status=artifact.http_status,
                is_baseline_created=evaluation.is_baseline_created,
                heuristic_changed=evaluation.heuristic_changed,
                diff_ratio=evaluation.diff_ratio,
                visual_diff_distance=evaluation.visual_diff_distance,
                llm_invoked=semantic_invoked,
                llm_verdict=llm_verdict,
                llm_risk_score=llm_risk_score,
                llm_reasoning=llm_reasoning,
                llm_anomalies=llm_anomalies,
                security_check=security_report,
                raw_html_path=artifact.raw_html_path,
                normalized_text_path=artifact.normalized_text_path,
                screenshot_path=artifact.screenshot_path,
                diff_patch_path=evaluation.diff_patch_path,
                baseline_screenshot_path=evaluation.baseline_screenshot_path,
                baseline_raw_html_path=evaluation.baseline_raw_html_path,
                baseline_normalized_text_path=evaluation.baseline_normalized_text_path,
                baseline_content_hash=evaluation.baseline_content_hash,
                baseline_updated_at=evaluation.baseline_updated_at,
                baseline_approved_by=evaluation.baseline_approved_by,
                created_at=utcnow(),
            )
            db.add(page_result)
            if artifact.language not in scan.languages_used:
                scan.languages_used.append(artifact.language)
            severe_clean_fallback = bool(
                security_report
                and site.security_check_policy == "severe_only_llm"
                and security_report["severe"]
                and security_report.get("fallback_verdict") == "CLEAN"
                and not security_report.get("fallback_error")
                and llm_verdict == "COHERENT"
            )
            if (
                site.save_coherent_as_baseline
                and (evaluation.should_invoke_llm or severe_clean_fallback)
                and llm_verdict == "COHERENT"
                and not (security_report and security_report["force_suspicious"])
                and not evaluation.is_baseline_created
            ):
                save_static_baseline(db, site, page_result, artifact.normalized_text, "auto-coherent")
                page_result.baseline_promoted = True
            created_results.append(page_result)

            scan.pages_scanned = len(created_results)
            scan.overall_verdict = compute_overall_verdict(created_results)
            db.commit()

        if await cancel_if_requested():
            return

        now = utcnow()
        scan.status = "COMPLETED"
        scan.overall_verdict = compute_overall_verdict(created_results)
        scan.pages_scanned = len(created_results)
        scan.finished_at = now
        site.last_scan_at = now
        cfg = get_settings()
        if cfg.ENVIRONMENT == "development":
            await _notify_scan_if_needed(db, site, scan, created_results)
            db.commit()
        else:
            db.commit()
            await _notify_scan_if_needed(db, site, scan, created_results)
            try:
                db.commit()
            except Exception:
                db.rollback()
                logger.exception("Salvataggio notifica fallito per scansione completata %s.", scan_id)

    except Exception as exc:
        logger.exception("Unhandled error during scan execution %s: %s", scan_id, exc)
        db.rollback()
        failed_scan = db.execute(
            select(ScanExecution).where(ScanExecution.id == scan_id)
        ).scalar_one_or_none()
        if failed_scan is not None:
            failed_scan.status = "FAILED"
            failed_scan.overall_verdict = "ALERT"
            failed_scan.error_message = str(exc)
            failed_scan.finished_at = utcnow()
            failed_site = db.get(MonitoredSite, failed_scan.site_id)
            if failed_site is not None:
                await _notify_scan_if_needed(db, failed_site, failed_scan)
            db.commit()
    finally:
        if ACTIVE_SCAN_CANCEL_EVENTS.get(scan_id) is cancel_event:
            ACTIVE_SCAN_CANCEL_EVENTS.pop(scan_id, None)
        db.close()