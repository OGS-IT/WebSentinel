"""Scan orchestration service coordinating multi-language crawling, Tier 1 diff, and Tier 2 Qwen."""

import logging

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import SessionLocal
from app.core.locales import DEFAULT_STATIC_LANGUAGE
from app.models.domain import MonitoredSite, ScanExecution, ScanPageResult, utcnow
from app.services.crawler import crawl_site, select_scan_languages
from app.services.detector import evaluate_page_against_baseline
from app.services.llm_analyzer import analyze_with_qwen

logger = logging.getLogger(__name__)


def compute_overall_verdict(page_results: list[ScanPageResult]) -> str:
    """Aggregate individual page results into CLEAN | WARNING | ALERT."""
    has_warning = False
    for res in page_results:
        if res.llm_verdict == "DEFACED":
            return "ALERT"
        if res.llm_verdict == "SUSPICIOUS":
            has_warning = True
        elif res.heuristic_changed and res.llm_verdict != "COHERENT":
            has_warning = True
    return "WARNING" if has_warning else "CLEAN"


def create_scan_execution(
    db: Session,
    site: MonitoredSite,
    triggered_by: str = "manual",
) -> ScanExecution:
    """Create and persist a RUNNING ScanExecution record so callers immediately get scan_id."""
    languages = select_scan_languages(
        static_language=site.static_language,
        random_languages_count=site.random_languages_count,
    )
    scan = ScanExecution(
        site_id=site.id,
        triggered_by=triggered_by,
        status="RUNNING",
        overall_verdict="CLEAN",
        languages_used=languages,
        pages_scanned=0,
        started_at=utcnow(),
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


async def execute_scan_background(scan_id: int) -> None:
    """Run the complete two-tier detection pipeline asynchronously for a ScanExecution."""
    db = SessionLocal()
    try:
        scan = db.execute(
            select(ScanExecution).where(ScanExecution.id == scan_id)
        ).scalar_one_or_none()
        if scan is None:
            logger.error("ScanExecution %s not found; aborting background scan.", scan_id)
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

        reference_language = (
            str(site.static_language or DEFAULT_STATIC_LANGUAGE).strip()
            or DEFAULT_STATIC_LANGUAGE
        )
        languages = list(
            scan.languages_used
            or select_scan_languages(
                static_language=reference_language,
                random_languages_count=site.random_languages_count,
            )
        )
        artifacts = await crawl_site(
            site_id=site.id,
            scan_id=scan.id,
            root_url=site.root_url,
            max_pages=site.max_pages,
            crawl_depth=site.crawl_depth,
            languages=languages,
        )

        created_results: list[ScanPageResult] = []
        for artifact in artifacts:
            evaluation = evaluate_page_against_baseline(db=db, site=site, artifact=artifact)

            llm_verdict: str | None = None
            llm_risk_score: int | None = None
            llm_reasoning: str | None = None
            llm_anomalies: list[str] | None = None

            if evaluation.should_invoke_llm:
                is_random_comparison = artifact.language != reference_language
                llm_analysis = await analyze_with_qwen(
                    site_name=site.name,
                    root_url=site.root_url,
                    page_url=artifact.page_url,
                    language=artifact.language,
                    reference_language=reference_language,
                    normalized_text=artifact.normalized_text,
                    diff_ratio=evaluation.diff_ratio,
                    visual_diff_distance=evaluation.visual_diff_distance,
                    new_external_domains=evaluation.new_external_domains,
                    site_context_description=site.context_description or "",
                    diff_patch_text=evaluation.diff_patch_text,
                    is_initial_cloaking_check=evaluation.is_baseline_created,
                    is_random_language_comparison=is_random_comparison,
                )
                llm_verdict = llm_analysis.verdict
                llm_risk_score = llm_analysis.risk_score
                llm_reasoning = llm_analysis.reasoning
                llm_anomalies = llm_analysis.anomalies

            page_result = ScanPageResult(
                scan_id=scan.id,
                page_url=artifact.page_url,
                language=artifact.language,
                http_status=artifact.http_status,
                is_baseline_created=evaluation.is_baseline_created,
                heuristic_changed=evaluation.heuristic_changed,
                diff_ratio=evaluation.diff_ratio,
                visual_diff_distance=evaluation.visual_diff_distance,
                llm_invoked=evaluation.should_invoke_llm,
                llm_verdict=llm_verdict,
                llm_risk_score=llm_risk_score,
                llm_reasoning=llm_reasoning,
                llm_anomalies=llm_anomalies,
                raw_html_path=artifact.raw_html_path,
                normalized_text_path=artifact.normalized_text_path,
                screenshot_path=artifact.screenshot_path,
                diff_patch_path=evaluation.diff_patch_path,
                created_at=utcnow(),
            )
            db.add(page_result)
            created_results.append(page_result)

            scan.pages_scanned = len(created_results)
            scan.overall_verdict = compute_overall_verdict(created_results)
            db.commit()

        now = utcnow()
        scan.status = "COMPLETED"
        scan.overall_verdict = compute_overall_verdict(created_results)
        scan.pages_scanned = len(created_results)
        scan.finished_at = now
        site.last_scan_at = now
        db.commit()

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
            db.commit()
    finally:
        db.close()