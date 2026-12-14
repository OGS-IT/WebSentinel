"""Tier 1 Heuristic Diff Engine: SHA-256, SequenceMatcher, unified_diff, external domains, and pHash."""

import difflib
import hashlib
import logging
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

import imagehash
from PIL import Image
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.locales import DEFAULT_STATIC_LANGUAGE
from app.models.domain import MonitoredSite, PageBaseline, ScanPageResult, utcnow
from app.services.crawler import CrawledPageArtifact

logger = logging.getLogger(__name__)


@dataclass
class HeuristicEvaluation:
    """Outcome of Tier 1 comparison between a captured page and its static reference baseline."""

    is_baseline_created: bool = False
    heuristic_changed: bool = False
    diff_ratio: float = 0.0
    visual_diff_distance: int | None = None
    diff_patch_path: str | None = None
    diff_patch_text: str | None = None
    new_external_domains: list[str] = field(default_factory=list)
    should_invoke_llm: bool = False
    llm_trigger_reason: str | None = None
    baseline_screenshot_path: str | None = None
    baseline_raw_html_path: str | None = None
    baseline_normalized_text_path: str | None = None
    baseline_content_hash: str | None = None
    baseline_updated_at: datetime | None = None
    baseline_approved_by: str | None = None


def compute_sha256(text: str) -> str:
    """Return hex-encoded SHA-256 digest of normalized text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _baseline_snapshot(baseline: PageBaseline | None) -> dict[str, str | datetime | None]:
    if baseline is None:
        return {
            "baseline_screenshot_path": None,
            "baseline_raw_html_path": None,
            "baseline_normalized_text_path": None,
            "baseline_content_hash": None,
            "baseline_updated_at": None,
            "baseline_approved_by": None,
        }
    return {
        "baseline_screenshot_path": baseline.screenshot_path,
        "baseline_raw_html_path": baseline.raw_html_path,
        "baseline_normalized_text_path": baseline.normalized_text_path,
        "baseline_content_hash": baseline.content_hash,
        "baseline_updated_at": baseline.updated_at,
        "baseline_approved_by": baseline.approved_by,
    }


def save_static_baseline(
    db: Session, site: MonitoredSite, result: ScanPageResult, normalized_text: str, approved_by: str,
) -> PageBaseline:
    """Stage a static-language baseline; the caller commits it with the page result."""
    language = (site.static_language or DEFAULT_STATIC_LANGUAGE).strip() or DEFAULT_STATIC_LANGUAGE
    db.execute(select(MonitoredSite.id).where(MonitoredSite.id == site.id).with_for_update()).scalar_one()
    baseline = db.execute(
        select(PageBaseline).where(
            PageBaseline.site_id == site.id,
            PageBaseline.page_url == result.page_url,
            PageBaseline.language == language,
        ).with_for_update()
    ).scalar_one_or_none()
    if baseline is None:
        baseline = PageBaseline(site_id=site.id, page_url=result.page_url, language=language)
        db.add(baseline)
    baseline.content_hash = compute_sha256(normalized_text)
    baseline.normalized_text_path = result.normalized_text_path
    baseline.raw_html_path = result.raw_html_path
    baseline.screenshot_path = result.screenshot_path
    baseline.approved_by = approved_by
    baseline.updated_at = utcnow()
    return baseline


def extract_external_domains_from_normalized(normalized_text: str) -> set[str]:
    """Parse the [EXTERNAL_LINKS] section from normalized.txt and return unique hostnames."""
    domains: set[str] = set()
    in_section = False
    for line in normalized_text.splitlines():
        stripped = line.strip()
        if stripped == "[EXTERNAL_LINKS]":
            in_section = True
            continue
        if in_section:
            if not stripped or stripped == "(none)":
                continue
            parsed = urlparse(stripped)
            if parsed.netloc:
                domains.add(parsed.netloc.lower())
    return domains


def compute_visual_phash_distance(
    baseline_screenshot_path: str,
    current_screenshot_path: str,
) -> int | None:
    """Compute perceptual hash (pHash) Hamming distance between two PNG screenshots."""
    try:
        base_file = Path(baseline_screenshot_path)
        curr_file = Path(current_screenshot_path)
        if not base_file.exists() or not curr_file.exists():
            return None
        with Image.open(base_file) as img_base, Image.open(curr_file) as img_curr:
            hash_base = imagehash.phash(img_base)
            hash_curr = imagehash.phash(img_curr)
            return int(hash_base - hash_curr)
    except Exception as exc:
        logger.warning("Unable to compute visual pHash distance: %s", exc)
        return None


def _format_llm_trigger_reason(
    *,
    is_random_language: bool,
    language: str,
    reference_language: str,
    diff_ratio: float,
    diff_threshold: float,
    phash_threshold: int,
    visual_diff_distance: int | None,
    new_external_domains: list[str],
) -> str:
    """Describe every active trigger, including random-language baseline context."""
    detail_parts: list[str] = []
    if is_random_language:
        detail_parts.append(
            f"random_language ({language}) vs static_baseline ({reference_language})"
        )
    if diff_ratio >= diff_threshold:
        detail_parts.append(
            f"diff_ratio ({diff_ratio:.2f}%) >= threshold ({diff_threshold:.2f}%)"
        )
    if visual_diff_distance is not None and visual_diff_distance >= phash_threshold:
        detail_parts.append(f"visual_diff_distance ({visual_diff_distance}) >= {phash_threshold}")
    if new_external_domains:
        detail_parts.append(f"new_external_domains={new_external_domains}")
    return "; ".join(detail_parts)


def evaluate_page_against_baseline(
    db: Session,
    site: MonitoredSite,
    artifact: CrawledPageArtifact,
) -> HeuristicEvaluation:
    """Compare a crawled page artifact against the site's static-language PageBaseline."""
    reference_language = (
        (site.static_language or DEFAULT_STATIC_LANGUAGE).strip() or DEFAULT_STATIC_LANGUAGE
    )
    is_static_language = artifact.language == reference_language
    current_hash = compute_sha256(artifact.normalized_text)

    baseline = db.execute(
        select(PageBaseline).where(
            PageBaseline.site_id == site.id,
            PageBaseline.page_url == artifact.page_url,
            PageBaseline.language == reference_language,
        )
    ).scalar_one_or_none()

    # Case A: Static reference language
    if is_static_language:
        if baseline is None:
            db.execute(select(MonitoredSite.id).where(MonitoredSite.id == site.id).with_for_update()).scalar_one()
            baseline = db.execute(
                select(PageBaseline).where(
                    PageBaseline.site_id == site.id,
                    PageBaseline.page_url == artifact.page_url,
                    PageBaseline.language == reference_language,
                ).with_for_update()
            ).scalar_one_or_none()
        if baseline is None:
            new_baseline = PageBaseline(
                site_id=site.id,
                page_url=artifact.page_url,
                language=reference_language,
                content_hash=current_hash,
                normalized_text_path=artifact.normalized_text_path,
                raw_html_path=artifact.raw_html_path,
                screenshot_path=artifact.screenshot_path,
                approved_by="system-auto",
                updated_at=utcnow(),
            )
            db.add(new_baseline)
            db.commit()
            baseline = new_baseline

            return HeuristicEvaluation(
                is_baseline_created=True,
                heuristic_changed=False,
                diff_ratio=0.0,
                visual_diff_distance=None,
                diff_patch_path=None,
                diff_patch_text=None,
                new_external_domains=[],
                should_invoke_llm=False,
                llm_trigger_reason=None,
                **_baseline_snapshot(baseline),
            )

        baseline_text = ""
        baseline_text_file = Path(baseline.normalized_text_path)
        if baseline_text_file.exists():
            baseline_text = baseline_text_file.read_text(encoding="utf-8")

        visual_distance = compute_visual_phash_distance(
            baseline.screenshot_path, artifact.screenshot_path
        )

        if current_hash == baseline.content_hash:
            diff_ratio = 0.0
            threshold_exceeded = diff_ratio >= site.diff_threshold
            phash_exceeded = visual_distance is not None and visual_distance >= site.phash_threshold
            heuristic_changed = threshold_exceeded or phash_exceeded
            return HeuristicEvaluation(
                is_baseline_created=False,
                heuristic_changed=heuristic_changed,
                diff_ratio=diff_ratio,
                visual_diff_distance=visual_distance,
                diff_patch_path=None,
                diff_patch_text=None,
                new_external_domains=[],
                should_invoke_llm=heuristic_changed,
                llm_trigger_reason=(
                    _format_llm_trigger_reason(
                        is_random_language=False,
                        language=artifact.language,
                        reference_language=reference_language,
                        diff_ratio=diff_ratio,
                        diff_threshold=site.diff_threshold,
                        phash_threshold=site.phash_threshold,
                        visual_diff_distance=visual_distance,
                        new_external_domains=[],
                    )
                    if heuristic_changed
                    else None
                ),
                **_baseline_snapshot(baseline),
            )

        baseline_lines = baseline_text.splitlines()
        current_lines = artifact.normalized_text.splitlines()

        matcher = difflib.SequenceMatcher(None, baseline_lines, current_lines)
        similarity = matcher.ratio()
        diff_ratio = round((1.0 - similarity) * 100.0, 4)

        diff_lines = list(
            difflib.unified_diff(
                baseline_lines,
                current_lines,
                fromfile=f"baseline ({baseline.language})",
                tofile=f"current ({artifact.language})",
                lineterm="",
            )
        )
        diff_patch_text = "\n".join(diff_lines) + ("\n" if diff_lines else "")

        artifact_dir = Path(artifact.normalized_text_path).parent
        diff_patch_file = artifact_dir / "diff.patch"
        diff_patch_file.write_text(diff_patch_text, encoding="utf-8")
        diff_patch_posix = diff_patch_file.as_posix()

        baseline_domains = extract_external_domains_from_normalized(baseline_text)
        current_domains = extract_external_domains_from_normalized(artifact.normalized_text)
        new_external_domains = sorted(current_domains - baseline_domains)

        threshold_exceeded = diff_ratio >= site.diff_threshold
        phash_exceeded = visual_distance is not None and visual_distance >= site.phash_threshold
        has_new_external_domains = len(new_external_domains) > 0
        heuristic_changed = (
            threshold_exceeded or phash_exceeded or has_new_external_domains
        )

        return HeuristicEvaluation(
            is_baseline_created=False,
            heuristic_changed=heuristic_changed,
            diff_ratio=diff_ratio,
            visual_diff_distance=visual_distance,
            diff_patch_path=diff_patch_posix,
            diff_patch_text=diff_patch_text,
            new_external_domains=new_external_domains,
            should_invoke_llm=heuristic_changed,
            llm_trigger_reason=(
                _format_llm_trigger_reason(
                    is_random_language=False,
                    language=artifact.language,
                    reference_language=reference_language,
                    diff_ratio=diff_ratio,
                    diff_threshold=site.diff_threshold,
                    phash_threshold=site.phash_threshold,
                    visual_diff_distance=visual_distance,
                    new_external_domains=new_external_domains,
                )
                if heuristic_changed
                else None
            ),
            **_baseline_snapshot(baseline),
        )

    # Case B: Additional randomly sampled language (NEVER creates a PageBaseline row)
    if baseline is None:
        should_invoke = bool(site.evaluate_random_languages_with_llm)
        return HeuristicEvaluation(
            is_baseline_created=False,
            heuristic_changed=False,
            diff_ratio=0.0,
            visual_diff_distance=None,
            diff_patch_path=None,
            diff_patch_text=None,
            new_external_domains=[],
            should_invoke_llm=should_invoke,
            llm_trigger_reason="random_language_without_static_baseline"
            if should_invoke
            else None,
            **_baseline_snapshot(baseline),
        )

    baseline_text = ""
    baseline_text_file = Path(baseline.normalized_text_path)
    if baseline_text_file.exists():
        baseline_text = baseline_text_file.read_text(encoding="utf-8")

    visual_distance = compute_visual_phash_distance(
        baseline.screenshot_path, artifact.screenshot_path
    )

    if current_hash == baseline.content_hash:
        diff_ratio = 0.0
        threshold_exceeded = diff_ratio >= site.diff_threshold
        phash_exceeded = visual_distance is not None and visual_distance >= site.phash_threshold
        heuristic_changed = threshold_exceeded or phash_exceeded
        should_invoke = heuristic_changed
        return HeuristicEvaluation(
            is_baseline_created=False,
            heuristic_changed=heuristic_changed,
            diff_ratio=diff_ratio,
            visual_diff_distance=visual_distance,
            diff_patch_path=None,
            diff_patch_text=None,
            new_external_domains=[],
            should_invoke_llm=should_invoke,
            llm_trigger_reason=(
                _format_llm_trigger_reason(
                    is_random_language=True,
                    language=artifact.language,
                    reference_language=reference_language,
                    diff_ratio=diff_ratio,
                    diff_threshold=site.diff_threshold,
                    phash_threshold=site.phash_threshold,
                    visual_diff_distance=visual_distance,
                    new_external_domains=[],
                )
                if should_invoke
                else None
            ),
            **_baseline_snapshot(baseline),
        )

    baseline_lines = baseline_text.splitlines()
    current_lines = artifact.normalized_text.splitlines()

    matcher = difflib.SequenceMatcher(None, baseline_lines, current_lines)
    similarity = matcher.ratio()
    diff_ratio = round((1.0 - similarity) * 100.0, 4)

    diff_lines = list(
        difflib.unified_diff(
            baseline_lines,
            current_lines,
            fromfile=f"baseline ({reference_language})",
            tofile=f"current ({artifact.language})",
            lineterm="",
        )
    )
    diff_patch_text = "\n".join(diff_lines) + ("\n" if diff_lines else "")

    artifact_dir = Path(artifact.normalized_text_path).parent
    diff_patch_file = artifact_dir / "diff.patch"
    diff_patch_file.write_text(diff_patch_text, encoding="utf-8")
    diff_patch_posix = diff_patch_file.as_posix()

    baseline_domains = extract_external_domains_from_normalized(baseline_text)
    current_domains = extract_external_domains_from_normalized(artifact.normalized_text)
    new_external_domains = sorted(current_domains - baseline_domains)

    threshold_exceeded = diff_ratio >= site.diff_threshold
    phash_exceeded = visual_distance is not None and visual_distance >= site.phash_threshold
    has_new_external_domains = len(new_external_domains) > 0
    heuristic_changed = (
        threshold_exceeded or phash_exceeded or has_new_external_domains
    )

    should_invoke = threshold_exceeded or phash_exceeded or bool(
        has_new_external_domains and site.evaluate_random_languages_with_llm
    )

    return HeuristicEvaluation(
        is_baseline_created=False,
        heuristic_changed=heuristic_changed,
        diff_ratio=diff_ratio,
        visual_diff_distance=visual_distance,
        diff_patch_path=diff_patch_posix,
        diff_patch_text=diff_patch_text,
        new_external_domains=new_external_domains,
                should_invoke_llm=should_invoke,
                llm_trigger_reason=(
                    _format_llm_trigger_reason(
                        is_random_language=True,
                        language=artifact.language,
                        reference_language=reference_language,
                        diff_ratio=diff_ratio,
                        diff_threshold=site.diff_threshold,
                        phash_threshold=site.phash_threshold,
                        visual_diff_distance=visual_distance,
                        new_external_domains=new_external_domains,
                    )
                    if should_invoke
                    else None
                ),
                **_baseline_snapshot(baseline),
            )
