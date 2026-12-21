"""Pydantic schemas for ScanExecution, ScanPageResult, and baseline approval."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class ScanPageResultResponse(BaseModel):
    """Detailed per-page, per-language analysis outcome."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    scan_id: int
    page_url: str
    language: str
    simulated_agent: str | None = None
    simulated_referer: str | None = None
    is_static_language: bool = True
    compared_baseline_language: str | None = None
    http_status: int | None = None
    is_baseline_created: bool
    baseline_promoted: bool = False
    heuristic_changed: bool
    diff_ratio: float
    visual_diff_distance: int | None = None
    llm_invoked: bool
    llm_verdict: str | None = None
    llm_risk_score: int | None = None
    llm_reasoning: str | None = None
    llm_anomalies: list[str] | None = None
    security_check: dict[str, Any] | None = None
    final_verdict: str | None = None
    raw_html_path: str
    normalized_text_path: str
    screenshot_path: str
    diff_patch_path: str | None = None
    baseline_screenshot_path: str | None = None
    baseline_raw_html_path: str | None = None
    baseline_normalized_text_path: str | None = None
    baseline_content_hash: str | None = None
    baseline_approved_by: str | None = None
    has_baseline: bool = False
    baseline_updated_at: datetime | None = None
    created_at: datetime


class ScanSummaryResponse(BaseModel):
    """Summary entry for a scan execution in paginated site history."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    site_id: int
    triggered_by: str
    status: str
    overall_verdict: str
    languages_used: list[str]
    site_static_language: str | None = None
    random_languages_count: int | None = None
    simulated_agents_count: int | None = None
    simulated_referers_count: int | None = None
    unique_languages_count: int | None = None
    unique_agents_count: int | None = None
    unique_referers_count: int | None = None
    simulated_agents: list[dict[str, str]] | None = None
    simulated_referers: list[dict[str, str]] | None = None
    pages_scanned: int
    started_at: datetime
    finished_at: datetime | None = None
    error_message: str | None = None
    has_notification_preview: bool = False


class PaginatedScansResponse(BaseModel):
    """Paginated list of scan executions for a monitored site."""

    site_id: int
    site_name: str
    site_root_url: str
    page: int
    page_size: int
    total: int
    items: list[ScanSummaryResponse]


class ScanDetailResponse(ScanSummaryResponse):
    """Full scan execution detail including all page/language inspection records."""

    site_name: str
    site_root_url: str
    page_results: list[ScanPageResultResponse]


class ScanNotificationPreviewResponse(BaseModel):
    """HTML email notification preview generated in development environment."""

    scan_id: int
    site_id: int
    site_name: str
    overall_verdict: str
    subject: str
    recipients: list[str]
    html_body: str
    text_body: str = ""


class BaselineApproveResponse(BaseModel):
    """Confirmation payload after promoting a page scan result to the new baseline."""

    baseline_id: int
    site_id: int
    page_url: str
    language: str
    content_hash: str
    approved_by: str
    updated_at: datetime
    message: str