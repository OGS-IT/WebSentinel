"""Pydantic schemas for MonitoredSite CRUD and scan trigger operations."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator


class SiteBase(BaseModel):
    """Shared validation attributes for monitored websites."""

    name: str = Field(..., min_length=2, max_length=150)
    root_url: str = Field(..., min_length=8, max_length=500)
    context_description: str = Field(default="", max_length=2000)
    evaluate_random_languages_with_llm: bool = Field(default=True)
    is_active: bool = Field(default=True)
    scan_interval_minutes: int = Field(default=60, ge=5, le=10080)
    max_pages: int = Field(default=15, ge=1, le=200)
    crawl_depth: int = Field(default=2, ge=0, le=5)
    diff_threshold: float = Field(default=2.0, ge=0.0, le=100.0)

    @field_validator("root_url")
    @classmethod
    def validate_http_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        if not (cleaned.startswith("http://") or cleaned.startswith("https://")):
            raise ValueError("root_url must start with http:// or https://")
        return cleaned


class SiteCreate(SiteBase):
    """Payload to register a new institutional site."""


class SiteUpdate(BaseModel):
    """Payload to partially update an existing monitored site."""

    name: str | None = Field(default=None, min_length=2, max_length=150)
    root_url: str | None = Field(default=None, min_length=8, max_length=500)
    context_description: str | None = Field(default=None, max_length=2000)
    evaluate_random_languages_with_llm: bool | None = None
    is_active: bool | None = None
    scan_interval_minutes: int | None = Field(default=None, ge=5, le=10080)
    max_pages: int | None = Field(default=None, ge=1, le=200)
    crawl_depth: int | None = Field(default=None, ge=0, le=5)
    diff_threshold: float | None = Field(default=None, ge=0.0, le=100.0)

    @field_validator("root_url")
    @classmethod
    def validate_optional_http_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip().rstrip("/")
        if not (cleaned.startswith("http://") or cleaned.startswith("https://")):
            raise ValueError("root_url must start with http:// or https://")
        return cleaned


class SiteResponse(SiteBase):
    """Site representation enriched with latest scan execution telemetry."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    last_scan_at: datetime | None = None
    created_at: datetime
    last_scan_id: int | None = None
    last_scan_status: str | None = None
    last_overall_verdict: str | None = None
    last_pages_scanned: int | None = None


class ScanTriggerResponse(BaseModel):
    """Immediate response returned when a scan is dispatched in background."""

    scan_id: int
    site_id: int
    status: str
    triggered_by: str
    languages_used: list[str]
    message: str
