"""Pydantic schemas for MonitoredSite CRUD, locale options, and scan trigger operations."""

from datetime import datetime
from typing import Literal

from apscheduler.triggers.cron import CronTrigger
from pydantic import BaseModel, ConfigDict, Field, computed_field, field_validator, model_validator

from app.core.config import get_scheduler_timezone
from app.core.locales import (
    DEFAULT_RANDOM_LANGUAGES_COUNT,
    DEFAULT_STATIC_LANGUAGE,
    is_supported_locale,
)
from app.services.crawler import normalize_fixed_pages, normalize_never_monitor_pages


def _validate_cron_fields(
    minute: str, hour: str, day: str, month: str, day_of_week: str,
) -> tuple[str, str, str, str, str]:
    values = tuple(value.strip() for value in (minute, hour, day, month, day_of_week))
    if not all(values):
        raise ValueError("I campi cron non possono essere vuoti.")
    try:
        scheduler_timezone = get_scheduler_timezone()
        trigger = CronTrigger(
            minute=values[0], hour=values[1], day=values[2], month=values[3],
            day_of_week=values[4], timezone=scheduler_timezone,
        )
        next_fire = trigger.get_next_fire_time(None, datetime.now(scheduler_timezone))
    except (ValueError, OverflowError, OSError) as exc:
        raise ValueError(f"Pianificazione cron non valida: {exc}") from exc
    if next_fire is None:
        raise ValueError("Pianificazione cron senza date di esecuzione valide.")
    return values


class LocaleOption(BaseModel):
    """Supported BCP-47 language-region option for site static reference language."""

    code: str
    label: str


class SiteBase(BaseModel):
    """Shared validation attributes for monitored websites."""

    name: str = Field(..., min_length=2, max_length=150)
    root_url: str = Field(..., min_length=8, max_length=500)
    context_description: str = Field(default="", max_length=2000)
    static_language: str = Field(
        default=DEFAULT_STATIC_LANGUAGE, min_length=2, max_length=16
    )
    random_languages_count: int = Field(
        default=DEFAULT_RANDOM_LANGUAGES_COUNT, ge=0, le=50
    )
    simulated_agents_count: int = Field(default=1, ge=0, le=20)
    simulated_referers_count: int = Field(default=1, ge=0, le=20)
    save_coherent_as_baseline: bool = Field(default=False)
    consider_suspicious_with_anomalies: bool = Field(default=True)
    security_check_policy: Literal["disabled", "evidence_only", "severe_only_llm", "autonomous", "autonomous_evidence_only"] = "autonomous_evidence_only"
    evaluate_random_languages_with_llm: bool = Field(default=True)
    is_active: bool = Field(default=True)
    scan_interval_minutes: int = Field(default=60, ge=1, le=10080)
    cron_minute: str = Field(default="0", min_length=1, max_length=64)
    cron_hour: str = Field(default="*", min_length=1, max_length=64)
    cron_day: str = Field(default="*", min_length=1, max_length=64)
    cron_month: str = Field(default="*", min_length=1, max_length=64)
    cron_day_of_week: str = Field(default="*", min_length=1, max_length=64)
    max_pages: int = Field(default=15, ge=0, le=200)
    fixed_pages: list[str] = Field(default_factory=list, max_length=100)
    never_monitor_pages: list[str] = Field(default_factory=list, max_length=100)
    notification_list_id: int | None = Field(default=None, ge=1)
    crawl_depth: int = Field(default=2, ge=0, le=5)
    diff_threshold: float = Field(default=2.0, ge=0.0, le=100.0)
    phash_threshold: int = Field(default=8, ge=0, le=64)

    @field_validator("cron_minute", "cron_hour", "cron_day", "cron_month", "cron_day_of_week", mode="before")
    @classmethod
    def strip_cron_fields(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value

    @model_validator(mode="after")
    def validate_cron(self) -> "SiteBase":
        _validate_cron_fields(self.cron_minute, self.cron_hour, self.cron_day, self.cron_month, self.cron_day_of_week)
        return self

    @field_validator("root_url")
    @classmethod
    def validate_http_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        if not (cleaned.startswith("http://") or cleaned.startswith("https://")):
            raise ValueError("root_url must start with http:// or https://")
        return cleaned

    @field_validator("static_language")
    @classmethod
    def validate_static_language(cls, value: str) -> str:
        cleaned = value.strip()
        if not is_supported_locale(cleaned):
            raise ValueError(f"Unsupported BCP-47 locale code: '{value}'")
        return cleaned

    @model_validator(mode="after")
    def validate_fixed_pages(self) -> "SiteBase":
        self.fixed_pages = normalize_fixed_pages(self.root_url, self.fixed_pages)
        self.never_monitor_pages = normalize_never_monitor_pages(
            self.root_url, self.never_monitor_pages
        )
        return self


class SiteCreate(SiteBase):
    """Payload to register a new institutional site."""


class SiteUpdate(BaseModel):
    """Payload to partially update an existing monitored site."""

    name: str | None = Field(default=None, min_length=2, max_length=150)
    root_url: str | None = Field(default=None, min_length=8, max_length=500)
    context_description: str | None = Field(default=None, max_length=2000)
    static_language: str | None = Field(default=None, min_length=2, max_length=16)
    random_languages_count: int | None = Field(default=None, ge=0, le=50)
    simulated_agents_count: int | None = Field(default=None, ge=0, le=20)
    simulated_referers_count: int | None = Field(default=None, ge=0, le=20)
    save_coherent_as_baseline: bool | None = None
    consider_suspicious_with_anomalies: bool | None = None
    security_check_policy: Literal["disabled", "evidence_only", "severe_only_llm", "autonomous", "autonomous_evidence_only"] | None = None
    evaluate_random_languages_with_llm: bool | None = None
    is_active: bool | None = None
    scan_interval_minutes: int | None = Field(default=None, ge=1, le=10080)
    cron_minute: str | None = Field(default=None, min_length=1, max_length=64)
    cron_hour: str | None = Field(default=None, min_length=1, max_length=64)
    cron_day: str | None = Field(default=None, min_length=1, max_length=64)
    cron_month: str | None = Field(default=None, min_length=1, max_length=64)
    cron_day_of_week: str | None = Field(default=None, min_length=1, max_length=64)
    max_pages: int | None = Field(default=None, ge=0, le=200)
    fixed_pages: list[str] | None = Field(default=None, max_length=100)
    never_monitor_pages: list[str] | None = Field(default=None, max_length=100)
    notification_list_id: int | None = Field(default=None, ge=1)
    crawl_depth: int | None = Field(default=None, ge=0, le=5)
    diff_threshold: float | None = Field(default=None, ge=0.0, le=100.0)
    phash_threshold: int | None = None

    @field_validator("cron_minute", "cron_hour", "cron_day", "cron_month", "cron_day_of_week", mode="before")
    @classmethod
    def strip_optional_cron_fields(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value

    @model_validator(mode="after")
    def validate_optional_cron(self) -> "SiteUpdate":
        for field in ("cron_minute", "cron_hour", "cron_day", "cron_month", "cron_day_of_week"):
            value = getattr(self, field)
            if value is not None:
                try:
                    CronTrigger(
                        **{field.removeprefix("cron_"): value},
                        timezone=get_scheduler_timezone(),
                    )
                except ValueError as exc:
                    raise ValueError(f"Campo {field} non valido: {exc}") from exc
        return self

    @field_validator("root_url")
    @classmethod
    def validate_optional_http_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip().rstrip("/")
        if not (cleaned.startswith("http://") or cleaned.startswith("https://")):
            raise ValueError("root_url must start with http:// or https://")
        return cleaned

    @field_validator("static_language")
    @classmethod
    def validate_optional_static_language(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not is_supported_locale(cleaned):
            raise ValueError(f"Unsupported BCP-47 locale code: '{value}'")
        return cleaned


class SiteResponse(SiteBase):
    """Site representation enriched with latest scan execution telemetry."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    notification_list_name: str | None = None
    last_scan_at: datetime | None = None
    created_at: datetime
    last_scan_id: int | None = None
    last_scan_status: str | None = None
    last_scan_has_notification_preview: bool = False
    last_overall_verdict: str | None = None
    last_pages_scanned: int | None = None

    @computed_field
    @property
    def cron_expression(self) -> str:
        return f"{self.cron_minute} {self.cron_hour} {self.cron_day} {self.cron_month} {self.cron_day_of_week}"


class ScanTriggerResponse(BaseModel):
    """Immediate response returned when a scan is dispatched in background."""

    scan_id: int
    site_id: int
    status: str
    triggered_by: str
    languages_used: list[str]
    static_language: str
    random_languages_count: int
    simulated_agents_count: int
    simulated_referers_count: int
    message: str


class ScanStopResponse(BaseModel):
    """Response returned when a running site scan is cancelled."""

    scan_id: int
    site_id: int
    status: str
    message: str


class CleanupHistoryRequest(BaseModel):
    """Request to remove all eligible site history or a selected subset."""

    mode: Literal["all", "selected"]
    scan_ids: list[int] | None = Field(default=None, max_length=5000)

    @model_validator(mode="after")
    def validate_scan_ids(self) -> "CleanupHistoryRequest":
        if self.mode == "selected":
            if not self.scan_ids:
                raise ValueError("scan_ids è obbligatorio per la modalità selected.")
            if len(set(self.scan_ids)) != len(self.scan_ids):
                raise ValueError("scan_ids non può contenere duplicati.")
        elif self.scan_ids:
            raise ValueError("scan_ids non è ammesso per la modalità all.")
        return self


class CleanupSelectionItem(BaseModel):
    """Eligibility and reason for a scan in the site-wide history selector."""

    scan_id: int
    status: str
    selectable: bool
    reason: str | None = None


class CleanupSelectionResponse(BaseModel):
    """All scan IDs and cleanup eligibility for cross-page selection."""

    site_id: int
    items: list[CleanupSelectionItem]


class CleanupHistoryResponse(BaseModel):
    """Counts for a history cleanup request."""

    site_id: int
    mode: Literal["all", "selected"]
    requested: int
    deleted: int
    skipped_protected: int
    skipped_running: int
    protected_pages: int


class DeleteBaselinesResponse(BaseModel):
    """Counts for removing the current baselines of a site."""

    site_id: int
    deleted_count: int
    pages_count: int
    scans_unchanged: int
    remaining_baselines: int