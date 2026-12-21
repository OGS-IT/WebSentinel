"""SQLAlchemy 2.0 domain models compatible with MySQL 8+ and MariaDB 13+ (utf8mb4/InnoDB)."""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.dialects.mysql import MEDIUMTEXT

from app.core.database import Base


def utcnow() -> datetime:
    """Return naive UTC datetime for consistent MySQL/MariaDB DATETIME storage."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


MYSQL_TABLE_ARGS: dict[str, str] = {
    "mysql_engine": "InnoDB",
    "mysql_charset": "utf8mb4",
    "mysql_collate": "utf8mb4_unicode_ci",
}


class SchemaVersion(Base):
    """Tracks applied database schema revisions for deterministic incremental migrations."""

    __tablename__ = "schema_versions"
    __table_args__ = MYSQL_TABLE_ARGS

    version: Mapped[int] = mapped_column(
        Integer, primary_key=True, autoincrement=False
    )
    description: Mapped[str] = mapped_column(String(255), nullable=False)
    applied_at: Mapped[datetime] = mapped_column(
        DateTime, default=utcnow, nullable=False
    )


class DistributionList(Base):
    """Email distribution list for scan anomaly notifications."""

    __tablename__ = "distribution_lists"
    __table_args__ = MYSQL_TABLE_ARGS

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(150), unique=True, index=True, nullable=False)
    description: Mapped[str] = mapped_column(String(1000), nullable=False, default="")
    recipients: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=utcnow, onupdate=utcnow, nullable=False
    )
    sites: Mapped[list["MonitoredSite"]] = relationship(
        "MonitoredSite", back_populates="notification_list", passive_deletes="all"
    )


class MonitoredSite(Base):
    """Institutional website or data exchange portal configured for anti-defacement monitoring."""

    __tablename__ = "monitored_sites"
    __table_args__ = MYSQL_TABLE_ARGS

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    root_url: Mapped[str] = mapped_column(
        String(500), unique=True, index=True, nullable=False
    )
    context_description: Mapped[str] = mapped_column(
        String(2000), nullable=False, default=""
    )
    static_language: Mapped[str] = mapped_column(
        String(16), nullable=False, default="en-US"
    )
    random_languages_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=2
    )
    simulated_agents_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    simulated_referers_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    save_coherent_as_baseline: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    consider_suspicious_with_anomalies: Mapped[bool] = mapped_column(
        Boolean, default=True, server_default="1", nullable=False
    )
    security_check_policy: Mapped[str] = mapped_column(
        String(32), default="autonomous_evidence_only", server_default="autonomous_evidence_only", nullable=False
    )
    evaluate_random_languages_with_llm: Mapped[bool] = mapped_column(
        Boolean, default=True, nullable=False
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    scan_interval_minutes: Mapped[int] = mapped_column(
        Integer, default=60, nullable=False
    )
    cron_minute: Mapped[str] = mapped_column(String(64), nullable=False, default="0")
    cron_hour: Mapped[str] = mapped_column(String(64), nullable=False, default="*")
    cron_day: Mapped[str] = mapped_column(String(64), nullable=False, default="*")
    cron_month: Mapped[str] = mapped_column(String(64), nullable=False, default="*")
    cron_day_of_week: Mapped[str] = mapped_column(String(64), nullable=False, default="*")
    max_pages: Mapped[int] = mapped_column(Integer, default=15, nullable=False)
    fixed_pages: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    never_monitor_pages: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    notification_list_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("distribution_lists.id", ondelete="RESTRICT"),
        nullable=True, index=True,
    )
    crawl_depth: Mapped[int] = mapped_column(Integer, default=2, nullable=False)
    diff_threshold: Mapped[float] = mapped_column(Float, default=2.0, nullable=False)

    phash_threshold: Mapped[int] = mapped_column(Integer, default=8, nullable=False)
    last_scan_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=utcnow, nullable=False
    )

    notification_list: Mapped["DistributionList | None"] = relationship(
        "DistributionList", back_populates="sites"
    )
    baselines: Mapped[list["PageBaseline"]] = relationship(
        "PageBaseline",
        back_populates="site",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    scans: Mapped[list["ScanExecution"]] = relationship(
        "ScanExecution",
        back_populates="site",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class PageBaseline(Base):
    """Approved reference snapshot for a specific (site_id, page_url, language) tuple."""

    __tablename__ = "page_baselines"
    __table_args__ = (
        Index(
            "ix_page_baselines_site_url_lang",
            "site_id",
            "page_url",
            "language",
            mysql_length={"page_url": 255},
        ),
        MYSQL_TABLE_ARGS,
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    site_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("monitored_sites.id", ondelete="CASCADE"),
        nullable=False,
    )
    page_url: Mapped[str] = mapped_column(String(768), nullable=False)
    language: Mapped[str] = mapped_column(String(16), nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    normalized_text_path: Mapped[str] = mapped_column(String(512), nullable=False)
    raw_html_path: Mapped[str] = mapped_column(String(512), nullable=False)
    screenshot_path: Mapped[str] = mapped_column(String(512), nullable=False)
    approved_by: Mapped[str] = mapped_column(
        String(150), nullable=False, default="system-auto"
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=utcnow, onupdate=utcnow, nullable=False
    )

    site: Mapped["MonitoredSite"] = relationship(
        "MonitoredSite", back_populates="baselines"
    )


class ScanExecution(Base):
    """Execution record for a scheduled, manual, or API-triggered website scan."""

    __tablename__ = "scan_executions"
    __table_args__ = MYSQL_TABLE_ARGS

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    site_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("monitored_sites.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    triggered_by: Mapped[str] = mapped_column(
        String(50), nullable=False, default="manual"
    )  # scheduler | manual | api
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="RUNNING"
    )  # RUNNING | COMPLETED | FAILED | CANCELLED
    cancel_requested: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    overall_verdict: Mapped[str] = mapped_column(
        String(32), nullable=False, default="CLEAN"
    )  # CLEAN | WARNING | ALERT
    languages_used: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    static_language: Mapped[str | None] = mapped_column(String(16), nullable=True)
    random_languages_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    simulated_agents_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    simulated_referers_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    simulated_agents: Mapped[list[dict[str, str]] | None] = mapped_column(JSON, nullable=True)
    simulated_referers: Mapped[list[dict[str, str]] | None] = mapped_column(JSON, nullable=True)
    pages_scanned: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    started_at: Mapped[datetime] = mapped_column(
        DateTime, default=utcnow, nullable=False
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    notification_preview_subject: Mapped[str | None] = mapped_column(String(500), nullable=True)
    notification_preview_recipients: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    notification_preview_html: Mapped[str | None] = mapped_column(
        Text().with_variant(MEDIUMTEXT(), "mysql", "mariadb"), nullable=True
    )
    notification_preview_text: Mapped[str | None] = mapped_column(
        Text().with_variant(MEDIUMTEXT(), "mysql", "mariadb"), nullable=True
    )

    site: Mapped["MonitoredSite"] = relationship(
        "MonitoredSite", back_populates="scans"
    )
    page_results: Mapped[list["ScanPageResult"]] = relationship(
        "ScanPageResult",
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class ScanPageResult(Base):
    """Detection result and baseline snapshot for one page capture."""

    __tablename__ = "scan_page_results"
    __table_args__ = MYSQL_TABLE_ARGS

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("scan_executions.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    page_url: Mapped[str] = mapped_column(String(768), nullable=False)
    language: Mapped[str] = mapped_column(String(16), nullable=False)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    simulated_agent: Mapped[str | None] = mapped_column(String(255), nullable=True)
    simulated_referer: Mapped[str | None] = mapped_column(String(255), nullable=True)
    is_baseline_created: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    baseline_promoted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    heuristic_changed: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    diff_ratio: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    visual_diff_distance: Mapped[int | None] = mapped_column(Integer, nullable=True)
    llm_invoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    llm_verdict: Mapped[str | None] = mapped_column(
        String(32), nullable=True
    )  # COHERENT | SUSPICIOUS | DEFACED
    llm_risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    llm_reasoning: Mapped[str | None] = mapped_column(Text, nullable=True)
    llm_anomalies: Mapped[list[Any] | None] = mapped_column(JSON, nullable=True)
    security_check: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    raw_html_path: Mapped[str] = mapped_column(String(512), nullable=False)
    normalized_text_path: Mapped[str] = mapped_column(String(512), nullable=False)
    screenshot_path: Mapped[str] = mapped_column(String(512), nullable=False)
    diff_patch_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    baseline_screenshot_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    baseline_raw_html_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    baseline_normalized_text_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    baseline_content_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    baseline_updated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    baseline_approved_by: Mapped[str | None] = mapped_column(String(150), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=utcnow, nullable=False
    )

    scan: Mapped["ScanExecution"] = relationship(
        "ScanExecution", back_populates="page_results"
    )

    @property
    def final_verdict(self) -> str | None:
        if self.llm_verdict == "DEFACED":
            return "DEFACED"
        report = self.security_check or {}
        if report.get("force_suspicious") and not report.get("manually_approved"):
            return "SUSPICIOUS"
        if self.heuristic_changed and not self.llm_verdict:
            return "SUSPICIOUS"
        return self.llm_verdict