"""Application configuration management using Pydantic Settings v2."""

from functools import lru_cache
from pathlib import Path
from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed application settings loaded from environment variables and .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    APP_NAME: str = Field(default="OGS Web Integrity Sentinel")
    ENVIRONMENT: Literal["development", "staging", "production"] = Field(
        default="development"
    )
    SCHEDULER_TIMEZONE: str = Field(default="Europe/Rome", min_length=1)
    DEV_AUTH_BYPASS: bool = Field(default=False)
    SECRET_KEY: str = Field(
        default="dev-only-insecure-secret-key-change-in-production-0123456789"
    )
    ALLOWED_INSTITUTIONAL_DOMAIN: str = Field(default="ogs.it")

    DATABASE_URL: str = Field(
        default="mysql+pymysql://ogs_sentinel:ogs_dev_password@127.0.0.1:3306/ogs_web_sentinel"
    )

    ENTRA_TENANT_ID: str = Field(default="")
    ENTRA_CLIENT_ID: str = Field(default="")
    ENTRA_CLIENT_SECRET: str = Field(default="")
    ENTRA_REDIRECT_URI: str = Field(
        default="http://127.0.0.1:8000/api/v1/auth/callback"
    )

    MASTER_API_KEY: str = Field(default="")

    QWEN_API_BASE_URL: str = Field(
        default="https://dashscope-intl.aliyuncs.com/compatible-mode/v1"
    )
    QWEN_API_KEY: str = Field(default="")
    QWEN_MODEL_NAME: str = Field(default="qwen-plus")
    QWEN_TIMEOUT_SECONDS: float = Field(default=3600.0, ge=10.0, le=7200.0)

    SMTP_HOST: str = Field(default="")
    SMTP_PORT: int = Field(default=25)
    SMTP_USERNAME: str = Field(default="")
    SMTP_PASSWORD: str = Field(default="")
    SMTP_USE_TLS: bool = Field(default=False)
    SMTP_USE_SSL: bool = Field(default=False)
    SMTP_TIMEOUT_SECONDS: float = Field(default=20.0)
    SMTP_FROM_EMAIL: str = Field(default="ogs-web-sentinel@ogs.it")
    SMTP_FROM_NAME: str = Field(default="OGS Web Integrity Sentinel")
    APP_PUBLIC_BASE_URL: str = Field(default="http://127.0.0.1:8000")

    DEVELOPMENT_SMTP_HOST: str | None = Field(default=None)
    DEVELOPMENT_SMTP_PORT: int | None = Field(default=None)
    DEVELOPMENT_SMTP_USERNAME: str | None = Field(default=None)
    DEVELOPMENT_SMTP_PASSWORD: str | None = Field(default=None)
    DEVELOPMENT_SMTP_USE_TLS: bool | None = Field(default=None)
    DEVELOPMENT_SMTP_USE_SSL: bool | None = Field(default=None)
    DEVELOPMENT_SMTP_TIMEOUT_SECONDS: float | None = Field(default=None)
    DEVELOPMENT_SMTP_FROM_EMAIL: str | None = Field(default=None)
    DEVELOPMENT_SMTP_FROM_NAME: str | None = Field(default=None)
    STAGING_SMTP_HOST: str | None = Field(default=None)
    STAGING_SMTP_PORT: int | None = Field(default=None)
    STAGING_SMTP_USERNAME: str | None = Field(default=None)
    STAGING_SMTP_PASSWORD: str | None = Field(default=None)
    STAGING_SMTP_USE_TLS: bool | None = Field(default=None)
    STAGING_SMTP_USE_SSL: bool | None = Field(default=None)
    STAGING_SMTP_TIMEOUT_SECONDS: float | None = Field(default=None)
    STAGING_SMTP_FROM_EMAIL: str | None = Field(default=None)
    STAGING_SMTP_FROM_NAME: str | None = Field(default=None)
    PRODUCTION_SMTP_HOST: str | None = Field(default=None)
    PRODUCTION_SMTP_PORT: int | None = Field(default=None)
    PRODUCTION_SMTP_USERNAME: str | None = Field(default=None)
    PRODUCTION_SMTP_PASSWORD: str | None = Field(default=None)
    PRODUCTION_SMTP_USE_TLS: bool | None = Field(default=None)
    PRODUCTION_SMTP_USE_SSL: bool | None = Field(default=None)
    PRODUCTION_SMTP_TIMEOUT_SECONDS: float | None = Field(default=None)
    PRODUCTION_SMTP_FROM_EMAIL: str | None = Field(default=None)
    PRODUCTION_SMTP_FROM_NAME: str | None = Field(default=None)

    @field_validator("SCHEDULER_TIMEZONE")
    @classmethod
    def validate_scheduler_timezone(cls, value: str) -> str:
        timezone_name = value.strip()
        try:
            ZoneInfo(timezone_name)
        except (ValueError, ZoneInfoNotFoundError) as exc:
            raise ValueError(f"Fuso orario scheduler non valido: {timezone_name}") from exc
        return timezone_name

    ARTIFACTS_DIR: str = Field(default="data/artifacts")
    MAX_PAGES_PER_SITE: int = Field(default=15, ge=1, le=200)
    CRAWL_DEPTH: int = Field(default=2, ge=0, le=5)
    DIFF_THRESHOLD_PERCENT: float = Field(default=2.0, ge=0.0, le=100.0)

    @model_validator(mode="after")
    def _resolve_environment_smtp_settings(self) -> "Settings":
        prefix = self.ENVIRONMENT.upper()
        for suffix in (
            "HOST", "PORT", "USERNAME", "PASSWORD", "USE_TLS", "USE_SSL",
            "TIMEOUT_SECONDS", "FROM_EMAIL", "FROM_NAME",
        ):
            override = getattr(self, f"{prefix}_SMTP_{suffix}")
            if override is not None:
                setattr(self, f"SMTP_{suffix}", override)
        return self

    @property
    def is_dev_bypass_active(self) -> bool:
        """Dev auth bypass is permitted exclusively when ENVIRONMENT == 'development'."""
        return self.ENVIRONMENT == "development" and self.DEV_AUTH_BYPASS

    @property
    def entra_authority(self) -> str:
        """Microsoft Entra ID authority endpoint URL."""
        return f"https://login.microsoftonline.com/{self.ENTRA_TENANT_ID}"

    @property
    def is_entra_configured(self) -> bool:
        """Check whether Microsoft Entra ID credentials are configured."""
        return bool(
            self.ENTRA_TENANT_ID
            and self.ENTRA_CLIENT_ID
            and self.ENTRA_CLIENT_SECRET
            and self.ENTRA_TENANT_ID != "00000000-0000-0000-0000-000000000000"
        )

    @property
    def artifacts_base_path(self) -> Path:
        """Return resolved cross-platform Path to the artifacts directory."""
        path = Path(self.ARTIFACTS_DIR).expanduser()
        path.mkdir(parents=True, exist_ok=True)
        return path.resolve()


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings singleton."""
    return Settings()


def get_scheduler_timezone(settings: Settings | None = None) -> ZoneInfo:
    """Return the configured IANA timezone used by cron validation and scheduling."""
    config = settings or get_settings()
    return ZoneInfo(config.SCHEDULER_TIMEZONE)
