"""Application configuration management using Pydantic Settings v2."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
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

    ARTIFACTS_DIR: str = Field(default="data/artifacts")
    MAX_PAGES_PER_SITE: int = Field(default=15, ge=1, le=200)
    CRAWL_DEPTH: int = Field(default=2, ge=0, le=5)
    DIFF_THRESHOLD_PERCENT: float = Field(default=2.0, ge=0.0, le=100.0)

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
        path = Path(self.ARTIFACTS_DIR)
        path.mkdir(parents=True, exist_ok=True)
        return path


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings singleton."""
    return Settings()
