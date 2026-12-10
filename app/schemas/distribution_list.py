"""Validation and response schemas for email distribution lists."""

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

Name = Annotated[str, Field(min_length=2, max_length=150)]
Description = Annotated[str, Field(max_length=1000)]
Recipients = Annotated[list[EmailStr], Field(min_length=1, max_length=200)]


class DistributionListValidation(BaseModel):
    @field_validator("name", "description", mode="before", check_fields=False)
    @classmethod
    def trim_text(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value

    @field_validator("recipients", mode="before", check_fields=False)
    @classmethod
    def trim_recipients(cls, value: object) -> object:
        if isinstance(value, list):
            return [item.strip().lower() if isinstance(item, str) else item for item in value]
        return value

    @field_validator("recipients", check_fields=False)
    @classmethod
    def deduplicate_recipients(cls, value: list[str] | None) -> list[str] | None:
        return list(dict.fromkeys(email.lower() for email in value)) if value is not None else None


class DistributionListBase(DistributionListValidation):
    name: Name
    description: Description = ""
    recipients: Recipients


class DistributionListCreate(DistributionListBase):
    pass


class DistributionListUpdate(DistributionListValidation):
    name: Name | None = None
    description: Description | None = None
    recipients: Recipients | None = None


class DistributionListResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: str
    recipients: list[str]
    sites_count: int = 0
    in_use: bool = False
    created_at: datetime
    updated_at: datetime


class DistributionListTestSendResponse(BaseModel):
    success: bool
    message: str
    recipients: list[str]
    environment: str
    mode: Literal["sent", "disabled"]
