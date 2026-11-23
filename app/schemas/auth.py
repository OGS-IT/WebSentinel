"""Pydantic schemas for authentication and user session endpoints."""

from pydantic import BaseModel


class UserProfileResponse(BaseModel):
    """Authenticated user profile returned by /api/v1/auth/me."""

    email: str
    name: str
    roles: list[str]
    auth_method: str
    is_dev_bypass: bool
    entra_configured: bool


class LogoutResponse(BaseModel):
    """Response payload for logout endpoint."""

    status: str
    message: str
