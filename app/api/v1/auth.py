"""REST API v1 authentication endpoints (Microsoft Entra ID OIDC & Dev Bypass)."""

import logging
import secrets
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import RedirectResponse

from app.core.config import Settings, get_settings
from app.core.security import (
    AuthenticatedUser,
    build_msal_app,
    extract_entra_roles,
    get_current_user,
    verify_institutional_domain,
)
from app.schemas.auth import LogoutResponse, UserProfileResponse

router = APIRouter(prefix="/auth", tags=["Authentication"])
logger = logging.getLogger(__name__)


@router.get("/login")
def login(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> RedirectResponse:
    """Initiate Microsoft Entra ID OIDC Authorization Code flow (or redirect in dev bypass)."""
    if settings.is_dev_bypass_active:
        return RedirectResponse(url="/", status_code=status.HTTP_302_FOUND)

    if not settings.is_entra_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Microsoft Entra ID OIDC is not configured on this server.",
        )

    state = secrets.token_urlsafe(32)
    request.session["oauth_state"] = state

    msal_app = build_msal_app(settings)
    auth_url = msal_app.get_authorization_request_url(
        scopes=[],
        state=state,
        redirect_uri=settings.ENTRA_REDIRECT_URI,
    )
    return RedirectResponse(url=auth_url, status_code=status.HTTP_302_FOUND)


@router.get("/callback")
def auth_callback(
    request: Request,
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
    error_description: str | None = Query(default=None),
    settings: Settings = Depends(get_settings),
) -> RedirectResponse:
    """Handle Microsoft Entra ID OIDC redirect callback, validate ogs.it domain, and set session."""
    if error:
        if error == "access_denied" or "AADSTS50105" in (error_description or ""):
            request.session.clear()
            logger.warning("Rejected Entra ID login: application assignment required.")
            return RedirectResponse(
                url="/?auth_error=unauthorized_role",
                status_code=status.HTTP_302_FOUND,
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Entra ID authentication error: {error} - {error_description or ''}",
        )

    expected_state = request.session.pop("oauth_state", None)
    if not expected_state or not state or state != expected_state:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid OAuth2 state parameter.",
        )

    if not code:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing authorization code in callback.",
        )

    msal_app = build_msal_app(settings)
    token_result: dict[str, Any] = msal_app.acquire_token_by_authorization_code(
        code=code,
        scopes=[],
        redirect_uri=settings.ENTRA_REDIRECT_URI,
    )

    if "error" in token_result:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Token exchange failed: {token_result.get('error_description', token_result['error'])}",
        )

    claims: dict[str, Any] = token_result.get("id_token_claims") or {}
    email = str(
        claims.get("preferred_username")
        or claims.get("email")
        or claims.get("upn")
        or ""
    ).strip()

    if not verify_institutional_domain(email, settings.ALLOWED_INSTITUTIONAL_DOMAIN):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Access restricted to @{settings.ALLOWED_INSTITUTIONAL_DOMAIN} institutional accounts.",
        )

    display_name = str(claims.get("name") or email)
    roles = extract_entra_roles(claims)
    if not roles:
        request.session.clear()
        logger.warning(
            "Rejected Entra ID login for %s: no valid application role assigned.",
            email,
        )
        return RedirectResponse(
            url="/?auth_error=unauthorized_role",
            status_code=status.HTTP_302_FOUND,
        )

    user = AuthenticatedUser(
        email=email,
        name=display_name,
        roles=roles,
        auth_method="entra_oidc",
        is_dev_bypass=False,
    )
    request.session["user"] = user.to_session_dict()

    return RedirectResponse(url="/", status_code=status.HTTP_302_FOUND)


@router.post("/logout", response_model=LogoutResponse)
def logout(request: Request) -> LogoutResponse:
    """Clear the signed server-side session cookie."""
    request.session.clear()
    return LogoutResponse(
        status="ok",
        message="Sessione terminata con successo.",
    )


@router.get("/me", response_model=UserProfileResponse)
def get_me(
    current_user: AuthenticatedUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> UserProfileResponse:
    """Return profile and RBAC roles of the currently authenticated user."""
    return UserProfileResponse(
        email=current_user.email,
        name=current_user.name,
        roles=current_user.roles,
        auth_method=current_user.auth_method,
        is_dev_bypass=current_user.is_dev_bypass,
        entra_configured=settings.is_entra_configured,
    )
