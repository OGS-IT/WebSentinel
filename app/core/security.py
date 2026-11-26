"""Authentication (Microsoft Entra ID OIDC, Dev Bypass, X-API-Key) and RBAC."""

import hmac
import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import msal
from fastapi import Depends, Header, HTTPException, Request, status

from app.core.config import Settings, get_settings

VALID_ROLES = {"Admin", "Operator", "Viewer"}
logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class AuthenticatedUser:
    """Represents an authenticated human or programmatic principal."""

    email: str
    name: str
    roles: list[str]
    auth_method: str
    is_dev_bypass: bool = False

    def has_any_role(self, required_roles: list[str]) -> bool:
        """Return True if the principal possesses at least one of the required roles."""
        return any(role in self.roles for role in required_roles)

    def to_session_dict(self) -> dict[str, Any]:
        """Serialize user identity for signed session cookie storage."""
        return {
            "email": self.email,
            "name": self.name,
            "roles": self.roles,
            "auth_method": self.auth_method,
            "is_dev_bypass": self.is_dev_bypass,
        }

    @classmethod
    def from_session_dict(cls, data: dict[str, Any]) -> "AuthenticatedUser":
        """Reconstruct AuthenticatedUser from signed session dictionary."""
        raw_roles = data.get("roles")
        role_names = {role.lower(): role for role in VALID_ROLES}
        roles = (
            [role_names[str(role).lower()] for role in raw_roles if str(role).lower() in role_names]
            if isinstance(raw_roles, list)
            else []
        )
        return cls(
            email=str(data.get("email", "")),
            name=str(data.get("name", data.get("email", "Utente OGS"))),
            roles=roles,
            auth_method=str(data.get("auth_method", "entra_oidc")),
            is_dev_bypass=bool(data.get("is_dev_bypass", False)),
        )


def build_msal_app(settings: Settings) -> msal.ConfidentialClientApplication:
    """Instantiate MSAL ConfidentialClientApplication for Microsoft Entra ID OIDC."""
    return msal.ConfidentialClientApplication(
        client_id=settings.ENTRA_CLIENT_ID,
        client_credential=settings.ENTRA_CLIENT_SECRET,
        authority=settings.entra_authority,
    )


def verify_institutional_domain(email: str, allowed_domain: str) -> bool:
    """Verify that the user email/UPN belongs to the institutional domain (e.g., ogs.it)."""
    cleaned = email.strip().lower()
    if "@" not in cleaned:
        return False
    domain = cleaned.rsplit("@", 1)[-1]
    target = allowed_domain.strip().lower().lstrip("@")
    return domain == target


def extract_entra_roles(id_token_claims: dict[str, Any]) -> list[str]:
    """Extract only explicitly assigned, supported App Roles from Entra ID claims."""
    raw_roles = id_token_claims.get("roles")
    if not isinstance(raw_roles, list):
        return []
    role_names = {role.lower(): role for role in VALID_ROLES}
    return [
        role_names[str(role).lower()]
        for role in raw_roles
        if str(role).lower() in role_names
    ]


def get_current_user(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    settings: Settings = Depends(get_settings),
) -> AuthenticatedUser:
    """Resolve the current authenticated principal via X-API-Key, Session, or Dev Bypass."""
    # 1. Programmatic API Key authentication (constant-time comparison)
    if x_api_key is not None:
        if settings.MASTER_API_KEY and hmac.compare_digest(
            x_api_key.encode("utf-8"),
            settings.MASTER_API_KEY.encode("utf-8"),
        ):
            return AuthenticatedUser(
                email=f"api-automation@{settings.ALLOWED_INSTITUTIONAL_DOMAIN}",
                name="OGS Programmatic API Principal",
                roles=["Admin"],
                auth_method="api_key",
                is_dev_bypass=False,
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid X-API-Key header.",
        )

    # 2. Signed Session Cookie (Microsoft Entra ID OIDC)
    session_user = request.session.get("user")
    if isinstance(session_user, dict) and session_user.get("email"):
        user = AuthenticatedUser.from_session_dict(session_user)
        if verify_institutional_domain(user.email, settings.ALLOWED_INSTITUTIONAL_DOMAIN):
            if not user.roles:
                request.session.clear()
                logger.warning(
                    "Denied session access for %s: no valid application role assigned.",
                    user.email,
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Accesso negato: nessun ruolo applicativo assegnato all'utente.",
                )
            return user

    # 3. Local Development Bypass (strictly restricted to ENVIRONMENT == 'development')
    if settings.is_dev_bypass_active:
        return AuthenticatedUser(
            email=f"dev.admin@{settings.ALLOWED_INSTITUTIONAL_DOMAIN}",
            name="Dev Administrator (OGS)",
            roles=["Admin"],
            auth_method="dev_bypass",
            is_dev_bypass=True,
        )

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required. Sign in with Microsoft Entra ID or provide X-API-Key.",
    )


def require_roles(allowed_roles: list[str]) -> Callable[..., AuthenticatedUser]:
    """Dependency factory enforcing RBAC role authorization."""

    def _role_checker(
        current_user: AuthenticatedUser = Depends(get_current_user),
    ) -> AuthenticatedUser:
        if not current_user.has_any_role(allowed_roles):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied. Required role: {', '.join(allowed_roles)}.",
            )
        return current_user

    return _role_checker
