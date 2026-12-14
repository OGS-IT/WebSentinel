"""Authenticated help content endpoints."""

import logging
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, status

from app.core.security import AuthenticatedUser, get_current_user

logger = logging.getLogger(__name__)
router = APIRouter(tags=["Help"])
README_PATH = Path(__file__).resolve().parents[3] / "README.md"


@router.get("/help/readme")
def get_readme(
    _: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, str]:
    """Return the deployed repository README for authenticated dashboard users."""
    try:
        content = README_PATH.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Il file README.md non è disponibile in questa installazione.",
        ) from exc
    except OSError as exc:
        logger.exception("Impossibile leggere il file Help README.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Impossibile caricare il contenuto della guida.",
        ) from exc
    return {"content": content}
