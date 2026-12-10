"""Authenticated distribution list management."""

import logging
import smtplib

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.config import Settings, get_settings
from app.core.security import AuthenticatedUser, get_current_user, require_roles
from app.models.domain import DistributionList, MonitoredSite
from app.schemas.distribution_list import (
    DistributionListCreate, DistributionListResponse, DistributionListTestSendResponse, DistributionListUpdate,
)
from app.services.email_notifier import send_test_email

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/distribution-lists", tags=["Distribution Lists"])
IN_USE_MESSAGE = (
    "Impossibile eliminare la lista di distribuzione: è attualmente associata "
    "a uno o più portali monitorati."
)


def _serialize_distribution_list(db: Session, dl: DistributionList) -> DistributionListResponse:
    count = db.scalar(
        select(func.count(MonitoredSite.id)).where(MonitoredSite.notification_list_id == dl.id)
    ) or 0
    return DistributionListResponse(
        id=dl.id, name=dl.name, description=dl.description, recipients=dl.recipients,
        sites_count=count, in_use=count > 0, created_at=dl.created_at, updated_at=dl.updated_at,
    )


def _get_list(db: Session, list_id: int) -> DistributionList:
    dl = db.get(DistributionList, list_id)
    if dl is None:
        raise HTTPException(status_code=404, detail="Lista di distribuzione inesistente.")
    return dl


def _commit_list(db: Session, dl: DistributionList) -> DistributionListResponse:
    name = dl.name
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        if db.scalar(select(DistributionList.id).where(DistributionList.name == name)) is not None:
            raise HTTPException(status_code=409, detail="Nome della lista già esistente.") from exc
        raise
    db.refresh(dl)
    return _serialize_distribution_list(db, dl)


@router.get("", response_model=list[DistributionListResponse])
def list_distribution_lists(
    db: Session = Depends(get_db),
    _: AuthenticatedUser = Depends(get_current_user),
) -> list[DistributionListResponse]:
    lists = db.scalars(select(DistributionList).order_by(DistributionList.name.asc(), DistributionList.id.asc())).all()
    return [_serialize_distribution_list(db, dl) for dl in lists]


@router.post("", response_model=DistributionListResponse, status_code=status.HTTP_201_CREATED)
def create_distribution_list(
    payload: DistributionListCreate,
    db: Session = Depends(get_db),
    _: AuthenticatedUser = Depends(require_roles(["Admin", "Operator"])),
) -> DistributionListResponse:
    dl = DistributionList(**payload.model_dump())
    db.add(dl)
    return _commit_list(db, dl)


@router.patch("/{list_id}", response_model=DistributionListResponse)
def update_distribution_list(
    list_id: int,
    payload: DistributionListUpdate,
    db: Session = Depends(get_db),
    _: AuthenticatedUser = Depends(require_roles(["Admin", "Operator"])),
) -> DistributionListResponse:
    dl = _get_list(db, list_id)
    for field, value in payload.model_dump(exclude_unset=True).items():
        if value is None:
            raise HTTPException(status_code=422, detail=f"{field} non può essere null.")
        setattr(dl, field, value)
    return _commit_list(db, dl)


@router.post("/{list_id}/test-send", response_model=DistributionListTestSendResponse)
async def test_send_distribution_list(
    list_id: int,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    _: AuthenticatedUser = Depends(require_roles(["Admin", "Operator"])),
) -> DistributionListTestSendResponse:
    dl = _get_list(db, list_id)
    recipients = list(dl.recipients or [])
    if not recipients:
        raise HTTPException(status_code=422, detail="La lista non contiene destinatari.")
    if settings.ENVIRONMENT == "development":
        return DistributionListTestSendResponse(
            success=False, message="Invio SMTP disabilitato in development: nessuna email inviata.",
            recipients=recipients, environment=settings.ENVIRONMENT, mode="disabled",
        )
    try:
        sent = await send_test_email(recipients, settings)
    except (OSError, smtplib.SMTPException, ValueError) as exc:
        logger.exception("Invio email di test fallito per la lista %s.", list_id)
        raise HTTPException(
            status_code=502, detail="Invio email di test fallito. Verificare configurazione SMTP e log del server.",
        ) from exc
    if not sent:
        logger.error("Invio email di test non completato per la lista %s.", list_id)
        raise HTTPException(status_code=502, detail="Invio email di test non completato.")
    return DistributionListTestSendResponse(
        success=True, message="Email di test inviata.", recipients=recipients,
        environment=settings.ENVIRONMENT, mode="sent",
    )


@router.delete("/{list_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_distribution_list(
    list_id: int,
    db: Session = Depends(get_db),
    _: AuthenticatedUser = Depends(require_roles(["Admin", "Operator"])),
) -> Response:
    dl = _get_list(db, list_id)
    if _serialize_distribution_list(db, dl).in_use:
        raise HTTPException(status_code=409, detail=IN_USE_MESSAGE)
    db.delete(dl)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        if db.scalar(select(func.count(MonitoredSite.id)).where(MonitoredSite.notification_list_id == list_id)):
            raise HTTPException(status_code=409, detail=IN_USE_MESSAGE) from exc
        raise
    return Response(status_code=status.HTTP_204_NO_CONTENT)
