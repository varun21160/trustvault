import uuid
from datetime import datetime, timezone
from typing import Literal

from fastapi import HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.models.document import Document
from app.models.grant import Grant, GrantLevel
from app.models.user import User, UserRole
from app.services import audit

AccessLevel = Literal["view", "download", "owner"]


def require_access(
    db: Session,
    user: User,
    document_id: uuid.UUID,
    needed_level: AccessLevel,
    ip: str | None = None,
) -> tuple[Document, str]:
    """
    Single source of truth for document authorisation.

    Every document route MUST call this function. No route may query or serve
    a Document directly without going through require_access(), because:
    1. It enforces live DB checks on every request (no permission caching).
    2. It returns 404 (not 403) on any unauthorised/missing/deleted document
       to prevent UUID enumeration.
    3. It records every denied access attempt in audit_log before raising 404.
    """
    doc = db.scalar(
        select(Document).where(Document.id == document_id, Document.deleted_at.is_(None))
    )
    if doc is None:
        audit.record(
            db,
            actor_id=user.id,
            action="access_denied",
            document_id=None,
            ip=ip,
            outcome="denied",
            details={"reason": "not_found_or_deleted", "requested_id": str(document_id)},
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")

    if user.role == UserRole.admin or doc.owner_id == user.id:
        return doc, "owner"

    if needed_level == "owner":
        audit.record(
            db,
            actor_id=user.id,
            action="access_denied",
            document_id=doc.id,
            ip=ip,
            outcome="denied",
            details={"needed_level": needed_level, "reason": "not_owner"},
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")

    now = datetime.now(timezone.utc)
    grant = db.scalar(
        select(Grant).where(
            Grant.document_id == doc.id,
            Grant.user_id == user.id,
            Grant.revoked_at.is_(None),
            or_(Grant.expires_at.is_(None), Grant.expires_at > now),
        )
    )
    if grant is None:
        audit.record(
            db,
            actor_id=user.id,
            action="access_denied",
            document_id=doc.id,
            ip=ip,
            outcome="denied",
            details={"needed_level": needed_level, "reason": "no_active_grant"},
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")

    if needed_level == "download" and grant.level != GrantLevel.download:
        audit.record(
            db,
            actor_id=user.id,
            action="access_denied",
            document_id=doc.id,
            ip=ip,
            outcome="denied",
            details={"needed_level": "download", "actual_level": grant.level.value},
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")

    return doc, grant.level.value
