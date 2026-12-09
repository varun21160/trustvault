import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import or_, select
from sqlalchemy.orm import Session as DBSession

from app.database import get_db
from app.deps import get_current_user
from app.models.audit_log import AuditLog
from app.models.document import Document
from app.models.grant import Grant, GrantLevel
from app.models.user import User
from app.services import audit
from app.services.auth import SESSION_COOKIE_NAME, generate_csrf_token, verify_csrf_token
from app.services.authz import require_access
from app.services.documents import (
    INLINE_VIEWABLE_TYPES,
    MAX_FILE_SIZE_BYTES,
    compute_sha256,
    detect_allowed_content_type,
    sanitise_filename,
)

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")


def _csrf_for(request: Request) -> str:
    return generate_csrf_token(request.cookies.get(SESSION_COOKIE_NAME, ""))


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.get("/documents", response_class=HTMLResponse)
def my_documents(
    request: Request,
    user: User = Depends(get_current_user),
    db: DBSession = Depends(get_db),
):
    docs = db.scalars(
        select(Document)
        .where(Document.owner_id == user.id, Document.deleted_at.is_(None))
        .order_by(Document.created_at.desc())
    ).all()
    return templates.TemplateResponse(
        request,
        "documents.html",
        {"user": user, "csrf_token": _csrf_for(request), "documents": docs, "error": None},
    )


@router.get("/shared", response_class=HTMLResponse)
def shared_with_me(
    request: Request,
    user: User = Depends(get_current_user),
    db: DBSession = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    rows = db.execute(
        select(Document, Grant.level)
        .join(Grant, Grant.document_id == Document.id)
        .where(
            Grant.user_id == user.id,
            Grant.revoked_at.is_(None),
            or_(Grant.expires_at.is_(None), Grant.expires_at > now),
            Document.deleted_at.is_(None),
        )
        .order_by(Grant.created_at.desc())
    ).all()
    shared_items = [{"doc": doc, "level": level.value} for doc, level in rows]
    return templates.TemplateResponse(
        request,
        "shared.html",
        {"user": user, "csrf_token": _csrf_for(request), "items": shared_items, "error": None},
    )


@router.get("/documents/upload", response_class=HTMLResponse)
def upload_page(request: Request, user: User = Depends(get_current_user)):
    return templates.TemplateResponse(
        request,
        "upload.html",
        {"user": user, "csrf_token": _csrf_for(request), "error": None},
    )


@router.post("/documents/upload")
async def upload_submit(
    request: Request,
    file: UploadFile = File(...),
    csrf_token: str = Form(""),
    user: User = Depends(get_current_user),
    db: DBSession = Depends(get_db),
):
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > MAX_FILE_SIZE_BYTES + 65536:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail="File exceeds the 5 MB limit.",
                )
        except ValueError:
            pass

    raw_session = request.cookies.get(SESSION_COOKIE_NAME)
    if not verify_csrf_token(csrf_token, raw_session):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token")

    data = await file.read(MAX_FILE_SIZE_BYTES + 1)
    if len(data) == 0:
        return templates.TemplateResponse(
            request,
            "upload.html",
            {"user": user, "csrf_token": _csrf_for(request), "error": "Uploaded file is empty."},
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    if len(data) > MAX_FILE_SIZE_BYTES:
        return templates.TemplateResponse(
            request,
            "upload.html",
            {"user": user, "csrf_token": _csrf_for(request), "error": "File exceeds the 5 MB limit."},
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    detected_type = detect_allowed_content_type(data)
    if detected_type is None:
        return templates.TemplateResponse(
            request,
            "upload.html",
            {
                "user": user,
                "csrf_token": _csrf_for(request),
                "error": "Unsupported file type. Allowed: PDF, PNG, JPEG, plain text.",
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    safe_name = sanitise_filename(file.filename)
    doc = Document(
        owner_id=user.id,
        original_name=safe_name,
        content_type=detected_type,
        size_bytes=len(data),
        sha256=compute_sha256(data),
        data=data,
    )
    db.add(doc)
    db.flush()

    audit.record(
        db,
        actor_id=user.id,
        action="upload",
        document_id=doc.id,
        ip=_client_ip(request),
        outcome="success",
        details={"filename": safe_name, "size_bytes": len(data), "content_type": detected_type},
    )
    db.commit()

    return RedirectResponse(url=f"/documents/{doc.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/documents/{document_id}", response_class=HTMLResponse)
def document_detail(
    document_id: uuid.UUID,
    request: Request,
    user: User = Depends(get_current_user),
    db: DBSession = Depends(get_db),
):
    doc, access_level = require_access(db, user, document_id, "view", ip=_client_ip(request))
    active_grants = []
    doc_history = []
    actor_emails: dict[uuid.UUID, str] = {}
    if access_level == "owner":
        rows = db.execute(
            select(Grant, User.email)
            .join(User, User.id == Grant.user_id)
            .where(Grant.document_id == doc.id, Grant.revoked_at.is_(None))
            .order_by(Grant.created_at.desc())
        ).all()
        active_grants = [{"grant": g, "email": email} for g, email in rows]

        doc_history = db.scalars(
            select(AuditLog)
            .where(AuditLog.document_id == doc.id)
            .order_by(AuditLog.id.desc())
            .limit(50)
        ).all()
        actor_ids = {e.actor_id for e in doc_history if e.actor_id}
        if actor_ids:
            u_rows = db.execute(select(User.id, User.email).where(User.id.in_(actor_ids))).all()
            actor_emails = {uid: email for uid, email in u_rows}

    return templates.TemplateResponse(
        request,
        "document_detail.html",
        {
            "user": user,
            "csrf_token": _csrf_for(request),
            "doc": doc,
            "access_level": access_level,
            "grants": active_grants,
            "doc_history": doc_history,
            "actor_emails": actor_emails,
            "error": None,
        },
    )


@router.get("/documents/{document_id}/view")
def view_document(
    document_id: uuid.UUID,
    request: Request,
    user: User = Depends(get_current_user),
    db: DBSession = Depends(get_db),
):
    doc, _ = require_access(db, user, document_id, "view", ip=_client_ip(request))
    file_bytes = doc.data or b""
    file_name = doc.original_name
    file_type = doc.content_type
    if compute_sha256(file_bytes) != doc.sha256:
        audit.record(
            db,
            actor_id=user.id,
            action="integrity_failed",
            document_id=doc.id,
            ip=_client_ip(request),
            outcome="denied",
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Document unavailable")
    audit.record(
        db,
        actor_id=user.id,
        action="view",
        document_id=doc.id,
        ip=_client_ip(request),
        outcome="success",
    )
    db.commit()

    disposition = "inline" if file_type in INLINE_VIEWABLE_TYPES else "attachment"
    headers = {
        "Content-Disposition": f'{disposition}; filename="{file_name}"',
        "X-Content-Type-Options": "nosniff",
    }
    if disposition == "inline":
        headers["Content-Security-Policy"] = "sandbox; default-src 'none'"
    return Response(
        content=file_bytes,
        media_type=file_type,
        headers=headers,
    )


@router.get("/documents/{document_id}/download")
def download_document(
    document_id: uuid.UUID,
    request: Request,
    user: User = Depends(get_current_user),
    db: DBSession = Depends(get_db),
):
    doc, _ = require_access(db, user, document_id, "download", ip=_client_ip(request))
    file_bytes = doc.data or b""
    file_name = doc.original_name
    file_type = doc.content_type
    if compute_sha256(file_bytes) != doc.sha256:
        audit.record(
            db,
            actor_id=user.id,
            action="integrity_failed",
            document_id=doc.id,
            ip=_client_ip(request),
            outcome="denied",
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Document unavailable")
    audit.record(
        db,
        actor_id=user.id,
        action="download",
        document_id=doc.id,
        ip=_client_ip(request),
        outcome="success",
    )
    db.commit()

    return Response(
        content=file_bytes,
        media_type=file_type,
        headers={
            "Content-Disposition": f'attachment; filename="{file_name}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/documents/{document_id}/share")
def share_document(
    document_id: uuid.UUID,
    request: Request,
    email: str = Form(...),
    level: str = Form(...),
    expires_hours: str = Form(""),
    csrf_token: str = Form(""),
    user: User = Depends(get_current_user),
    db: DBSession = Depends(get_db),
):
    raw_session = request.cookies.get(SESSION_COOKIE_NAME)
    if not verify_csrf_token(csrf_token, raw_session):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token")

    doc, _ = require_access(db, user, document_id, "owner", ip=_client_ip(request))

    if level not in ("view", "download"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid permission level")
    grant_level = GrantLevel(level)

    target = db.scalar(select(User).where(User.email == email.strip().lower()))
    if target is None or target.id == doc.owner_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot share with that user")

    expires_at = None
    if expires_hours.strip():
        try:
            hours = int(expires_hours.strip())
        except ValueError:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Expiry hours must be an integer between 1 and 8760")
        if hours < 1 or hours > 8760:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Expiry hours must be between 1 and 8760")
        expires_at = datetime.now(timezone.utc) + timedelta(hours=hours)

    existing = db.scalar(
        select(Grant).where(
            Grant.document_id == doc.id,
            Grant.user_id == target.id,
            Grant.revoked_at.is_(None),
        )
    )
    if existing is not None:
        old_level = existing.level.value
        existing.level = grant_level
        existing.expires_at = expires_at
        audit.record(
            db,
            actor_id=user.id,
            action="change_permission",
            document_id=doc.id,
            target_user_id=target.id,
            ip=_client_ip(request),
            outcome="success",
            details={"old_level": old_level, "new_level": grant_level.value},
        )
    else:
        db.add(
            Grant(
                document_id=doc.id,
                user_id=target.id,
                level=grant_level,
                granted_by=user.id,
                expires_at=expires_at,
            )
        )
        audit.record(
            db,
            actor_id=user.id,
            action="share",
            document_id=doc.id,
            target_user_id=target.id,
            ip=_client_ip(request),
            outcome="success",
            details={"level": grant_level.value},
        )
    db.commit()
    return RedirectResponse(url=f"/documents/{doc.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/documents/{document_id}/revoke")
def revoke_document(
    document_id: uuid.UUID,
    request: Request,
    target_user_id: uuid.UUID = Form(...),
    csrf_token: str = Form(""),
    user: User = Depends(get_current_user),
    db: DBSession = Depends(get_db),
):
    raw_session = request.cookies.get(SESSION_COOKIE_NAME)
    if not verify_csrf_token(csrf_token, raw_session):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token")

    doc, _ = require_access(db, user, document_id, "owner", ip=_client_ip(request))

    grant = db.scalar(
        select(Grant).where(
            Grant.document_id == doc.id,
            Grant.user_id == target_user_id,
            Grant.revoked_at.is_(None),
        )
    )
    if grant is not None:
        grant.revoked_at = datetime.now(timezone.utc)
        audit.record(
            db,
            actor_id=user.id,
            action="revoke",
            document_id=doc.id,
            target_user_id=target_user_id,
            ip=_client_ip(request),
            outcome="success",
        )
        db.commit()

    return RedirectResponse(url=f"/documents/{doc.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/documents/{document_id}/delete")
def delete_document(
    document_id: uuid.UUID,
    request: Request,
    csrf_token: str = Form(""),
    user: User = Depends(get_current_user),
    db: DBSession = Depends(get_db),
):
    raw_session = request.cookies.get(SESSION_COOKIE_NAME)
    if not verify_csrf_token(csrf_token, raw_session):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token")

    doc, _ = require_access(db, user, document_id, "owner", ip=_client_ip(request))
    now = datetime.now(timezone.utc)
    doc.deleted_at = now
    doc.data = None  # Wipe file bytes on delete

    active_grants = db.scalars(
        select(Grant).where(Grant.document_id == doc.id, Grant.revoked_at.is_(None))
    ).all()
    for g in active_grants:
        g.revoked_at = now

    audit.record(
        db,
        actor_id=user.id,
        action="delete",
        document_id=doc.id,
        ip=_client_ip(request),
        outcome="success",
    )
    db.commit()
    return RedirectResponse(url="/documents", status_code=status.HTTP_303_SEE_OTHER)
