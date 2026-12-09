import json
import uuid
from collections.abc import Sequence
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import false, select
from sqlalchemy.orm import Session as DBSession

from app.database import get_db
from app.deps import get_current_user, require_admin
from app.models.audit_log import AuditLog
from app.models.document import Document
from app.models.user import User, UserRole
from app.security import limiter
from app.services import ai_analyst, alerts, audit
from app.services.auth import SESSION_COOKIE_NAME, generate_csrf_token, verify_csrf_token

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")


def _lookup_user_emails(db: DBSession, entries: Sequence[AuditLog]) -> dict[uuid.UUID, str]:
    user_ids = {e.actor_id for e in entries if e.actor_id} | {
        e.target_user_id for e in entries if e.target_user_id
    }
    if not user_ids:
        return {}
    rows = db.execute(select(User.id, User.email).where(User.id.in_(user_ids))).all()
    return {uid: email for uid, email in rows}


def _csrf_for(request: Request) -> str:
    return generate_csrf_token(request.cookies.get(SESSION_COOKIE_NAME, ""))


@router.get("/audit", response_class=HTMLResponse)
def view_audit_log(
    request: Request,
    document_id: str | None = None,
    action: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    user: User = Depends(get_current_user),
    db: DBSession = Depends(get_db),
):
    stmt = select(AuditLog).order_by(AuditLog.id.desc()).limit(200)

    if user.role != UserRole.admin:
        # Non-admins may only see audit rows for documents they own.
        owned_doc_ids = select(Document.id).where(Document.owner_id == user.id)
        stmt = stmt.where(AuditLog.document_id.in_(owned_doc_ids))

    if document_id:
        try:
            doc_uuid = uuid.UUID(document_id.strip())
            stmt = stmt.where(AuditLog.document_id == doc_uuid)
        except ValueError:
            stmt = stmt.where(false())

    if action:
        stmt = stmt.where(AuditLog.action == action.strip())

    if date_from:
        try:
            dt_from = datetime.fromisoformat(date_from).replace(tzinfo=timezone.utc)
            stmt = stmt.where(AuditLog.ts >= dt_from)
        except ValueError:
            pass

    if date_to:
        try:
            dt_to = datetime.fromisoformat(date_to).replace(tzinfo=timezone.utc)
            stmt = stmt.where(AuditLog.ts <= dt_to)
        except ValueError:
            pass

    entries = db.scalars(stmt).all()
    user_emails = _lookup_user_emails(db, entries)
    suspicious_alerts = alerts.detect_suspicious_activity(entries)
    return templates.TemplateResponse(
        request,
        "audit.html",
        {
            "user": user,
            "csrf_token": _csrf_for(request),
            "entries": entries,
            "user_emails": user_emails,
            "suspicious_alerts": suspicious_alerts,
            "ai_summary": None,
            "filters": {
                "document_id": document_id or "",
                "action": action or "",
                "date_from": date_from or "",
                "date_to": date_to or "",
            },
            "error": None,
        },
    )


@router.get("/audit/verify", response_class=HTMLResponse)
def verify_audit_chain(
    request: Request,
    user: User = Depends(require_admin),
    db: DBSession = Depends(get_db),
):
    is_valid, total_rows, first_broken_id = audit.verify_chain(db)
    latest_hash = db.scalar(select(AuditLog.entry_hash).order_by(AuditLog.id.desc()).limit(1)) or audit.GENESIS_HASH
    return templates.TemplateResponse(
        request,
        "audit_verify.html",
        {
            "user": user,
            "csrf_token": _csrf_for(request),
            "is_valid": is_valid,
            "total_rows": total_rows,
            "first_broken_id": first_broken_id,
            "latest_hash": latest_hash,
            "error": None,
        },
    )


@router.post("/audit/analyze", response_class=HTMLResponse)
@limiter.limit("5/minute")
def analyze_audit(
    request: Request,
    csrf_token: str = Form(""),
    user: User = Depends(get_current_user),
    db: DBSession = Depends(get_db),
):
    raw_session = request.cookies.get(SESSION_COOKIE_NAME)
    if not verify_csrf_token(csrf_token, raw_session):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token")

    stmt = select(AuditLog).order_by(AuditLog.id.desc()).limit(100)
    if user.role != UserRole.admin:
        owned_doc_ids = select(Document.id).where(Document.owner_id == user.id)
        stmt = stmt.where(AuditLog.document_id.in_(owned_doc_ids))

    entries = db.scalars(stmt).all()
    user_emails = _lookup_user_emails(db, entries)
    suspicious_alerts = alerts.detect_suspicious_activity(entries)
    ai_summary = ai_analyst.analyze_audit_metadata(entries)

    return templates.TemplateResponse(
        request,
        "audit.html",
        {
            "user": user,
            "csrf_token": _csrf_for(request),
            "entries": entries,
            "user_emails": user_emails,
            "suspicious_alerts": suspicious_alerts,
            "ai_summary": ai_summary,
            "filters": {"document_id": "", "action": "", "date_from": "", "date_to": ""},
            "error": None,
        },
    )


@router.get("/audit/export")
def export_audit_log(
    request: Request,
    user: User = Depends(require_admin),
    db: DBSession = Depends(get_db),
):
    ip = request.client.host if request.client else None
    audit.record(db, actor_id=user.id, action="audit_export", ip=ip, outcome="success")
    db.commit()

    rows = db.scalars(select(AuditLog).order_by(AuditLog.id.asc())).all()
    lines = []
    latest_hash = audit.GENESIS_HASH
    for row in rows:
        ts_utc = row.ts.astimezone(timezone.utc) if row.ts.tzinfo else row.ts.replace(tzinfo=timezone.utc)
        lines.append(
            json.dumps(
                {
                    "id": row.id,
                    "ts": ts_utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                    "actor_id": str(row.actor_id) if row.actor_id else None,
                    "action": row.action,
                    "document_id": str(row.document_id) if row.document_id else None,
                    "target_user_id": str(row.target_user_id) if row.target_user_id else None,
                    "ip": row.ip,
                    "outcome": row.outcome,
                    "details": row.details,
                    "prev_hash": row.prev_hash,
                    "entry_hash": row.entry_hash,
                }
            )
        )
        latest_hash = row.entry_hash

    lines.append(json.dumps({"summary": True, "row_count": len(rows), "latest_hash": latest_hash}))
    return Response(
        content="\n".join(lines) + "\n",
        media_type="application/x-ndjson",
        headers={
            "Content-Disposition": 'attachment; filename="audit_export.jsonl"',
            "Cache-Control": "no-store",
        },
    )
