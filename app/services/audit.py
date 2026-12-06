import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog


def record(
    db: Session,
    actor_id: uuid.UUID | None,
    action: str,
    document_id: uuid.UUID | None = None,
    target_user_id: uuid.UUID | None = None,
    ip: str | None = None,
    outcome: str = "success",
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """
    Record an audit event in the SAME database transaction as the action.
    Does not commit; the caller's transaction commits both together.
    Hash-chain linking (prev_hash / entry_hash) will be added in Phase 4.
    """
    entry = AuditLog(
        actor_id=actor_id,
        action=action,
        document_id=document_id,
        target_user_id=target_user_id,
        ip=ip,
        outcome=outcome,
        details=details,
        prev_hash="",
        entry_hash="",
    )
    db.add(entry)
    return entry
