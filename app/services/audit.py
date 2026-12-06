import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog

GENESIS_HASH = "0" * 64
AUDIT_LOCK_ID = 987654321


def _canonical_json(
    ts: datetime,
    actor_id: uuid.UUID | None,
    action: str,
    document_id: uuid.UUID | None,
    target_user_id: uuid.UUID | None,
    ip: str | None,
    outcome: str,
    details: dict[str, Any] | None,
) -> str:
    """Produce deterministic canonical JSON for hash-chain computation."""
    ts_utc = ts.astimezone(timezone.utc) if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    payload = {
        "ts": ts_utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "actor_id": str(actor_id) if actor_id else None,
        "action": action,
        "document_id": str(document_id) if document_id else None,
        "target_user_id": str(target_user_id) if target_user_id else None,
        "ip": ip,
        "outcome": outcome,
        "details": details,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def compute_entry_hash(
    prev_hash: str,
    ts: datetime,
    actor_id: uuid.UUID | None,
    action: str,
    document_id: uuid.UUID | None,
    target_user_id: uuid.UUID | None,
    ip: str | None,
    outcome: str,
    details: dict[str, Any] | None,
) -> str:
    """Compute SHA-256(prev_hash + canonical_json)."""
    canonical = _canonical_json(ts, actor_id, action, document_id, target_user_id, ip, outcome, details)
    return hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()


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
    Record a tamper-evident audit event in the SAME database transaction as the action.
    Serialises inserts on PostgreSQL via pg_advisory_xact_lock so the hash chain cannot fork.
    """
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:lock_id)"), {"lock_id": AUDIT_LOCK_ID})

    last_hash = db.scalar(select(AuditLog.entry_hash).order_by(AuditLog.id.desc()).limit(1))
    prev_hash = last_hash if last_hash else GENESIS_HASH

    now = datetime.now(timezone.utc)
    entry_hash = compute_entry_hash(
        prev_hash=prev_hash,
        ts=now,
        actor_id=actor_id,
        action=action,
        document_id=document_id,
        target_user_id=target_user_id,
        ip=ip,
        outcome=outcome,
        details=details,
    )

    entry = AuditLog(
        ts=now,
        actor_id=actor_id,
        action=action,
        document_id=document_id,
        target_user_id=target_user_id,
        ip=ip,
        outcome=outcome,
        details=details,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(entry)
    return entry


def verify_chain(db: Session) -> tuple[bool, int, int | None]:
    """
    Recompute the entire audit_log hash chain in id order.
    Returns (is_valid, total_rows, first_broken_id).
    """
    rows = db.scalars(select(AuditLog).order_by(AuditLog.id.asc())).all()
    expected_prev = GENESIS_HASH
    for row in rows:
        if row.prev_hash != expected_prev:
            return False, len(rows), row.id
        expected_hash = compute_entry_hash(
            prev_hash=row.prev_hash,
            ts=row.ts,
            actor_id=row.actor_id,
            action=row.action,
            document_id=row.document_id,
            target_user_id=row.target_user_id,
            ip=row.ip,
            outcome=row.outcome,
            details=row.details,
        )
        if row.entry_hash != expected_hash:
            return False, len(rows), row.id
        expected_prev = row.entry_hash
    return True, len(rows), None
