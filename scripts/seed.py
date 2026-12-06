"""
Seed script for TrustVault.
Creates 1 admin (from ADMIN_EMAIL / ADMIN_PASSWORD env vars), 3 demo users, and sample documents.
Safe to run multiple times (idempotent).
"""

import os
from sqlalchemy import select

from app.database import SessionLocal
from app.models.document import Document
from app.models.grant import Grant, GrantLevel
from app.models.user import User, UserRole
from app.services import audit
from app.services.auth import hash_password
from app.services.documents import compute_sha256


def get_or_create_user(db, email: str, password: str, role: UserRole) -> User:
    user = db.scalar(select(User).where(User.email == email))
    if user is None:
        user = User(email=email, password_hash=hash_password(password), role=role)
        db.add(user)
        db.flush()
    return user


def main() -> None:
    admin_email = os.getenv("ADMIN_EMAIL", "admin@trustvault.local").strip().lower()
    admin_password = os.getenv("ADMIN_PASSWORD", "AdminPass123!")

    db = SessionLocal()
    try:
        admin = get_or_create_user(db, admin_email, admin_password, UserRole.admin)
        alice = get_or_create_user(db, "alice@demo.local", "DemoPass123!", UserRole.user)
        bob = get_or_create_user(db, "bob@demo.local", "DemoPass123!", UserRole.user)
        carol = get_or_create_user(db, "carol@demo.local", "DemoPass123!", UserRole.user)

        existing_doc = db.scalar(select(Document).where(Document.owner_id == alice.id))
        if existing_doc is None:
            content = b"TrustVault confidential Q4 financial summary.\nDo not distribute."
            doc = Document(
                owner_id=alice.id,
                original_name="q4_summary.txt",
                content_type="text/plain",
                size_bytes=len(content),
                sha256=compute_sha256(content),
                data=content,
            )
            db.add(doc)
            db.flush()
            audit.record(db, actor_id=alice.id, action="upload", document_id=doc.id, outcome="success")

            db.add(Grant(document_id=doc.id, user_id=bob.id, level=GrantLevel.view, granted_by=alice.id))
            audit.record(
                db, actor_id=alice.id, action="share", document_id=doc.id, target_user_id=bob.id, outcome="success"
            )

        db.commit()
        print(f"Seeded admin ({admin.email}), demo users (alice, bob, carol @demo.local), and sample document.")
    finally:
        db.close()


if __name__ == "__main__":
    main()
