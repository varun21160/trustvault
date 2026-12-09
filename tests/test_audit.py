import uuid

from sqlalchemy import select, text

from app.models.audit_log import AuditLog
from app.models.user import User, UserRole
from app.services import audit
from app.services.auth import SESSION_COOKIE_NAME, hash_password
from tests.conftest import extract_csrf


def _signup(client, email: str) -> str:
    csrf = extract_csrf(client.get("/signup").text)
    r = client.post(
        "/signup",
        data={"email": email, "password": "strongpassword123", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert r.status_code == 303
    return client.cookies.get(SESSION_COOKIE_NAME)


def test_g5_all_actions_and_hash_chain_verification(client, db_session):
    alice_cookie = _signup(client, "alice_audit@example.com")
    client.cookies.clear()
    bob_cookie = _signup(client, "bob_audit@example.com")
    bob = db_session.scalar(select(User).where(User.email == "bob_audit@example.com"))

    # Failed login
    csrf = extract_csrf(client.get("/login").text)
    client.post("/login", data={"email": "bob_audit@example.com", "password": "wrong", "csrf_token": csrf})

    # Alice uploads, shares, changes permission, views, downloads, revokes, deletes, logs out
    client.cookies.set(SESSION_COOKIE_NAME, alice_cookie)
    up_csrf = extract_csrf(client.get("/documents/upload").text)
    r = client.post(
        "/documents/upload",
        data={"csrf_token": up_csrf},
        files={"file": ("audit.txt", b"hello audit", "text/plain")},
        follow_redirects=False,
    )
    doc_id = uuid.UUID(r.headers["location"].split("/")[-1])

    det_csrf = extract_csrf(client.get(f"/documents/{doc_id}").text)
    client.post(f"/documents/{doc_id}/share", data={"email": "bob_audit@example.com", "level": "view", "csrf_token": det_csrf})
    client.post(f"/documents/{doc_id}/share", data={"email": "bob_audit@example.com", "level": "download", "csrf_token": det_csrf})
    client.get(f"/documents/{doc_id}/view")
    client.get(f"/documents/{doc_id}/download")
    client.post(f"/documents/{doc_id}/revoke", data={"target_user_id": str(bob.id), "csrf_token": det_csrf})

    # Bob tries denied access
    client.cookies.set(SESSION_COOKIE_NAME, bob_cookie)
    assert client.get(f"/documents/{doc_id}/download").status_code == 404

    # Alice deletes & logs out
    client.cookies.set(SESSION_COOKIE_NAME, alice_cookie)
    client.post(f"/documents/{doc_id}/delete", data={"csrf_token": det_csrf})
    client.post("/logout", data={"csrf_token": det_csrf})

    actions = set(db_session.scalars(select(AuditLog.action)).all())
    expected = {
        "signup",
        "login_failed",
        "upload",
        "share",
        "change_permission",
        "view",
        "download",
        "revoke",
        "access_denied",
        "delete",
        "logout",
    }
    assert expected.issubset(actions)

    is_valid, total, broken_id = audit.verify_chain(db_session)
    assert is_valid is True
    assert total >= len(expected)
    assert broken_id is None


def test_g5_tampering_detected_by_verify(client, db_session):
    _signup(client, "tamper@example.com")
    is_valid, _, _ = audit.verify_chain(db_session)
    assert is_valid is True

    # Simulate direct DB tampering (on SQLite test DB where Postgres trigger isn't present)
    first_row = db_session.scalar(select(AuditLog).order_by(AuditLog.id.asc()).limit(1))
    db_session.execute(
        text("UPDATE audit_log SET action = 'tampered' WHERE id = :id"),
        {"id": first_row.id},
    )
    db_session.commit()
    db_session.expire_all()

    is_valid, _, broken_id = audit.verify_chain(db_session)
    assert is_valid is False
    assert broken_id == first_row.id


def test_audit_idor_and_admin_only_verify(client, db_session):
    alice_cookie = _signup(client, "alice_idor@example.com")
    up_csrf = extract_csrf(client.get("/documents/upload").text)
    r = client.post(
        "/documents/upload",
        data={"csrf_token": up_csrf},
        files={"file": ("secret_audit.txt", b"secret", "text/plain")},
        follow_redirects=False,
    )
    alice_doc_id = r.headers["location"].split("/")[-1]

    client.cookies.clear()
    _signup(client, "bob_idor@example.com")
    # Bob cannot see Alice's document in /audit
    r_audit = client.get(f"/audit?document_id={alice_doc_id}")
    assert r_audit.status_code == 200
    assert "No audit entries found." in r_audit.text

    # Non-admin cannot access /audit/verify
    assert client.get("/audit/verify").status_code == 403

    # Admin can access /audit/verify
    admin = User(email="admin_v@example.com", password_hash=hash_password("adminpass123"), role=UserRole.admin)
    db_session.add(admin)
    db_session.commit()
    client.cookies.clear()
    csrf = extract_csrf(client.get("/login").text)
    client.post("/login", data={"email": "admin_v@example.com", "password": "adminpass123", "csrf_token": csrf})
    r_verify = client.get("/audit/verify")
    assert r_verify.status_code == 200
    assert "VALID" in r_verify.text


def test_audit_page_shows_emails_without_leaking_unrelated_users(client):
    _signup(client, "unrelated_user@example.com")
    up_csrf = extract_csrf(client.get("/documents/upload").text)
    client.post(
        "/documents/upload",
        data={"csrf_token": up_csrf},
        files={"file": ("unrelated.txt", b"u", "text/plain")},
    )

    client.cookies.clear()
    _signup(client, "viewer_owner@example.com")
    up_csrf2 = extract_csrf(client.get("/documents/upload").text)
    client.post(
        "/documents/upload",
        data={"csrf_token": up_csrf2},
        files={"file": ("mine.txt", b"m", "text/plain")},
    )

    r = client.get("/audit")
    assert r.status_code == 200
    assert "viewer_owner@example.com" in r.text
    assert "unrelated_user@example.com" not in r.text


def test_offline_audit_export_and_verifier(client, db_session, tmp_path):
    import json
    from scripts.verify_audit_export import compute_entry_hash, verify_file

    _signup(client, "exp_user@example.com")
    # Non-admin refused on /audit/export
    assert client.get("/audit/export").status_code == 403

    admin = User(email="admin_exp@example.com", password_hash=hash_password("adminpass123"), role=UserRole.admin)
    db_session.add(admin)
    db_session.commit()

    client.cookies.clear()
    csrf = extract_csrf(client.get("/login").text)
    client.post("/login", data={"email": "admin_exp@example.com", "password": "adminpass123", "csrf_token": csrf})

    r = client.get("/audit/export")
    assert r.status_code == 200
    assert r.headers.get("cache-control") == "no-store"

    export_file = tmp_path / "audit_export.jsonl"
    export_file.write_text(r.text, encoding="utf-8")

    ok, broken_id = verify_file(str(export_file))
    assert ok is True
    assert broken_id is None

    # Tamper with first row's action -> verifier must fail on that row
    lines = export_file.read_text(encoding="utf-8").splitlines()
    first = json.loads(lines[0])
    # Also confirm script hashing matches services/audit.py
    assert compute_entry_hash(first) == first["entry_hash"]
    first["action"] = "tampered"
    lines[0] = json.dumps(first)
    export_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok2, broken_id2 = verify_file(str(export_file))
    assert ok2 is False
    assert broken_id2 == first["id"]
