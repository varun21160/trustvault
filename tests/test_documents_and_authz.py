import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.models.audit_log import AuditLog
from app.models.document import Document
from app.models.session import Session as UserSession
from app.models.user import User
from app.services.auth import SESSION_COOKIE_NAME, hash_token
from tests.conftest import extract_csrf


def _signup_and_login(client, email: str, password: str = "strongpassword123") -> None:
    csrf = extract_csrf(client.get("/signup").text)
    r = client.post(
        "/signup",
        data={"email": email, "password": password, "csrf_token": csrf},
        follow_redirects=False,
    )
    assert r.status_code == 303


def _upload_txt(client, filename: str = "secret.txt", content: bytes = b"top secret") -> uuid.UUID:
    csrf = extract_csrf(client.get("/documents/upload").text)
    r = client.post(
        "/documents/upload",
        data={"csrf_token": csrf},
        files={"file": (filename, content, "text/plain")},
        follow_redirects=False,
    )
    assert r.status_code == 303
    doc_id = r.headers["location"].split("/")[-1]
    return uuid.UUID(doc_id)


def test_g1_no_unauthorised_access(client, db_session):
    _signup_and_login(client, "owner@example.com")
    doc_id = _upload_txt(client)

    # 1. No session -> 401
    client.cookies.clear()
    assert client.get(f"/documents/{doc_id}").status_code == 401
    assert client.get(f"/documents/{doc_id}/view").status_code == 401
    assert client.get(f"/documents/{doc_id}/download").status_code == 401

    # 2. Other user -> 404 (not 403)
    _signup_and_login(client, "stranger@example.com")
    assert client.get(f"/documents/{doc_id}").status_code == 404
    assert client.get(f"/documents/{doc_id}/view").status_code == 404
    assert client.get(f"/documents/{doc_id}/download").status_code == 404

    # 3. Guessed random UUID -> 404
    random_id = uuid.uuid4()
    assert client.get(f"/documents/{random_id}").status_code == 404

    # 4. Expired session -> 401
    raw_tok = client.cookies.get(SESSION_COOKIE_NAME)
    sess = db_session.scalar(select(UserSession).where(UserSession.token_hash == hash_token(raw_tok)))
    sess.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db_session.commit()
    assert client.get(f"/documents/{doc_id}").status_code == 401

    denied_count = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "access_denied", AuditLog.outcome == "denied")
    ).all()
    assert len(denied_count) >= 4


def test_g2_revoke_is_immediate(client, db_session):
    _signup_and_login(client, "alice@example.com")
    doc_id = _upload_txt(client)
    alice_cookie = client.cookies.get(SESSION_COOKIE_NAME)

    client.cookies.clear()
    _signup_and_login(client, "bob@example.com")
    bob = db_session.scalar(select(User).where(User.email == "bob@example.com"))
    bob_cookie = client.cookies.get(SESSION_COOKIE_NAME)

    # Alice shares with Bob at download level
    client.cookies.set(SESSION_COOKIE_NAME, alice_cookie)
    csrf = extract_csrf(client.get(f"/documents/{doc_id}").text)
    r = client.post(
        f"/documents/{doc_id}/share",
        data={"email": "bob@example.com", "level": "download", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert r.status_code == 303

    # Bob can download
    client.cookies.set(SESSION_COOKIE_NAME, bob_cookie)
    assert client.get(f"/documents/{doc_id}/download").status_code == 200

    # Alice revokes Bob
    client.cookies.set(SESSION_COOKIE_NAME, alice_cookie)
    csrf = extract_csrf(client.get(f"/documents/{doc_id}").text)
    r = client.post(
        f"/documents/{doc_id}/revoke",
        data={"target_user_id": str(bob.id), "csrf_token": csrf},
        follow_redirects=False,
    )
    assert r.status_code == 303

    # Bob is immediately refused on the exact same URLs
    client.cookies.set(SESSION_COOKIE_NAME, bob_cookie)
    assert client.get(f"/documents/{doc_id}/download").status_code == 404
    assert client.get(f"/documents/{doc_id}/view").status_code == 404
    assert client.get(f"/documents/{doc_id}").status_code == 404


def test_g3_view_only_cannot_download(client):
    _signup_and_login(client, "owner3@example.com")
    doc_id = _upload_txt(client)
    owner_cookie = client.cookies.get(SESSION_COOKIE_NAME)

    client.cookies.clear()
    _signup_and_login(client, "viewer@example.com")
    viewer_cookie = client.cookies.get(SESSION_COOKIE_NAME)

    client.cookies.set(SESSION_COOKIE_NAME, owner_cookie)
    csrf = extract_csrf(client.get(f"/documents/{doc_id}").text)
    client.post(
        f"/documents/{doc_id}/share",
        data={"email": "viewer@example.com", "level": "view", "csrf_token": csrf},
    )

    client.cookies.set(SESSION_COOKIE_NAME, viewer_cookie)
    assert client.get(f"/documents/{doc_id}/view").status_code == 200
    assert client.get(f"/documents/{doc_id}/download").status_code == 404


def test_g4_non_owner_with_download_cannot_share_revoke_or_delete(client, db_session):
    _signup_and_login(client, "owner4@example.com")
    doc_id = _upload_txt(client)
    owner_cookie = client.cookies.get(SESSION_COOKIE_NAME)

    client.cookies.clear()
    _signup_and_login(client, "downloader@example.com")
    downloader_cookie = client.cookies.get(SESSION_COOKIE_NAME)
    downloader = db_session.scalar(select(User).where(User.email == "downloader@example.com"))

    client.cookies.set(SESSION_COOKIE_NAME, owner_cookie)
    csrf = extract_csrf(client.get(f"/documents/{doc_id}").text)
    client.post(
        f"/documents/{doc_id}/share",
        data={"email": "downloader@example.com", "level": "download", "csrf_token": csrf},
    )

    # Downloader tries to share, revoke, and delete -> all 404
    client.cookies.set(SESSION_COOKIE_NAME, downloader_cookie)
    d_csrf = extract_csrf(client.get(f"/documents/{doc_id}").text)

    assert (
        client.post(
            f"/documents/{doc_id}/share",
            data={"email": "someone@example.com", "level": "view", "csrf_token": d_csrf},
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/documents/{doc_id}/revoke",
            data={"target_user_id": str(downloader.id), "csrf_token": d_csrf},
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/documents/{doc_id}/delete",
            data={"csrf_token": d_csrf},
        ).status_code
        == 404
    )

    # Document is still alive
    doc = db_session.scalar(select(Document).where(Document.id == doc_id))
    assert doc.deleted_at is None


def test_upload_rejects_disallowed_magic_bytes_and_oversized(client):
    _signup_and_login(client, "uploader@example.com")
    csrf = extract_csrf(client.get("/documents/upload").text)

    # Disallowed binary (PE/MZ executable disguised as .txt)
    r_bad_type = client.post(
        "/documents/upload",
        data={"csrf_token": csrf},
        files={"file": ("evil.txt", b"MZ\x90\x00\x03\x00\x00\x00", "text/plain")},
    )
    assert r_bad_type.status_code == 400

    # Oversized (> 5 MB)
    r_big = client.post(
        "/documents/upload",
        data={"csrf_token": csrf},
        files={"file": ("big.txt", b"a" * (5 * 1024 * 1024 + 1), "text/plain")},
    )
    assert r_big.status_code == 400


def test_access_denied_persisted_on_404(client, db_session):
    _signup_and_login(client, "owner_persist@example.com")
    doc_id = _upload_txt(client)

    client.cookies.clear()
    _signup_and_login(client, "attacker_persist@example.com")
    r = client.get(f"/documents/{doc_id}/download")
    assert r.status_code == 404

    # Verify in a fresh query that access_denied was committed despite 404
    db_session.expire_all()
    row = db_session.scalar(
        select(AuditLog).where(
            AuditLog.action == "access_denied",
            AuditLog.document_id == doc_id,
            AuditLog.outcome == "denied",
        )
    )
    assert row is not None


def test_delete_nulls_data_and_returns_404_to_owner(client, db_session):
    _signup_and_login(client, "del_owner@example.com")
    doc_id = _upload_txt(client, content=b"sensitive bytes")

    csrf = extract_csrf(client.get(f"/documents/{doc_id}").text)
    r = client.post(f"/documents/{doc_id}/delete", data={"csrf_token": csrf}, follow_redirects=False)
    assert r.status_code == 303

    # Owner gets 404 on deleted document
    assert client.get(f"/documents/{doc_id}").status_code == 404
    assert client.get(f"/documents/{doc_id}/download").status_code == 404

    db_session.expire_all()
    doc = db_session.scalar(select(Document).where(Document.id == doc_id))
    assert doc.deleted_at is not None
    assert doc.data is None


def test_admin_can_share_revoke_and_delete_via_require_access(client, db_session):
    from app.models.user import UserRole
    from app.services.auth import hash_password

    _signup_and_login(client, "doc_owner@example.com")
    doc_id = _upload_txt(client)

    client.cookies.clear()
    _signup_and_login(client, "recipient@example.com")
    recipient = db_session.scalar(select(User).where(User.email == "recipient@example.com"))

    # Create admin directly in DB
    admin = User(
        email="admin@example.com",
        password_hash=hash_password("adminpassword123"),
        role=UserRole.admin,
    )
    db_session.add(admin)
    db_session.commit()

    client.cookies.clear()
    login_csrf = extract_csrf(client.get("/login").text)
    client.post(
        "/login",
        data={"email": "admin@example.com", "password": "adminpassword123", "csrf_token": login_csrf},
    )

    # Admin shares, revokes, and deletes
    csrf = extract_csrf(client.get(f"/documents/{doc_id}").text)
    assert (
        client.post(
            f"/documents/{doc_id}/share",
            data={"email": "recipient@example.com", "level": "view", "csrf_token": csrf},
            follow_redirects=False,
        ).status_code
        == 303
    )
    assert (
        client.post(
            f"/documents/{doc_id}/revoke",
            data={"target_user_id": str(recipient.id), "csrf_token": csrf},
            follow_redirects=False,
        ).status_code
        == 303
    )
    assert (
        client.post(
            f"/documents/{doc_id}/delete",
            data={"csrf_token": csrf},
            follow_redirects=False,
        ).status_code
        == 303
    )


def test_filename_path_traversal_sanitised(client, db_session):
    _signup_and_login(client, "traversal@example.com")
    for bad_name in ("../../etc/passwd.txt", "..\\evil.txt"):
        doc_id = _upload_txt(client, filename=bad_name, content=b"safe")
        doc = db_session.scalar(select(Document).where(Document.id == doc_id))
        assert "/" not in doc.original_name
        assert "\\" not in doc.original_name
        assert ".." not in doc.original_name


def test_xss_filename_escaped_across_pages(client):
    _signup_and_login(client, "xss_owner@example.com")
    doc_id = _upload_txt(client, filename="<script>alert(1)</script>.txt", content=b"hello")

    for path in ("/documents", f"/documents/{doc_id}", "/audit"):
        r = client.get(path)
        assert r.status_code == 200
        assert "<script>alert(1)</script>" not in r.text


def test_upload_rejects_large_content_length_with_413(client):
    _signup_and_login(client, "cl413@example.com")
    csrf = extract_csrf(client.get("/documents/upload").text)
    r = client.post(
        "/documents/upload",
        data={"csrf_token": csrf},
        files={"file": ("small.txt", b"ok", "text/plain")},
        headers={"Content-Length": str(6 * 1024 * 1024)},
    )
    assert r.status_code == 413


def test_view_reads_bytes_before_commit(client, db_session):
    from sqlalchemy import inspect

    _signup_and_login(client, "view_order@example.com")
    doc_id = _upload_txt(client, content=b"view-before-commit")

    # Ensure Document.data is unloaded in session before /view
    db_session.expire_all()
    orig_commit = db_session.commit
    data_loaded_at_commit = []

    def spy_commit():
        doc = db_session.scalar(select(Document).where(Document.id == doc_id))
        data_loaded_at_commit.append("data" not in inspect(doc).unloaded)
        return orig_commit()

    db_session.commit = spy_commit
    try:
        r = client.get(f"/documents/{doc_id}/view")
        assert r.status_code == 200
        assert r.content == b"view-before-commit"
        assert data_loaded_at_commit == [True]
    finally:
        db_session.commit = orig_commit


def test_document_integrity_check_refuses_tampered_bytes(client, db_session):
    _signup_and_login(client, "integrity@example.com")
    doc_id = _upload_txt(client, content=b"original-content")

    # Normal download works
    assert client.get(f"/documents/{doc_id}/download").status_code == 200

    # Tamper with stored bytes directly in DB
    doc = db_session.scalar(select(Document).where(Document.id == doc_id))
    assert doc is not None
    doc.data = b"tampered-content"
    db_session.commit()

    r = client.get(f"/documents/{doc_id}/download")
    assert r.status_code == 500
    assert "original-content" not in r.text
    assert "tampered-content" not in r.text

    row = db_session.scalar(
        select(AuditLog).where(
            AuditLog.document_id == doc_id,
            AuditLog.action == "integrity_failed",
            AuditLog.outcome == "denied",
        )
    )
    assert row is not None


def test_per_document_access_history_owner_only(client):
    _signup_and_login(client, "hist_owner@example.com")
    doc_id = _upload_txt(client, content=b"history-test")
    owner_cookie = client.cookies.get(SESSION_COOKIE_NAME)

    client.cookies.clear()
    _signup_and_login(client, "hist_viewer@example.com")
    viewer_cookie = client.cookies.get(SESSION_COOKIE_NAME)

    client.cookies.clear()
    _signup_and_login(client, "hist_stranger@example.com")
    stranger_cookie = client.cookies.get(SESSION_COOKIE_NAME)

    # Owner shares with viewer
    client.cookies.set(SESSION_COOKIE_NAME, owner_cookie)
    csrf = extract_csrf(client.get(f"/documents/{doc_id}").text)
    client.post(
        f"/documents/{doc_id}/share",
        data={"email": "hist_viewer@example.com", "level": "view", "csrf_token": csrf},
    )

    # Owner sees Access History
    r_owner = client.get(f"/documents/{doc_id}")
    assert r_owner.status_code == 200
    assert "Access History (Last 50)" in r_owner.text
    assert "hist_owner@example.com" in r_owner.text

    # Viewer does NOT see Access History
    client.cookies.set(SESSION_COOKIE_NAME, viewer_cookie)
    r_viewer = client.get(f"/documents/{doc_id}")
    assert r_viewer.status_code == 200
    assert "Access History (Last 50)" not in r_viewer.text

    # Stranger gets 404
    client.cookies.set(SESSION_COOKIE_NAME, stranger_cookie)
    assert client.get(f"/documents/{doc_id}").status_code == 404
