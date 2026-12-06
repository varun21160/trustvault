from sqlalchemy import select

from app.models.audit_log import AuditLog
from app.models.session import Session as UserSession
from app.models.user import User, UserRole
from app.services.auth import SESSION_COOKIE_NAME, hash_token
from tests.conftest import extract_csrf


def test_signup_creates_user_role_only_and_logs_audit(client, db_session):
    resp = client.get("/signup")
    assert resp.status_code == 200
    csrf = extract_csrf(resp.text)

    # Attempt role escalation by sending role=admin in form data.
    resp = client.post(
        "/signup",
        data={"email": "alice@example.com", "password": "strongpassword123", "role": "admin", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    assert SESSION_COOKIE_NAME in resp.cookies

    user = db_session.scalar(select(User).where(User.email == "alice@example.com"))
    assert user is not None
    assert user.role == UserRole.user

    audit_row = db_session.scalar(select(AuditLog).where(AuditLog.action == "signup"))
    assert audit_row is not None
    assert audit_row.actor_id == user.id
    assert audit_row.outcome == "success"


def test_login_logout_and_session_invalidation(client, db_session):
    # Sign up first
    csrf = extract_csrf(client.get("/signup").text)
    client.post(
        "/signup",
        data={"email": "bob@example.com", "password": "strongpassword123", "csrf_token": csrf},
        follow_redirects=False,
    )
    first_token = client.cookies.get(SESSION_COOKIE_NAME)
    assert first_token is not None

    # Log out
    home_csrf = extract_csrf(client.get("/").text)
    resp = client.post("/logout", data={"csrf_token": home_csrf}, follow_redirects=False)
    assert resp.status_code == 303

    # Old session must be marked revoked in DB
    old_sess = db_session.scalar(select(UserSession).where(UserSession.token_hash == hash_token(first_token)))
    assert old_sess is not None
    assert old_sess.revoked is True

    # Log back in -> must issue a NEW session token
    login_csrf = extract_csrf(client.get("/login").text)
    resp = client.post(
        "/login",
        data={"email": "bob@example.com", "password": "strongpassword123", "csrf_token": login_csrf},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    second_token = client.cookies.get(SESSION_COOKIE_NAME)
    assert second_token is not None
    assert second_token != first_token


def test_login_identical_error_for_unknown_user_and_wrong_password(client, db_session):
    csrf = extract_csrf(client.get("/signup").text)
    client.post(
        "/signup",
        data={"email": "carol@example.com", "password": "strongpassword123", "csrf_token": csrf},
    )
    client.cookies.clear()

    csrf1 = extract_csrf(client.get("/login").text)
    r_unknown = client.post(
        "/login",
        data={"email": "nobody@example.com", "password": "wrongpassword", "csrf_token": csrf1},
    )
    csrf2 = extract_csrf(client.get("/login").text)
    r_wrong_pw = client.post(
        "/login",
        data={"email": "carol@example.com", "password": "wrongpassword", "csrf_token": csrf2},
    )
    assert r_unknown.status_code == 401
    assert r_wrong_pw.status_code == 401
    assert "Invalid email or password." in r_unknown.text
    assert "Invalid email or password." in r_wrong_pw.text


def test_csrf_rejection_on_post_routes(client):
    client.get("/login")
    r1 = client.post("/login", data={"email": "a@b.com", "password": "password123", "csrf_token": "bad"})
    assert r1.status_code == 403

    client.get("/signup")
    r2 = client.post("/signup", data={"email": "a@b.com", "password": "password123", "csrf_token": "bad"})
    assert r2.status_code == 403

    r3 = client.post("/logout", data={"csrf_token": "bad"})
    assert r3.status_code == 403


def test_rate_limit_on_login_and_signup(client):
    signup_csrf = extract_csrf(client.get("/signup").text)
    for i in range(5):
        r = client.post(
            "/signup",
            data={"email": f"u{i}@example.com", "password": "short", "csrf_token": signup_csrf},
        )
        assert r.status_code == 400
    r_limited = client.post(
        "/signup",
        data={"email": "u99@example.com", "password": "short", "csrf_token": signup_csrf},
    )
    assert r_limited.status_code == 429

    login_csrf = extract_csrf(client.get("/login").text)
    for _ in range(10):
        r = client.post(
            "/login",
            data={"email": "nobody@example.com", "password": "wrong", "csrf_token": login_csrf},
        )
        assert r.status_code == 401
    r_login_limited = client.post(
        "/login",
        data={"email": "nobody@example.com", "password": "wrong", "csrf_token": login_csrf},
    )
    assert r_login_limited.status_code == 429


def test_cookie_flags_and_hashed_session_in_db(client, db_session):
    from fastapi.testclient import TestClient

    from app.config import settings
    from app.main import app

    csrf = extract_csrf(client.get("/signup").text)
    client.post(
        "/signup",
        data={"email": "cookie_test@example.com", "password": "strongpassword123", "csrf_token": csrf},
    )

    settings.cookie_secure = True
    try:
        with TestClient(app, base_url="https://testserver") as https_client:
            login_csrf = extract_csrf(https_client.get("/login").text)
            r = https_client.post(
                "/login",
                data={"email": "cookie_test@example.com", "password": "strongpassword123", "csrf_token": login_csrf},
                follow_redirects=False,
            )
            assert r.status_code == 303
            set_cookie = r.headers.get("set-cookie", "")
            assert "tv_session=" in set_cookie
            assert "HttpOnly" in set_cookie
            assert "SameSite=lax" in set_cookie
            assert "Secure" in set_cookie

            raw_token = r.cookies.get(SESSION_COOKIE_NAME)
            assert raw_token is not None
            sess = db_session.scalar(select(UserSession).where(UserSession.token_hash == hash_token(raw_token)))
            assert sess is not None
            assert sess.token_hash != raw_token
    finally:
        settings.cookie_secure = False


def test_production_rejects_insecure_default_secret_key():
    import pytest

    from app.config import DEV_SECRET_KEY, Settings

    with pytest.raises(ValueError, match="SECRET_KEY"):
        Settings(environment="production", secret_key=DEV_SECRET_KEY)
    with pytest.raises(ValueError, match="SECRET_KEY"):
        Settings(environment="production", secret_key="")


def test_csrf_token_bound_to_session(client):
    csrf1 = extract_csrf(client.get("/signup").text)
    client.post(
        "/signup",
        data={"email": "csrf_u1@example.com", "password": "strongpassword123", "csrf_token": csrf1},
    )
    u1_csrf = extract_csrf(client.get("/documents").text)

    client.cookies.clear()
    csrf2 = extract_csrf(client.get("/signup").text)
    client.post(
        "/signup",
        data={"email": "csrf_u2@example.com", "password": "strongpassword123", "csrf_token": csrf2},
    )
    # Using u1's CSRF token while authenticated as u2 must fail with 403
    r = client.post("/logout", data={"csrf_token": u1_csrf})
    assert r.status_code == 403
