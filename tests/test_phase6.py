from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import httpx
from sqlalchemy import select

from app.config import settings
from app.models.grant import Grant
from app.models.user import User
from app.services.auth import SESSION_COOKIE_NAME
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


def test_rule_based_suspicious_activity_badge(client):
    owner_cookie = _signup(client, "alert_owner@example.com")
    up_csrf = extract_csrf(client.get("/documents/upload").text)
    r = client.post(
        "/documents/upload",
        data={"csrf_token": up_csrf},
        files={"file": ("doc.txt", b"hello", "text/plain")},
        follow_redirects=False,
    )
    doc_id = r.headers["location"].split("/")[-1]

    # Stranger triggers 3 denied attempts
    client.cookies.clear()
    _signup(client, "alert_attacker@example.com")
    for _ in range(3):
        assert client.get(f"/documents/{doc_id}/download").status_code == 404

    client.cookies.set(SESSION_COOKIE_NAME, owner_cookie)
    r_audit = client.get("/audit")
    assert r_audit.status_code == 200
    assert "Suspicious Activity" in r_audit.text


def test_ai_audit_analyst_mocked_metadata_only_and_idor(client, caplog):
    _signup(client, "ai_alice@example.com")
    up_csrf = extract_csrf(client.get("/documents/upload").text)
    client.post(
        "/documents/upload",
        data={"csrf_token": up_csrf},
        files={"file": ("secret_filename.txt", b"TOP_SECRET_CONTENT", "text/plain")},
    )

    settings.gemini_api_key = "test-key"
    mock_resp = MagicMock()
    mock_resp.json.return_value = {
        "candidates": [{"content": {"parts": [{"text": "Summary: <script>alert(1)</script> normal activity."}]}}]
    }
    mock_resp.raise_for_status.return_value = None

    try:
        with patch("app.services.ai_analyst.httpx.post", return_value=mock_resp) as mock_post:
            csrf = extract_csrf(client.get("/audit").text)
            r = client.post("/audit/analyze", data={"csrf_token": csrf})
            assert r.status_code == 200
            # Output is HTML-escaped
            assert "<script>alert(1)</script>" not in r.text
            assert "&lt;script&gt;alert(1)&lt;/script&gt;" in r.text

            # Verify ONLY metadata was sent (never file contents or filename)
            sent_body = mock_post.call_args.kwargs["json"]["contents"][0]["parts"][0]["text"]
            assert "TOP_SECRET_CONTENT" not in sent_body
            assert "secret_filename.txt" not in sent_body

        # Graceful fallback on Gemini API failure + safe logging (no key leaked)
        import httpx

        err_resp = httpx.Response(
            status_code=403,
            text="API key not valid. Please pass a valid API key.",
            request=httpx.Request("POST", "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent"),
        )
        caplog.clear()
        with patch(
            "app.services.ai_analyst.httpx.post",
            side_effect=httpx.HTTPStatusError("403 Forbidden", request=err_resp.request, response=err_resp),
        ):
            csrf = extract_csrf(client.get("/audit").text)
            r_fail = client.post("/audit/analyze", data={"csrf_token": csrf})
            assert r_fail.status_code == 200
            assert "temporarily unavailable" in r_fail.text
            assert "HTTPStatusError" in caplog.text
            assert "status=403" in caplog.text
            assert "test-key" not in caplog.text
    finally:
        settings.gemini_api_key = None


def test_expired_share_grant_refused_server_side(client, db_session):
    owner_cookie = _signup(client, "exp_owner@example.com")
    up_csrf = extract_csrf(client.get("/documents/upload").text)
    r = client.post(
        "/documents/upload",
        data={"csrf_token": up_csrf},
        files={"file": ("exp.txt", b"expiring", "text/plain")},
        follow_redirects=False,
    )
    doc_id = r.headers["location"].split("/")[-1]

    client.cookies.clear()
    bob_cookie = _signup(client, "exp_bob@example.com")
    bob = db_session.scalar(select(User).where(User.email == "exp_bob@example.com"))

    client.cookies.set(SESSION_COOKIE_NAME, owner_cookie)
    csrf = extract_csrf(client.get(f"/documents/{doc_id}").text)
    client.post(
        f"/documents/{doc_id}/share",
        data={"email": "exp_bob@example.com", "level": "view", "expires_hours": "1", "csrf_token": csrf},
    )

    # Active before expiry
    client.cookies.set(SESSION_COOKIE_NAME, bob_cookie)
    assert client.get(f"/documents/{doc_id}/view").status_code == 200

    # Expire the grant in DB
    grant = db_session.scalar(select(Grant).where(Grant.user_id == bob.id))
    grant.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db_session.commit()

    # Refused immediately after expiry and hidden from /shared
    assert client.get(f"/documents/{doc_id}/view").status_code == 404
    assert "exp.txt" not in client.get("/shared").text


def test_ai_prompt_injection_metadata_only_and_escaped(client):
    _signup(client, "ai_inj@example.com")
    up_csrf = extract_csrf(client.get("/documents/upload").text)
    client.post(
        "/documents/upload",
        data={"csrf_token": up_csrf},
        files={"file": ("inj.txt", b"TOP_SECRET_BYTES", "text/plain")},
    )

    settings.gemini_api_key = "test-key"
    mock_resp = MagicMock()
    mock_resp.json.return_value = {
        "candidates": [{"content": {"parts": [{"text": "Advisory: <script>alert(1)</script>"}]}}]
    }
    mock_resp.raise_for_status.return_value = None

    try:
        with patch("app.services.ai_analyst.httpx.post", return_value=mock_resp) as mock_post:
            csrf = extract_csrf(client.get("/audit").text)
            r = client.post("/audit/analyze", data={"csrf_token": csrf})
            assert r.status_code == 200
            assert "<script>alert(1)</script>" not in r.text
            assert "&lt;script&gt;alert(1)&lt;/script&gt;" in r.text

            sent_body = mock_post.call_args.kwargs["json"]["contents"][0]["parts"][0]["text"]
            assert "TOP_SECRET_BYTES" not in sent_body
            assert "inj.txt" not in sent_body
    finally:
        settings.gemini_api_key = None


def test_share_expiry_input_validation(client):
    _signup(client, "exp_val_owner@example.com")
    up_csrf = extract_csrf(client.get("/documents/upload").text)
    r = client.post(
        "/documents/upload",
        data={"csrf_token": up_csrf},
        files={"file": ("v.txt", b"v", "text/plain")},
        follow_redirects=False,
    )
    doc_id = r.headers["location"].split("/")[-1]
    owner_cookie = client.cookies.get(SESSION_COOKIE_NAME)

    client.cookies.clear()
    _signup(client, "exp_val_bob@example.com")
    client.cookies.set(SESSION_COOKIE_NAME, owner_cookie)
    csrf = extract_csrf(client.get(f"/documents/{doc_id}").text)

    for valid in ("", "1", "8760"):
        res = client.post(
            f"/documents/{doc_id}/share",
            data={"email": "exp_val_bob@example.com", "level": "view", "expires_hours": valid, "csrf_token": csrf},
            follow_redirects=False,
        )
        assert res.status_code == 303

    for invalid in ("0", "-5", "8761", "abc", "999999999999999"):
        res = client.post(
            f"/documents/{doc_id}/share",
            data={"email": "exp_val_bob@example.com", "level": "view", "expires_hours": invalid, "csrf_token": csrf},
            follow_redirects=False,
        )
        assert res.status_code == 400


def _http_err(status_code: int) -> httpx.HTTPStatusError:
    req = httpx.Request("POST", "https://generativelanguage.googleapis.com/v1beta/models/m:generateContent")
    resp = httpx.Response(status_code=status_code, text=f"Error {status_code}", request=req)
    return httpx.HTTPStatusError(f"{status_code}", request=req, response=resp)


def _upload_one(client) -> None:
    up_csrf = extract_csrf(client.get("/documents/upload").text)
    client.post(
        "/documents/upload",
        data={"csrf_token": up_csrf},
        files={"file": ("doc.txt", b"hello", "text/plain")},
    )


def test_ai_analyst_retries_503_then_succeeds(client):
    _signup(client, "retry503@example.com")
    _upload_one(client)
    settings.gemini_api_key = "test-key"
    ok_resp = MagicMock()
    ok_resp.json.return_value = {"candidates": [{"content": {"parts": [{"text": "Recovered OK"}]}}]}
    ok_resp.raise_for_status.return_value = None

    try:
        with (
            patch("app.services.ai_analyst.time.sleep") as mock_sleep,
            patch("app.services.ai_analyst.httpx.post", side_effect=[_http_err(503), ok_resp]) as mock_post,
        ):
            csrf = extract_csrf(client.get("/audit").text)
            r = client.post("/audit/analyze", data={"csrf_token": csrf})
            assert r.status_code == 200
            assert "Recovered OK" in r.text
            assert mock_post.call_count == 2
            mock_sleep.assert_called_once()
    finally:
        settings.gemini_api_key = None


def test_ai_analyst_503_twice_uses_fallback_model(client):
    _signup(client, "fb503@example.com")
    _upload_one(client)
    settings.gemini_api_key = "test-key"
    settings.gemini_fallback_model = "gemini-fallback-flash"
    ok_resp = MagicMock()
    ok_resp.json.return_value = {"candidates": [{"content": {"parts": [{"text": "Fallback OK"}]}}]}
    ok_resp.raise_for_status.return_value = None

    try:
        with (
            patch("app.services.ai_analyst.time.sleep"),
            patch(
                "app.services.ai_analyst.httpx.post",
                side_effect=[_http_err(503), _http_err(503), ok_resp],
            ) as mock_post,
        ):
            csrf = extract_csrf(client.get("/audit").text)
            r = client.post("/audit/analyze", data={"csrf_token": csrf})
            assert r.status_code == 200
            assert "Fallback OK" in r.text
            assert mock_post.call_count == 3
            assert "gemini-fallback-flash" in mock_post.call_args_list[2].args[0]
    finally:
        settings.gemini_api_key = None
        settings.gemini_fallback_model = ""


def test_ai_analyst_404_does_not_retry(client):
    _signup(client, "no404@example.com")
    _upload_one(client)
    settings.gemini_api_key = "test-key"
    try:
        with (
            patch("app.services.ai_analyst.time.sleep") as mock_sleep,
            patch("app.services.ai_analyst.httpx.post", side_effect=_http_err(404)) as mock_post,
        ):
            csrf = extract_csrf(client.get("/audit").text)
            r = client.post("/audit/analyze", data={"csrf_token": csrf})
            assert r.status_code == 200
            assert "temporarily unavailable" in r.text
            assert mock_post.call_count == 1
            mock_sleep.assert_not_called()
    finally:
        settings.gemini_api_key = None


def test_ai_analyst_joins_multiple_parts_and_escapes_script(client):
    _signup(client, "multipart@example.com")
    _upload_one(client)
    settings.gemini_api_key = "test-key"
    ok_resp = MagicMock()
    ok_resp.json.return_value = {
        "candidates": [{"content": {"parts": [{"text": "Part 1. "}, {"text": "<script>Part 2</script>"}]}}]
    }
    ok_resp.raise_for_status.return_value = None

    try:
        with patch("app.services.ai_analyst.httpx.post", return_value=ok_resp):
            csrf = extract_csrf(client.get("/audit").text)
            r = client.post("/audit/analyze", data={"csrf_token": csrf})
            assert r.status_code == 200
            assert "Part 1. &lt;script&gt;Part 2&lt;/script&gt;" in r.text
            assert "<script>Part 2</script>" not in r.text
    finally:
        settings.gemini_api_key = None


def test_ai_analyst_empty_parts_falls_back(client):
    _signup(client, "noparts@example.com")
    _upload_one(client)
    settings.gemini_api_key = "test-key"
    empty_resp = MagicMock()
    empty_resp.json.return_value = {"candidates": [{"content": {"parts": [{"inlineData": {}}]}}]}
    empty_resp.raise_for_status.return_value = None

    try:
        with patch("app.services.ai_analyst.httpx.post", return_value=empty_resp):
            csrf = extract_csrf(client.get("/audit").text)
            r = client.post("/audit/analyze", data={"csrf_token": csrf})
            assert r.status_code == 200
            assert "temporarily unavailable" in r.text
    finally:
        settings.gemini_api_key = None
