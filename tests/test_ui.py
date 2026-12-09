from tests.conftest import extract_csrf


def test_static_css_loaded_and_csp_unchanged(client):
    r_login = client.get("/login")
    assert r_login.status_code == 200
    assert "/static/trustvault.css" in r_login.text
    assert r_login.headers.get("content-security-policy") == (
        "default-src 'self'; "
        "style-src 'self' https://cdn.jsdelivr.net; "
        "script-src 'self'; "
        "frame-ancestors 'none';"
    )

    r_css = client.get("/static/trustvault.css")
    assert r_css.status_code == 200
    assert "--tv-bg:" in r_css.text


def test_all_form_pages_include_csrf_token(client):
    # Unauthenticated pages
    for path in ("/login", "/signup"):
        r = client.get(path)
        assert r.status_code == 200
        assert extract_csrf(r.text)

    # Sign up and check authenticated pages
    csrf = extract_csrf(client.get("/signup").text)
    client.post(
        "/signup",
        data={"email": "ui_user@example.com", "password": "strongpassword123", "csrf_token": csrf},
    )

    r_up = client.get("/documents/upload")
    assert r_up.status_code == 200
    up_csrf = extract_csrf(r_up.text)

    r_post = client.post(
        "/documents/upload",
        data={"csrf_token": up_csrf},
        files={"file": ("ui.txt", b"ui", "text/plain")},
        follow_redirects=False,
    )
    doc_id = r_post.headers["location"].split("/")[-1]

    for path in ("/documents", "/shared", f"/documents/{doc_id}", "/audit"):
        r = client.get(path)
        assert r.status_code == 200
        assert 'name="csrf_token"' in r.text
