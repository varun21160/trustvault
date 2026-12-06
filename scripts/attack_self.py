"""
Automated self-attack verification script for TrustVault.
IMPORTANT: Only ever run this against YOUR OWN deployment URL.
"""

import argparse
import sys
import uuid

import httpx


def main() -> int:
    parser = argparse.ArgumentParser(description="Run automated security checks against your own TrustVault URL.")
    parser.add_argument("--url", required=True, help="Base URL of your own TrustVault deployment (e.g. https://trustvault.onrender.com)")
    args = parser.parse_args()
    base = args.url.rstrip("/")

    with httpx.Client(base_url=base, timeout=10.0, follow_redirects=False) as client:
        # 1. Unauthenticated access to protected routes must return 401
        fake_id = str(uuid.uuid4())
        for path in ("/documents", f"/documents/{fake_id}", f"/documents/{fake_id}/download", "/audit", "/audit/verify"):
            r = client.get(path)
            assert r.status_code == 401, f"Expected 401 on {path}, got {r.status_code}"
        print("[PASS] Unauthenticated access returns 401 on all protected routes.")

        # 2. Security headers present
        r_login = client.get("/login")
        assert r_login.headers.get("x-content-type-options") == "nosniff"
        assert r_login.headers.get("x-frame-options") == "DENY"
        assert "content-security-policy" in r_login.headers
        print("[PASS] Security headers (nosniff, DENY, CSP) present.")

        # 3. CSRF rejection on POST without valid token
        r_csrf = client.post("/login", data={"email": "a@b.com", "password": "wrong", "csrf_token": "invalid"})
        assert r_csrf.status_code == 403, f"Expected 403 on bad CSRF, got {r_csrf.status_code}"
        print("[PASS] Invalid CSRF token rejected with 403.")

    print("All self-attack checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
