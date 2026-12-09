# TrustVault

[![CI](https://github.com/YOUR_USERNAME/trustvault/actions/workflows/ci.yml/badge.svg)](https://github.com/YOUR_USERNAME/trustvault/actions/workflows/ci.yml)

TrustVault is a secure document-sharing platform with server-side access control, instant revocation, and a tamper-evident audit trail. Share confidential files with view or download permissions, revoke access instantly, and prove exactly who did what and when.

## Architecture

```mermaid
flowchart LR
    U[User / Browser] -->|HTTPS + HttpOnly Cookie + CSRF| R[FastAPI Routers]
    R -->|Identity via deps.py| D[get_current_user]
    R -->|Every doc route| AZ[services/authz.py: require_access]
    AZ -->|Live DB check, 404 on deny| DB[(PostgreSQL)]
    R -->|Same transaction| AU[services/audit.py: hash chain + advisory lock]
    AU -->|INSERT only role| DB
```

## Local Setup

```bash
python -m venv .venv
.venv\Scripts\activate  # or: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Edit .env with your local values (set ENVIRONMENT=development and COOKIE_SECURE=false for local HTTP)
alembic upgrade head
python -m scripts.seed
uvicorn app.main:app --reload
```

### Environment Variables

| Variable | Description |
|---|---|
| `DATABASE_URL` | PostgreSQL connection string (`postgresql+psycopg://...`). |
| `SECRET_KEY` | Random 32+ character secret used for CSRF HMACs. Startup fails in `production` if left at the dev default. |
| `COOKIE_SECURE` | `true` in production (HTTPS); `false` only for local HTTP development. |
| `SESSION_EXPIRE_HOURS` | Server-side session lifetime in hours (default `24`). |
| `ENVIRONMENT` | `production` (default), `development`, or `test`. |
| `GEMINI_API_KEY` | Optional Google Gemini API key for the AI Audit Analyst. |
| `GEMINI_MODEL` | Gemini model ID (default `gemini-3.8-flash`). |
| `GEMINI_FALLBACK_MODEL` | Optional fallback Gemini model ID used if the primary model returns 429/503 (default empty). |

## Deployment (Render + Neon)

1. **Neon (PostgreSQL):**
   - Create a Neon project and copy the **owner** connection string (`postgresql+psycopg://...`).
   - **Important:** Use only letters and numbers in your database password, and ensure there is an `@` between the password and the host.
   - Run migrations and seed **manually from your local machine** using the owner role:
     ```bash
     DATABASE_URL="postgresql+psycopg://OWNER:PASS@HOST/DB?sslmode=require" alembic upgrade head
     DATABASE_URL="postgresql+psycopg://OWNER:PASS@HOST/DB?sslmode=require" python -m scripts.seed
     ```
   - In the Neon SQL Editor, create a restricted app role that can only `INSERT` and `SELECT` on `audit_log`:
     ```sql
     CREATE ROLE trustvault_app WITH LOGIN PASSWORD '<STRONG_PASSWORD>';
     GRANT USAGE ON SCHEMA public TO trustvault_app;
     GRANT SELECT, INSERT, UPDATE, DELETE ON users, sessions, documents, grants TO trustvault_app;
     GRANT SELECT, INSERT ON audit_log TO trustvault_app;
     GRANT USAGE, SELECT ON SEQUENCE audit_log_id_seq TO trustvault_app;
     ```
2. **Render (Web Service):**
   - Connect your private GitHub repository.
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
   - **Environment Variables:** Set `DATABASE_URL` (using `trustvault_app`), `SECRET_KEY`, `COOKIE_SECURE=true`, `ENVIRONMENT=production`, and optionally `GEMINI_API_KEY` / `GEMINI_MODEL`.

## Demo Accounts (Demo Only)

Created by `scripts/seed.py` for evaluation:
- `alice@demo.local` / `DemoPass123!` (owner of sample `q4_summary.txt`)
- `bob@demo.local` / `DemoPass123!` (has `view` grant on `q4_summary.txt`)
- `carol@demo.local` / `DemoPass123!` (no grants)

## Guarantees & Tests

| Guarantee | Proving Tests |
|---|---|
| **G1** (No unauthorised access) | `test_g1_no_unauthorised_access`, `test_access_denied_persisted_on_404`, `test_delete_nulls_data_and_returns_404_to_owner` |
| **G2** (Immediate revocation) | `test_g2_revoke_is_immediate`, `test_expired_share_grant_refused_server_side` |
| **G3** (Permission levels enforced) | `test_g3_view_only_cannot_download` |
| **G4** (Owner/admin only) | `test_g4_non_owner_with_download_cannot_share_revoke_or_delete`, `test_admin_can_share_revoke_and_delete_via_require_access` |
| **G5** (Tamper-evident audit trail) | `test_g5_all_actions_and_hash_chain_verification`, `test_g5_tampering_detected_by_verify`, `test_postgres_audit_log_blocks_update_delete_truncate` `[TEST_DATABASE_URL]`, `test_postgres_parallel_audit_inserts_keep_chain_valid` `[TEST_DATABASE_URL]` |

```bash
# Run unit tests
pytest -v

# Run including live PostgreSQL immutability & concurrency tests
TEST_DATABASE_URL="postgresql+psycopg://trustvault_app:PASSWORD@HOST/DB" pytest -v
```

## AI Analyst

The AI Audit Analyst on `/audit` is **advisory only** and **never makes access decisions**. It sends only audit metadata (`ts`, `actor_id`, `action`, `outcome`, `document_id`)—never file contents, filenames, or emails—to the Gemini API, and degrades gracefully if the API is unavailable.

## Known Limitations

- Revoke-versus-download concurrency is tested only sequentially (`test_g2_revoke_is_immediate`).
- Document routes have no per-user rate limit.
- Every denied access writes an audit row, so a logged-in user could grow the log.
- The AI analyst depends on an external API and falls back to a message if it fails.
- Free Render instances sleep, so the first request can take up to a minute.
- Login rate limiting is per IP only.

## Proof & Screenshots

See [docs/PROOF.md](docs/PROOF.md) for live verification screenshots.
