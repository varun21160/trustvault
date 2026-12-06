# TrustVault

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
# Edit .env with your DATABASE_URL, SECRET_KEY, and COOKIE_SECURE=false for local HTTP
alembic upgrade head
python -m scripts.seed
uvicorn app.main:app --reload
```

## Running Tests

```bash
pytest -v
# To also run live PostgreSQL immutability & concurrency tests:
TEST_DATABASE_URL="postgresql+psycopg://trustvault_app:PASSWORD@HOST/DB" pytest -v
```

## Deployment (Render + Neon)

1. **Neon (PostgreSQL):**
   - Create a Neon project and copy the **owner** connection string (`postgresql+psycopg://...`).
   - Run migrations **manually from your local machine** using the owner role:
     ```bash
     DATABASE_URL="postgresql+psycopg://OWNER@HOST/DB?sslmode=require" alembic upgrade head
     DATABASE_URL="postgresql+psycopg://OWNER@HOST/DB?sslmode=require" python -m scripts.seed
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
     *(Migrations and seeding are run manually as the owner role; the web service runs as `trustvault_app`.)*
   - **Environment Variables:**
     - `DATABASE_URL`: `postgresql+psycopg://trustvault_app:<STRONG_PASSWORD>@<NEON_HOST>/<DB>?sslmode=require`
     - `SECRET_KEY`: 32+ char random string (`python -c "import secrets; print(secrets.token_urlsafe(32))"`)
     - `COOKIE_SECURE`: `true`
     - `GEMINI_API_KEY`: (optional) Google Gemini API key for the AI Audit Analyst
     - `GEMINI_MODEL`: (optional, default `gemini-3.8-flash`) Gemini model ID
