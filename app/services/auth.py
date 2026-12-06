import hashlib
import hmac
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy import select
from sqlalchemy.orm import Session as DBSession

from app.config import settings
from app.models.session import Session as UserSession

ph = PasswordHasher()

# Precomputed dummy hash so login timing is uniform when an email does not exist.
_DUMMY_HASH = ph.hash("dummy-password-for-timing-equalization")

SESSION_COOKIE_NAME = "tv_session"
CSRF_COOKIE_NAME = "tv_csrf"
CSRF_MAX_AGE_SECONDS = 60 * 60 * 4  # 4 hours


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return ph.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against an Argon2id hash."""
    try:
        return ph.verify(password_hash, password)
    except VerifyMismatchError:
        return False


def dummy_verify() -> None:
    """Run an Argon2id verification against a dummy hash to prevent timing user-enumeration."""
    try:
        ph.verify(_DUMMY_HASH, "wrong-password")
    except VerifyMismatchError:
        pass


def hash_token(raw_token: str) -> str:
    """Return the SHA-256 hex digest of a raw session token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def create_session(db: DBSession, user_id: uuid.UUID) -> str:
    """Create a new server-side session, storing only the token hash. Returns the raw token."""
    raw_token = secrets.token_urlsafe(32)
    expires_at = datetime.now(timezone.utc) + timedelta(hours=settings.session_expire_hours)
    db_session = UserSession(
        token_hash=hash_token(raw_token),
        user_id=user_id,
        expires_at=expires_at,
        revoked=False,
    )
    db.add(db_session)
    return raw_token


def invalidate_session(db: DBSession, raw_token: str | None) -> None:
    """Mark a session as revoked in the database."""
    if not raw_token:
        return
    token_h = hash_token(raw_token)
    stmt = select(UserSession).where(UserSession.token_hash == token_h, UserSession.revoked.is_(False))
    sess = db.scalar(stmt)
    if sess is not None:
        sess.revoked = True


def _csrf_serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(settings.secret_key, salt="trustvault-csrf")


def _csrf_binding_mac(binding_value: str) -> str:
    """Compute an HMAC-SHA256 of the session/CSRF binding so the DB token_hash is never exposed."""
    return hmac.new(
        settings.secret_key.encode("utf-8"),
        binding_value.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def generate_csrf_token(binding_value: str) -> str:
    """Generate a signed CSRF token bound to the current session or anonymous CSRF cookie."""
    return _csrf_serializer().dumps(_csrf_binding_mac(binding_value))


def verify_csrf_token(submitted_token: str | None, binding_value: str | None) -> bool:
    """Verify a submitted CSRF token against the expected binding value."""
    if not submitted_token or not binding_value:
        return False
    try:
        bound_mac = _csrf_serializer().loads(submitted_token, max_age=CSRF_MAX_AGE_SECONDS)
    except (BadSignature, SignatureExpired):
        return False
    expected_mac = _csrf_binding_mac(binding_value)
    return hmac.compare_digest(str(bound_mac), expected_mac)
