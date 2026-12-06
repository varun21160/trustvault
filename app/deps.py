from datetime import datetime, timezone

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session as DBSession

from app.database import get_db
from app.models.session import Session as UserSession
from app.models.user import User, UserRole
from app.services.auth import SESSION_COOKIE_NAME, hash_token


def get_optional_user(
    request: Request,
    db: DBSession = Depends(get_db),
) -> User | None:
    """
    Resolve the currently logged-in user from the HttpOnly session cookie.
    This is the ONLY place in the app that determines user identity.
    """
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        return None

    token_h = hash_token(raw_token)
    now = datetime.now(timezone.utc)

    stmt = (
        select(User)
        .join(UserSession, UserSession.user_id == User.id)
        .where(
            UserSession.token_hash == token_h,
            UserSession.revoked.is_(False),
            UserSession.expires_at > now,
        )
    )
    return db.scalar(stmt)


def get_current_user(user: User | None = Depends(get_optional_user)) -> User:
    """Require an authenticated user, or raise 401."""
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )
    return user


def require_admin(user: User = Depends(get_current_user)) -> User:
    """Require an authenticated admin user, or raise 403."""
    if user.role != UserRole.admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required",
        )
    return user
