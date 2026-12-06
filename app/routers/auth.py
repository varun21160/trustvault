import secrets

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.orm import Session as DBSession

from app.config import settings
from app.database import get_db
from app.deps import get_optional_user
from app.models.user import User, UserRole
from app.security import limiter
from app.services import audit
from app.services.auth import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    create_session,
    dummy_verify,
    generate_csrf_token,
    hash_password,
    invalidate_session,
    verify_csrf_token,
    verify_password,
)

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")


def _get_or_create_csrf_binding(request: Request) -> tuple[str, bool]:
    """
    Use the session token if logged in, or an anonymous CSRF cookie otherwise.
    Returns (binding_value, should_set_anon_cookie).
    """
    session_token = request.cookies.get(SESSION_COOKIE_NAME)
    if session_token:
        return session_token, False
    anon_csrf = request.cookies.get(CSRF_COOKIE_NAME)
    if anon_csrf:
        return anon_csrf, False
    return secrets.token_urlsafe(24), True


def _set_session_cookie(response: RedirectResponse, raw_token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        max_age=settings.session_expire_hours * 3600,
    )


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, user: User | None = Depends(get_optional_user)):
    if user is not None:
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    binding, set_anon = _get_or_create_csrf_binding(request)
    csrf_token = generate_csrf_token(binding)
    response = templates.TemplateResponse(
        request, "login.html", {"user": None, "csrf_token": csrf_token, "error": None}
    )
    if set_anon:
        response.set_cookie(
            key=CSRF_COOKIE_NAME,
            value=binding,
            httponly=True,
            secure=settings.cookie_secure,
            samesite="lax",
        )
    return response


@router.post("/login")
@limiter.limit("10/minute")
def login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(""),
    db: DBSession = Depends(get_db),
):
    binding = request.cookies.get(SESSION_COOKIE_NAME) or request.cookies.get(CSRF_COOKIE_NAME)
    if not verify_csrf_token(csrf_token, binding):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token")

    normalized_email = email.strip().lower()
    user = db.scalar(select(User).where(User.email == normalized_email))

    # Always run Argon2 verification (real or dummy) to prevent timing-based user enumeration.
    if user is None:
        dummy_verify()
        password_ok = False
    else:
        password_ok = verify_password(password, user.password_hash)

    if not password_ok or user is None:
        audit.record(
            db,
            actor_id=user.id if user else None,
            action="login_failed",
            ip=_client_ip(request),
            outcome="denied",
            details={"email": normalized_email},
        )
        db.commit()
        new_csrf = generate_csrf_token(binding or "")
        return templates.TemplateResponse(
            request,
            "login.html",
            {"user": None, "csrf_token": new_csrf, "error": "Invalid email or password."},
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    # Regenerate session on login to prevent session fixation.
    old_token = request.cookies.get(SESSION_COOKIE_NAME)
    if old_token:
        invalidate_session(db, old_token)

    raw_token = create_session(db, user.id)
    audit.record(db, actor_id=user.id, action="login", ip=_client_ip(request), outcome="success")
    db.commit()

    response = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    _set_session_cookie(response, raw_token)
    return response


@router.get("/signup", response_class=HTMLResponse)
def signup_page(request: Request, user: User | None = Depends(get_optional_user)):
    if user is not None:
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    binding, set_anon = _get_or_create_csrf_binding(request)
    csrf_token = generate_csrf_token(binding)
    response = templates.TemplateResponse(
        request, "signup.html", {"user": None, "csrf_token": csrf_token, "error": None}
    )
    if set_anon:
        response.set_cookie(
            key=CSRF_COOKIE_NAME,
            value=binding,
            httponly=True,
            secure=settings.cookie_secure,
            samesite="lax",
        )
    return response


@router.post("/signup")
@limiter.limit("5/minute")
def signup_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(""),
    db: DBSession = Depends(get_db),
):
    binding = request.cookies.get(SESSION_COOKIE_NAME) or request.cookies.get(CSRF_COOKIE_NAME)
    if not verify_csrf_token(csrf_token, binding):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token")

    normalized_email = email.strip().lower()
    if len(password) < 8:
        new_csrf = generate_csrf_token(binding or "")
        return templates.TemplateResponse(
            request,
            "signup.html",
            {"user": None, "csrf_token": new_csrf, "error": "Password must be at least 8 characters."},
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    existing = db.scalar(select(User).where(User.email == normalized_email))
    if existing is not None:
        new_csrf = generate_csrf_token(binding or "")
        return templates.TemplateResponse(
            request,
            "signup.html",
            {"user": None, "csrf_token": new_csrf, "error": "Unable to create account with that email."},
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    # Public signup ALWAYS creates role=user.
    new_user = User(
        email=normalized_email,
        password_hash=hash_password(password),
        role=UserRole.user,
    )
    db.add(new_user)
    db.flush()  # Populate new_user.id before creating session & audit entry

    raw_token = create_session(db, new_user.id)
    audit.record(db, actor_id=new_user.id, action="signup", ip=_client_ip(request), outcome="success")
    db.commit()

    response = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    _set_session_cookie(response, raw_token)
    return response


@router.post("/logout")
def logout_submit(
    request: Request,
    csrf_token: str = Form(""),
    user: User | None = Depends(get_optional_user),
    db: DBSession = Depends(get_db),
):
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not verify_csrf_token(csrf_token, raw_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token")

    invalidate_session(db, raw_token)
    if user is not None:
        audit.record(db, actor_id=user.id, action="logout", ip=_client_ip(request), outcome="success")
    db.commit()

    response = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie(SESSION_COOKIE_NAME)
    return response
