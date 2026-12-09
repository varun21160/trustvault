import logging

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app.deps import get_optional_user
from app.models.user import User
from app.routers import audit as audit_router, auth, documents
from app.security import SecurityHeadersMiddleware, limiter
from app.services.auth import SESSION_COOKIE_NAME, generate_csrf_token

logger = logging.getLogger(__name__)
app = FastAPI(title="TrustVault", docs_url=None, redoc_url=None)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)  # type: ignore[arg-type]
app.add_middleware(SecurityHeadersMiddleware)

app.include_router(auth.router)
app.include_router(documents.router)
app.include_router(audit_router.router)
app.mount("/static", StaticFiles(directory="app/static"), name="static")

templates = Jinja2Templates(directory="app/templates")


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    titles = {
        401: ("Authentication Required", "Please log in to continue."),
        403: ("Access Denied", "You do not have permission to perform this action."),
        404: ("Not Found", "The requested resource could not be found."),
    }
    title, message = titles.get(exc.status_code, ("Error", "Something went wrong."))
    return templates.TemplateResponse(
        request,
        "error.html",
        {"user": None, "csrf_token": "", "status_code": exc.status_code, "title": title, "message": message},
        status_code=exc.status_code,
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled exception on %s %s", request.method, request.url.path)
    return templates.TemplateResponse(
        request,
        "error.html",
        {
            "user": None,
            "csrf_token": "",
            "status_code": 500,
            "title": "Server Error",
            "message": "An unexpected error occurred.",
        },
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
    )


@app.get("/", response_class=HTMLResponse)
def home(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    return RedirectResponse(url="/documents", status_code=status.HTTP_303_SEE_OTHER)
