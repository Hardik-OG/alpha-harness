"""FastAPI application.

Run with::

    uvx alpha-harness                                          # built UI included
    uv run uvicorn alpha_harness.main:app --reload --port 8000  # development, UI from Vite

The frontend talks to this over HTTP + WebSocket only.
Credentials never leave the backend.
"""

import asyncio
import contextlib
import logging
import secrets
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any, override

import structlog
from fastapi import BackgroundTasks, FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import updates
from .api import (
    alphas,
    auth,
    catalog,
    chat,
    competitions,
    diagnostics,
    ga,
    lab_tasks,
    llm,
    portfolio,
    power_pool_lab,
    preferences,
    quarter,
    remix_lab,
    search_lab,
    sims,
    super_lab,
    tasks,
    template_lab,
    today,
    tools,
    update,
    vault,
    ws,
)
from .api.auth import Session
from .api.deps import install_exception_handlers, refuse
from .api.update import stop_server
from .cloud_access import (
    ACCESS_COOKIE_NAME,
    SESSION_TTL_SECONDS,
    LoginRateLimiter,
    access_credentials,
    allowed_hosts,
    authorized,
    cloud_mode,
    is_https_request,
    issue_session_token,
    login_page_html,
    verify_credentials,
)
from .config import default_data_dir
from .schemas import Out
from .state import AppState

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator

    from starlette.responses import Response
    from starlette.types import Scope

log = structlog.get_logger(__name__)

SLOW_SECONDS = 1.0

SPA_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'wasm-unsafe-eval'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "font-src 'self' data:; "
    "connect-src 'self' ws: wss:; "
    "worker-src 'self' blob:; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

DESCRIPTION = """
Private research studio for the WorldQuant BRAIN platform.

BRAIN credentials are encrypted at rest and never reach the browser.
"""


class AccessLoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=256)
    password: str = Field(min_length=1, max_length=1024, repr=False)


def configure_logging() -> None:
    """Console-rendered structured logs, for a local tool a human is watching."""
    logging.basicConfig(format="%(message)s", stream=sys.stdout, level=logging.INFO)

    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    logging.getLogger("httpx2").setLevel(logging.WARNING)

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.StackInfoRenderer(),
            structlog.dev.set_exc_info,
            structlog.processors.TimeStamper(fmt="%H:%M:%S", utc=False),
            structlog.dev.ConsoleRenderer(colors=sys.stdout.isatty()),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(logging.INFO),
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )


def _data_dir(app: FastAPI) -> Path:
    state = getattr(app.state, "harness", None)
    return state.settings.data_dir if state is not None else default_data_dir()


def _client_key(request: Request) -> str:
    return request.client.host if request.client and request.client.host else "unknown"


def _is_document_request(request: Request) -> bool:
    path = request.url.path
    if request.method not in {"GET", "HEAD"}:
        return False
    if path.startswith("/api/") or path.startswith("/assets/") or path.startswith("/_access/"):
        return False
    dest = request.headers.get("sec-fetch-dest", "").lower()
    accept = request.headers.get("accept", "").lower()
    return dest == "document" or "text/html" in accept


def _apply_security_headers(request: Request, response: Response) -> Response:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    if cloud_mode() or is_https_request(request.headers, request.url.scheme):
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    path = request.url.path
    if path.startswith("/api/") or path.startswith("/_access/") or path == "/healthz":
        response.headers.setdefault("Cache-Control", "no-store")
    content_type = response.headers.get("content-type", "").lower()
    if "text/html" in content_type and "Content-Security-Policy" not in response.headers:
        response.headers["Content-Security-Policy"] = SPA_CSP
    return response


def _rate_limited_response(request: Request, blocked: int) -> Response:
    return _apply_security_headers(
        request,
        JSONResponse(
            {
                "detail": {
                    "code": "rate_limited",
                    "message": f"Too many failed attempts. Try again in {blocked}s.",
                    "retryAfter": blocked,
                }
            },
            status_code=429,
            headers={"Retry-After": str(blocked)},
        ),
    )


def create_app() -> FastAPI:
    configure_logging()
    access_credentials()  # Fail closed if hosted access secrets are missing.
    if cloud_mode():
        # Cloud releases use reviewed images, never desktop self-install updates.
        updates.auto_install = False
        updates.check_hours = 0

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
        try:
            state = AppState()
            app.state.harness = state
            await state.startup()
            if cloud_mode():
                # Preferences loaded during startup must not re-enable desktop self-updates.
                updates.auto_install = False
                updates.check_hours = 0
                state.engine.set_keep_awake(False)
        except Exception as exc:
            app.state.startup_failure = exc
            raise

        async def install(release: updates.Release) -> None:
            updates.request(
                release.version, wheel_url=release.wheel_url, wheel_digest=release.wheel_digest
            )
            await stop_server(getattr(app.state, "server", None))

        watcher = (
            None
            if cloud_mode()
            else asyncio.create_task(updates.watch(state.engine.idle, install), name="updates")
        )
        try:
            yield
        finally:
            if watcher is not None:
                watcher.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await watcher
            await state.shutdown()

    app = FastAPI(
        title="Alpha Harness",
        description=DESCRIPTION,
        version=updates.current(),
        lifespan=lifespan,
    )

    page_seen = asyncio.Event()
    app.state.page_seen = page_seen
    rate_limiter = LoginRateLimiter()
    app.state.access_limiter = rate_limiter

    @app.middleware("http")
    async def require_client_header(request: Request, call_next: Any) -> Any:
        """Enforce HTTPS, private access authentication, CSRF protection, and security headers."""
        path = request.url.path
        if path == "/healthz":
            return _apply_security_headers(request, await call_next(request))

        if cloud_mode() and not is_https_request(request.headers, request.url.scheme):
            if request.method in {"GET", "HEAD"}:
                https_url = str(request.url.replace(scheme="https"))
                return _apply_security_headers(
                    request, RedirectResponse(url=https_url, status_code=308)
                )
            return _apply_security_headers(
                request,
                JSONResponse(
                    {"detail": {"code": "https_required", "message": "HTTPS is required."}},
                    status_code=403,
                ),
            )

        if request.headers.get("sec-fetch-site", "none") not in {"same-origin", "none"}:
            return _apply_security_headers(
                request,
                JSONResponse(
                    {
                        "detail": {
                            "code": "forbidden",
                            "message": "Requests must come from the app.",
                        }
                    },
                    status_code=403,
                ),
            )
        if request.method in {"POST", "PUT", "PATCH", "DELETE"} and (
            request.headers.get("x-harness-client") != "1"
        ):
            return _apply_security_headers(
                request,
                JSONResponse(
                    {"detail": {"code": "forbidden", "message": "Writes must come from the app."}},
                    status_code=403,
                ),
            )

        if path not in {"/_access/login", "/_access/logout"}:
            credentials = access_credentials()
            if credentials is not None:
                client_key = _client_key(request)
                has_basic = request.headers.get("authorization", "").lower().startswith("basic ")
                if has_basic and (blocked := rate_limiter.check(client_key)) is not None:
                    return _rate_limited_response(request, blocked)
                if not authorized(
                    request.headers, cookies=request.cookies, data_dir=_data_dir(request.app)
                ):
                    if has_basic and (blocked := rate_limiter.record_failure(client_key)):
                        return _rate_limited_response(request, blocked)
                    if _is_document_request(request):
                        nonce = secrets.token_urlsafe(18)
                        page = HTMLResponse(login_page_html(nonce), status_code=401)
                        page.headers["Cache-Control"] = "no-store"
                        page.headers["Content-Security-Policy"] = (
                            "default-src 'self'; "
                            f"script-src 'nonce-{nonce}'; "
                            f"style-src 'nonce-{nonce}'; "
                            "img-src 'self' data:; "
                            "connect-src 'self'; "
                            "frame-ancestors 'none'; "
                            "base-uri 'self'; "
                            "form-action 'self'"
                        )
                        return _apply_security_headers(request, page)
                    return _apply_security_headers(
                        request,
                        JSONResponse(
                            {
                                "detail": {
                                    "code": "private_access_required",
                                    "message": "Private website authentication required.",
                                }
                            },
                            status_code=401,
                        ),
                    )
                if has_basic:
                    rate_limiter.reset(client_key)

        if request.headers.get("x-harness-client") == "1":
            page_seen.set()
        started = time.perf_counter()
        response = await call_next(request)
        if (took := time.perf_counter() - started) > SLOW_SECONDS:
            log.warning(
                "http.slow",
                method=request.method,
                path=request.url.path,
                status=response.status_code,
                seconds=round(took, 2),
            )
        return _apply_security_headers(request, response)

    # Registered after the HTTP middleware so Host validation runs outermost.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts())

    install_exception_handlers(app)

    app.include_router(auth.router)
    app.include_router(catalog.router)
    app.include_router(sims.router)
    app.include_router(alphas.router)
    app.include_router(template_lab.router)
    app.include_router(ga.router)
    app.include_router(llm.router)
    app.include_router(vault.router)
    app.include_router(portfolio.router)
    app.include_router(quarter.router)
    app.include_router(tasks.router)
    app.include_router(today.router)
    app.include_router(tools.router)
    app.include_router(search_lab.router)
    app.include_router(lab_tasks.router)
    app.include_router(power_pool_lab.router)
    app.include_router(remix_lab.router)
    app.include_router(super_lab.router)
    app.include_router(chat.router)
    app.include_router(competitions.router)
    app.include_router(update.router)
    app.include_router(diagnostics.router)
    app.include_router(preferences.router)
    app.include_router(ws.router)

    @app.post("/_access/login", include_in_schema=False)
    async def access_login(body: AccessLoginRequest, request: Request) -> JSONResponse:
        """Issue an HttpOnly signed session cookie for private website access."""
        credentials = access_credentials()
        if credentials is None:
            return JSONResponse({"ok": True})
        client_key = _client_key(request)
        if (blocked := rate_limiter.check(client_key)) is not None:
            log.warning("access.rate_limited", retry_after=blocked)
            return JSONResponse(
                {
                    "detail": {
                        "code": "rate_limited",
                        "message": f"Too many failed attempts. Try again in {blocked}s.",
                        "retryAfter": blocked,
                    }
                },
                status_code=429,
                headers={"Retry-After": str(blocked)},
            )
        if not verify_credentials(body.username, body.password):
            blocked = rate_limiter.record_failure(client_key)
            log.warning("access.login_failed", locked=blocked is not None)
            if blocked is not None:
                return JSONResponse(
                    {
                        "detail": {
                            "code": "rate_limited",
                            "message": f"Too many failed attempts. Try again in {blocked}s.",
                            "retryAfter": blocked,
                        }
                    },
                    status_code=429,
                    headers={"Retry-After": str(blocked)},
                )
            return JSONResponse(
                {
                    "detail": {
                        "code": "invalid_credentials",
                        "message": "Invalid username or password.",
                    }
                },
                status_code=401,
            )

        rate_limiter.reset(client_key)
        expected_user, expected_password = credentials
        token = issue_session_token(
            expected_user, expected_password, data_dir=_data_dir(request.app)
        )
        response = JSONResponse({"ok": True})
        response.set_cookie(
            key=ACCESS_COOKIE_NAME,
            value=token,
            max_age=SESSION_TTL_SECONDS,
            httponly=True,
            secure=cloud_mode() or is_https_request(request.headers, request.url.scheme),
            samesite="lax",
            path="/",
        )
        return response

    @app.post("/_access/logout", include_in_schema=False)
    async def access_logout(request: Request) -> JSONResponse:
        """Clear the private website access cookie."""
        response = JSONResponse({"ok": True})
        response.delete_cookie(
            key=ACCESS_COOKIE_NAME,
            httponly=True,
            secure=cloud_mode() or is_https_request(request.headers, request.url.scheme),
            samesite="lax",
            path="/",
        )
        return response

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> dict[str, bool]:
        """Minimal unauthenticated liveness endpoint for the hosting platform."""
        return {"ok": True}

    @app.get("/api/health", tags=["meta"])
    async def health() -> Health:
        """Liveness plus a summary of local state, for the UI's status bar."""
        state: AppState = app.state.harness
        return Health(
            ok=True,
            version=app.version,
            data_dir=str(state.settings.data_dir),
            database=await state.db.healthcheck(),
            session=Session.model_validate(state.auth.session.to_dict()),
            active_simulations=len(await state.tracker.active()),
            websocket_clients=state.hub.client_count,
        )

    @app.post("/api/quit", tags=["meta"], status_code=202)
    async def quit_app(background: BackgroundTasks) -> Quitting:
        """Close the app for good. The launcher's notification-area Quit calls this.

        Not a courtesy: killing the process outright leaves DuckDB's single-writer lock held
        and the next start finds its own catalog busy. This unwinds uvicorn's lifespan, which
        closes both stores, and the launcher exits when the process does.
        """
        if cloud_mode():
            raise refuse(
                409,
                "cloud_managed",
                "Hosted Alpha Harness is managed by Render and cannot be quit from the browser.",
            )
        background.add_task(stop_server, getattr(app.state, "server", None))
        return Quitting(stopping=True)

    app.mount("/", SinglePageApp(directory=WEB, html=True, check_dir=False), name="web")
    return app


class Quitting(Out):
    stopping: bool


class Health(Out):
    ok: bool
    version: str
    data_dir: str
    database: bool
    session: Session
    active_simulations: int
    websocket_clients: int


WEB = Path(__file__).parent / "web"


class SinglePageApp(StaticFiles):
    """Static files, with the UI's own routes (``/matrix``, ...) answered by ``index.html``."""

    @override
    async def get_response(self, path: str, scope: Scope) -> Response:
        try:
            response = await super().get_response(path, scope)
        except StarletteHTTPException as exc:
            if exc.status_code != 404 or "." in path.rsplit("/", 1)[-1] or path.startswith("api"):
                raise
            response = await super().get_response("index.html", scope)
        if path.startswith("assets/"):
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        else:
            response.headers["Cache-Control"] = "no-cache"
        return response


app = create_app()
