"""Small, reusable authentication dependency for administrative API actions.

API mutations are deliberately fail-closed: a deployment without an
``LANCE_ADMIN_TOKEN`` cannot execute them. This module does not log or return
the configured token.
"""
from __future__ import annotations

import hmac
import os
import hashlib
import secrets
import time
from threading import Lock

from fastapi import HTTPException, Request

SESSION_COOKIE = "lance_admin_session"
SESSION_TTL = 8 * 60 * 60
_sessions = {}
_sessions_lock = Lock()

# Sliding-window brute-force rate limiter for POST /api/admin/session (uses time.time())
LOGIN_RATE_LIMIT_MAX = 5
LOGIN_RATE_LIMIT_WINDOW = 60.0
_LOGIN_RATE_LIMIT_MAX_KEYS = 1024
_login_attempts: dict[str, list[float]] = {}
_login_attempts_lock = Lock()


def _login_rate_limits() -> tuple[int, float]:
    try:
        max_attempts = max(1, int(os.environ.get("LANCE_LOGIN_RATE_LIMIT_MAX", LOGIN_RATE_LIMIT_MAX)))
    except (TypeError, ValueError):
        max_attempts = LOGIN_RATE_LIMIT_MAX
    try:
        window_s = max(1.0, float(os.environ.get("LANCE_LOGIN_RATE_LIMIT_WINDOW", LOGIN_RATE_LIMIT_WINDOW)))
    except (TypeError, ValueError):
        window_s = LOGIN_RATE_LIMIT_WINDOW
    return max_attempts, window_s


def _client_ip(request: Request) -> str:
    # Never trust unverified X-Forwarded-For to avoid trivial header-spoofing bypass
    client = getattr(request, "client", None)
    return str(getattr(client, "host", None) or "unknown")


def check_login_rate_limit(request: Request) -> None:
    """Reject login attempts with HTTP 429 + Retry-After when sliding-window limit is exceeded."""
    max_attempts, window_s = _login_rate_limits()
    ip = _client_ip(request)
    now = time.time()
    cutoff = now - window_s
    with _login_attempts_lock:
        recent = [ts for ts in _login_attempts.get(ip, []) if ts > cutoff]
        if recent:
            _login_attempts[ip] = recent
        else:
            _login_attempts.pop(ip, None)
        if len(recent) >= max_attempts:
            retry_after = max(1, int(window_s - (now - recent[0])) + 1)
            raise HTTPException(
                status_code=429,
                detail="Trop de tentatives de connexion. Réessayez plus tard.",
                headers={"Retry-After": str(retry_after)},
            )


def record_login_failure(request: Request) -> None:
    """Record a failed (401) admin login attempt for the client IP."""
    _, window_s = _login_rate_limits()
    ip = _client_ip(request)
    now = time.time()
    cutoff = now - window_s
    with _login_attempts_lock:
        if len(_login_attempts) >= _LOGIN_RATE_LIMIT_MAX_KEYS and ip not in _login_attempts:
            for key in list(_login_attempts):
                if not any(ts > cutoff for ts in _login_attempts[key]):
                    del _login_attempts[key]
            if len(_login_attempts) >= _LOGIN_RATE_LIMIT_MAX_KEYS:
                oldest = min(_login_attempts, key=lambda k: _login_attempts[k][-1] if _login_attempts[k] else 0.0)
                del _login_attempts[oldest]
        recent = [ts for ts in _login_attempts.get(ip, []) if ts > cutoff]
        recent.append(now)
        _login_attempts[ip] = recent


def reset_login_failures(request: Request) -> None:
    """Clear failed login attempts for the client IP after a successful login."""
    ip = _client_ip(request)
    with _login_attempts_lock:
        _login_attempts.pop(ip, None)


def _session_valid(request: Request, expected: str) -> bool:
    session_id = request.cookies.get(SESSION_COOKIE, "")
    now = time.time()
    with _sessions_lock:
        for key in list(_sessions):
            if _sessions[key][0] <= now:
                del _sessions[key]
        record = _sessions.get(session_id)
    return bool(record and hmac.compare_digest(record[1], hashlib.sha256(expected.encode()).digest()))


def require_session_origin(request: Request) -> None:
    # Non-simple header + no permissive CORS prevents cross-origin form/fetch CSRF.
    origin = request.headers.get("origin")
    expected = f"{request.url.scheme}://{request.url.netloc}"
    if request.headers.get("x-lance-admin-session") != "1" or (origin and origin != expected):
        raise HTTPException(status_code=403, detail="Origine de session administrateur invalide.")


def create_session(expected: str) -> str:
    session_id = secrets.token_urlsafe(32)
    with _sessions_lock:
        now = time.time()
        for key in list(_sessions):
            if _sessions[key][0] <= now:
                del _sessions[key]
        if len(_sessions) >= 256:
            del _sessions[min(_sessions, key=lambda key: _sessions[key][0])]
        _sessions[session_id] = (now + SESSION_TTL, hashlib.sha256(expected.encode()).digest())
    return session_id


def revoke_session(request: Request) -> None:
    with _sessions_lock:
        _sessions.pop(request.cookies.get(SESSION_COOKIE, ""), None)


def _unauthorized() -> None:
    """Raise the one response used for missing, malformed, or bad credentials."""
    raise HTTPException(
        status_code=401,
        detail="Authentification administrateur requise ou invalide.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _server_token() -> str | None:
    """Return the configured token, or ``None`` for an unusable setting."""
    token = os.environ.get("LANCE_ADMIN_TOKEN")
    if token is None or not token.strip():
        return None
    return token


def require_admin_auth(request: Request) -> None:
    """Authorize with Bearer or a revocable session (CSRF-checked on writes).

    The configuration check happens before parsing the request header so a
    missing server key always returns 503 and, importantly, the route handler
    (and therefore any database write) is never reached.  Token comparison is
    constant-time once the Bearer syntax has been validated.
    """
    expected = _server_token()
    if expected is None:
        raise HTTPException(
            status_code=503,
            detail={
                "code": "admin_auth_not_configured",
                "message": "Authentification administrateur non configurée côté serveur.",
            },
        )

    authorization_values = request.headers.getlist("authorization")
    if not authorization_values and _session_valid(request, expected):
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            require_session_origin(request)
        return
    if authorization_values:
        check_login_rate_limit(request)
    if len(authorization_values) != 1:
        if authorization_values:
            record_login_failure(request)
        _unauthorized()
    authorization = authorization_values[0]

    scheme, separator, supplied = authorization.partition(" ")
    # A token is an opaque value without whitespace in an HTTP Bearer field.
    # Reject extra fields and surrounding whitespace as malformed credentials.
    if (
        scheme.lower() != "bearer"
        or not separator
        or not supplied
        or supplied != supplied.strip()
        or any(char.isspace() for char in supplied)
    ):
        record_login_failure(request)
        _unauthorized()

    if not hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
        record_login_failure(request)
        _unauthorized()
    reset_login_failures(request)


def is_request_authenticated(request: Request) -> bool:
    """Return True if ``request`` carries valid admin auth (Bearer or session cookie)."""
    try:
        require_admin_auth(request)
        return True
    except HTTPException:
        return False


def _launch_auth_required() -> bool:
    """Whether scenario launches must be authenticated (default: no)."""
    return (os.environ.get("LANCE_REQUIRE_LAUNCH_AUTH", "") or "").strip().lower() in {
        "1", "true", "yes", "on",
    }


def _auth_all_required() -> bool:
    """Whether ALL API endpoints (including sensitive GETs) require admin auth."""
    return (os.environ.get("LANCE_REQUIRE_AUTH_ALL", "") or "").strip().lower() in {
        "1", "true", "yes", "on",
    }


_AUTH_ALL_EXEMPT_PATHS = frozenset({
    "/",
    "/v2",
    "/api/environment",
    "/api/admin/session",
    "/api/admin/session/",
})


def require_mutation_auth(request: Request) -> None:
    """Enforce admin auth on mutations (and optionally launches or all GETs).

    - Default: mutations require admin auth; scenario launches and GETs are public.
    - ``LANCE_REQUIRE_LAUNCH_AUTH=1``: launches also require admin auth.
    - ``LANCE_REQUIRE_AUTH_ALL=1``: all routes (including GET reports/SARIF/ZIP)
      require admin auth, except ``/``, ``/v2``, ``/api/environment``, and
      ``/api/admin/session`` (plus CORS preflight ``OPTIONS``).
    """
    if _auth_all_required():
        if request.method == "OPTIONS" or request.url.path in _AUTH_ALL_EXEMPT_PATHS:
            return
        require_admin_auth(request)
        return
    if request.url.path in {"/api/admin/session", "/api/admin/session/"}:
        # Handled directly by admin_session routes (with login rate-limiting + require_admin_auth).
        return
    if (
        request.method == "POST"
        and request.url.path in {"/api/pipeline/start", "/api/pipeline/batch"}
        and not _launch_auth_required()
    ):
        return
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        require_admin_auth(request)
