from flask import Response, current_app, request
from flask_login import current_user


CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self' https://cdn.jsdelivr.net; "
    "style-src 'self' https://cdn.jsdelivr.net; "
    "font-src 'self' https://cdn.jsdelivr.net; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


def apply_security_headers(response: Response) -> Response:
    response.headers.setdefault("Content-Security-Policy", CSP_POLICY)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy",
        "geolocation=(), microphone=(), camera=(), payment=()",
    )

    if current_user.is_authenticated or request.endpoint in {
        "auth.login",
        "auth.register",
        "auth.account",
    }:
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"

    is_https = request.is_secure or (
        request.headers.get("X-Forwarded-Proto", "").lower() == "https"
    )
    if current_app.config.get("ENABLE_HSTS", False) and is_https:
        max_age = int(current_app.config.get("HSTS_MAX_AGE", 31536000))
        response.headers.setdefault(
            "Strict-Transport-Security",
            f"max-age={max_age}; includeSubDomains",
        )

    return response
