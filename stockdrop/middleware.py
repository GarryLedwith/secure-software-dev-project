"""HTTP hardening middleware for StockDrop v2.0.

  C5  SecurityHeadersMiddleware - defensive headers on every response and the
      framework's ``Server`` banner removed (misconfiguration, TH5).
  C9  BodySizeLimitMiddleware   - request-body cap enforced at the ASGI layer so
      an oversized upload is cut off before it is buffered (disk-filling part of
      TH7); the upload route applies the same limit again while reading.

OWASP Top 10:2025: 
A02 Security Misconfiguration (C5)
A01 Broken Access Control (C9, the category of TH7).
"""

from __future__ import annotations

from typing import Final # marks SECURITY_HEADERS as a constant that must not be reassigned
# https://docs.python.org/3/library/typing.html#typing.Final

# Starlette is the ASGI framework underneath FastAPI.
# https://starlette.dev/middleware/
from starlette.datastructures import Headers
from starlette.exceptions import HTTPException
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send


# C5: headers that tell the browser how to treat every page.
# security headers are set only if the route has not already set them, so a route can override the defaults if needed.
# https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html
# https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy
SECURITY_HEADERS: Final[dict[str, str]] = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; form-action 'self'; "
                               "base-uri 'none'; object-src 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}

# https://starlette.dev/middleware/#basehttpmiddleware
class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Adds defensive headers and strips the framework's Server banner (C5, TH5)."""

    # Runs for every request: lets the route produce its response, then adds
    # each C5 header that is not already set and removes the Server header.
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if "server" in response.headers:
            del response.headers["server"]
        return response


# https://starlette.dev/middleware/#pure-asgi-middleware
class BodySizeLimitMiddleware:
    """Rejects oversized request bodies (C9).

    Two layers.  A declared ``Content-Length`` above the cap is refused before
    the application sees the request.  Independently, the raw ``receive``
    channel is wrapped with a byte counter, so a chunked body with no length
    header, or one that lies, is cut off at the cap instead of being spooled to
    a temporary file by the multipart parser.  The second layer raises an HTTP
    413 inside the application so the normal error page is rendered.
    """

    # __slots__ fixes the attribute set to _app and _max, so nothing else can
    # be attached to an instance.
    # https://docs.python.org/3/reference/datamodel.html#slots
    __slots__ = ("_app", "_max")

    # app is the ASGI application being wrapped; max_bytes is the cap.
    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self._app = app
        self._max = int(max_bytes)

    # Called once per request. scope describes the request; receive delivers
    # the body in chunks; send writes the response.
    # https://asgi.readthedocs.io/en/latest/specs/main.html#applications
    # https://asgi.readthedocs.io/en/latest/specs/www.html#request-receive-event
    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        # C9, layer 1: refuse a declared Content-Length that is over the cap or
        # is not a number.
        length = Headers(scope=scope).get("content-length")
        if length is not None and (not length.isdigit() or int(length) > self._max):
            response = PlainTextResponse("Request body too large", status_code=413)
            await response(scope, receive, send)
            return

        received = 0

        # C9, layer 2: count the bytes actually received and stop at the cap.
        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self._max:
                    raise HTTPException(status_code=413)
            return message

        await self._app(scope, limited_receive, send)
