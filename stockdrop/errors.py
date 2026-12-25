"""Generic error responses (control C5, mitigates TH5).

The browser only ever sees a status code, a short fixed message and, for
server errors, an incident reference it can quote to support.  The real
exception is logged server-side against that reference, and the incident is
recorded as a ``server_error`` audit event (C10) through the callback the app
supplies, so a 500 is never silent and never leaks a traceback, SQL text or a
path (exit point X2).

OWASP Top 10:2025: A02 Security Misconfiguration.
"""

from __future__ import annotations

import logging
import secrets
from typing import Callable, Final, Optional

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException

from .middleware import SECURITY_HEADERS

_LOG: Final = logging.getLogger("stockdrop.errors")

# https://docs.python.org/3/library/typing.html#annotating-callable-objects
IncidentHook = Callable[[Request, str], None]

# C5: one fixed sentence per status. Nothing from exc.detail is ever rendered.
# https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html
_MESSAGES: Final[dict[int, str]] = {
    400: "The request could not be understood.",
    401: "Please sign in to continue.",
    403: "That action is not allowed.",
    404: "That page or file could not be found.",
    405: "That method is not allowed.",
    413: "The upload is too large.",
    422: "Some of the information you entered is not valid.",
    429: "Too many attempts. Please wait a moment and try again.",
}

# Install the error handlers on the FastAPI app (C5). The ``on_incident``
# callback is called for 500 errors to record a server_error audit event (C10).
# https://fastapi.tiangolo.com/tutorial/handling-errors/#install-custom-exception-handlers
def install(app: FastAPI, templates: Jinja2Templates, on_incident: Optional[IncidentHook] = None) -> None:
    def render(request: Request, status: int, message: str, reference: str | None = None) -> HTMLResponse:
        return templates.TemplateResponse(
            request, "error.html",
            {"status": status, "message": message, "reference": reference},
            status_code=status,
        )

    # https://fastapi.tiangolo.com/tutorial/handling-errors/#override-the-httpexception-error-handler
    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException) -> Response:
        # C4: no valid session, so send the browser to the login page.
        if exc.status_code == 401:
            return RedirectResponse("/login", status_code=303)
        # Only ever show the fixed message for the status, never exc.detail from deep code.
        message = _MESSAGES.get(exc.status_code, "Something went wrong.")
        response = render(request, exc.status_code, message)
        if exc.headers:
            for k, v in exc.headers.items():
                response.headers[k] = v
        return response

    # https://fastapi.tiangolo.com/tutorial/handling-errors/#override-request-validation-exceptions
    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError) -> HTMLResponse:
        # C5: a fixed 422 page; the validation details (which echo the input) are not shown.
        return render(request, 422, _MESSAGES[422])

    # https://starlette.dev/exceptions/#errors-and-handled-exceptions
    # https://docs.python.org/3/library/secrets.html#secrets.token_hex
    # https://docs.python.org/3/library/logging.html#logging.Logger.exception
    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception) -> HTMLResponse:
        reference = secrets.token_hex(6)  # S2: random incident reference, shown to the user instead of the error
        _LOG.exception("incident=%s path=%s", reference, request.url.path)
        if on_incident is not None:
            try:
                on_incident(request, reference)
            except Exception:  # the audit write must never mask the 500 page; the failure is logged
                _LOG.exception("incident=%s audit write failed", reference)
        response = render(request, 500, "An internal error occurred.", reference)
        # The 500 handler runs in Starlette's outermost middleware, outside SecurityHeadersMiddleware,
        # so the C5 headers are applied here explicitly.
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response
