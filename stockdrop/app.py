"""StockDrop v2.0 secured supplier stock-sheet portal

This module wires the routes to the controls of the Threat Model.  Each
control has its own module and the threats it mitigates are in brackets.

  C1   Parameterised SQL (repository.py) and typed input: Pydantic forms and
       UUID path parameters (TH2, TH6).
  C2   Argon2id password hashing and the password policy (TH1, TH4).
  C3   Login throttling, and a dummy verify for unknown emails (TH1, TH5).
  C4   Server-side sessions with expiry, cookie flags, and a CSRF token on
       every state-changing form (TH1).
  C5   Generic errors, debug and API docs off, security headers (TH5).
  C6   Secrets read from the environment at startup (TH5, TH4).
  C7   PII encrypted with AES-256-GCM before it reaches SQLite (TH4).
  C8   Owner-scoped file lookups and an admin-role dependency (TH6).
  C9   Upload validation and safe storage; downloads as attachments (TH7).
  C10  An audit event for every security-relevant action (TH3).

Route map
The entry points E1-E8 from the Threat Model and the controls each route
enforces.  Every route also passes through middleware.py (C5 headers, C9 body
cap) and errors.py (C5 generic errors).  

  E1 GET/POST /register               C1 C2 C5 C7 C10
  E2 GET/POST /login                  C1 C2 C3 C4 C5 C10
  E3 POST     /logout                 C4 C10
  E4 GET      /files                  C4 C8
  E5 POST     /upload                 C4 C9 C10
  E6 GET      /files/{id}             C1 C8 C9 C10
  E7 POST     /files/{id}/delete      C1 C4 C8 C10
     GET      /admin/files            C8 (admin role, T4)
     POST     /admin/files/{id}/delete C1 C4 C8 C10
     GET      /admin/audit            C8 C10
  E8 cookie   stockdrop_session       C4 (checked by current_user on every route)

  Language specific security controls: 
  
  S4 KeyMaterial and bytearray zeroing to wipe secrets from memory (TH4, TH5).
  
  S6 Jinja2 autoescape is forced on for every template, so user-supplied values such as
  file names and descriptions are HTML-escaped.
"""

from __future__ import annotations

import gc # collect dropped copies of secrets at shutdown (S4)
import logging # module logger; audit.py attaches the log file (C10)
import sqlite3 # database connections for each request (DS1)
from contextlib import asynccontextmanager # lifespan event for FastAPI (C6)
from dataclasses import dataclass # data class for the logged-in user (C4)
from pathlib import Path # resolve paths for templates and static files 
from typing import AsyncIterator, Iterator, Optional # type hints for dependencies and return values (C1, C4, C8)
from uuid import UUID # typed file_id path parameters (C1)

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader
from pydantic import ValidationError

from . import audit, config, crypto, db, errors, repository, security, storage, validation
from .middleware import BodySizeLimitMiddleware, SecurityHeadersMiddleware

# Logging and template configuration.
# https://docs.python.org/3/library/logging.html#logging.getLogger
_LOG = logging.getLogger("stockdrop.app")
_TEMPLATES_DIR = Path(__file__).parent / "templates"

# The logged-in user for one request, built from the session (C4) and the
# user's own database row. Frozen with slots, so it cannot be altered.
# https://docs.python.org/3/library/dataclasses.html
@dataclass(frozen=True, slots=True)
class CurrentUser:
    id: str
    role: str
    display_name: str
    session: security.Session # token hash, user ID and CSRF token for this session (C4)

    # C8: the role comes from the user's database row, and not from a cookie or form field.
    # https://docs.python.org/3/builtins/functions.html#property
    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

# Turn Pydantic validation errors into messages for the form (C1, C5).
# https://pydantic.dev/docs/validation/dev/api/pydantic/functional_validators/
def _field_errors(exc: ValidationError) -> list[str]:
    """Pydantic messages describe the rule not the submitted value so they are safe to show."""
    out = []
    for err in exc.errors():
        loc = ".".join(str(p) for p in err["loc"]) or "input"
        msg = err["msg"].removeprefix("Value error, ")
        out.append(f"{loc}: {msg}")
    return out

# Build the FastAPI application: templates, middleware, dependencies and routes.
# https://fastapi.tiangolo.com/reference/fastapi/#fastapi.FastAPI
def create_app(settings: Optional[config.Settings] = None) -> FastAPI:
    settings = settings or config.load_settings()
    audit.configure(settings.log_path)

    # S6: Jinja2 autoescape is forced on for every template, so user-supplied values such as
    # file names and descriptions are HTML-escaped. 
    # https://fastapi.tiangolo.com/advanced/templates/#using-jinja2templates
    # https://jinja.palletsprojects.com/en/stable/api/#autoescaping
    env = Environment(loader=FileSystemLoader(str(_TEMPLATES_DIR)), autoescape=True)
    templates = Jinja2Templates(env=env)
    store = storage.FileStore(settings.upload_dir)

    # Runs once at startup and once at shutdown.
    # https://fastapi.tiangolo.com/advanced/events/#async-context-manager 
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        # Secrets are loaded once from the environment (C6), derived into sub-keys (C7),
        # and the raw master key is wiped (S4). Everything is zeroed again on shutdown.
        app.state.keys = crypto.KeyMaterial(config.load_master_key()) # KeyMaterial wipes the master-key bytearray once the sub-keys exist (S4)
        secret = config.load_session_secret() # keys the CSRF-token HMAC (C4)
        app.state.session_secret = bytes(secret) # kept for the life of the process; every login needs it
        crypto.zero(secret) # wipe the mutable copy (S4, best-effort: the bytes copy above remains)
        conn = db.connect(settings.db_path) 
        try:
            db.init_schema(conn)
        finally:
            conn.close()
        try:
            yield
        finally:
            app.state.keys.close()
            app.state.session_secret = b""
            gc.collect()

    # C5: debug off and the OpenAPI/docs routes disabled so no schema or stack trace is served.
    # https://fastapi.tiangolo.com/tutorial/metadata/#docs-urls
    app = FastAPI(title="StockDrop", docs_url=None, redoc_url=None, openapi_url=None,
                  debug=False, lifespan=lifespan)
    # Only /static is mounted; uploads/ is never served as a static path (C9, D2).
    # https://fastapi.tiangolo.com/tutorial/static-files/
    app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")
    # Last added = outermost: headers (C5) wrap every response, including the body-cap 413 (C9).
    # https://fastapi.tiangolo.com/advanced/middleware/
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_upload_bytes + 64 * 1024)
    app.add_middleware(SecurityHeadersMiddleware)

    # ===============  dependencies ===================
    # One database connection per request, always closed afterwards.
    # https://fastapi.tiangolo.com/tutorial/dependencies/dependencies-with-yield/
    def get_conn() -> Iterator[sqlite3.Connection]:
        conn = db.connect(settings.db_path)
        try:
            yield conn
        finally:
            conn.close() 

    # Client IP for throttling (C3) and the audit log (C10)
    # https://starlette.dev/requests/#client-address
    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    # C10: a 500 is recorded as an audit event with its incident reference, never with detail.
    def record_incident(request: Request, reference: str) -> None:
        conn = db.connect(settings.db_path)
        try:
            audit.record(conn, "server_error", user_id=None, client_ip=client_ip(request),
                         outcome="incident", detail=reference)
        finally:
            conn.close()

    errors.install(app, templates, on_incident=record_incident)

    # E8: resolve the session cookie to a user on every request (C4). Returns None when there
    # is no valid, unexpired session. The display name is decrypted here for the page header (C7).
    # https://fastapi.tiangolo.com/tutorial/dependencies/
    # https://starlette.dev/requests/#cookies
    def current_user(request: Request, conn: sqlite3.Connection = Depends(get_conn)) -> Optional[CurrentUser]:
        session = security.load_session(conn, request.cookies.get(security.COOKIE_NAME),
                                        idle_seconds=settings.session_idle_seconds,
                                        absolute_seconds=settings.session_absolute_seconds)
        if session is None:
            return None
        row = repository.get_user_by_id(conn, session.user_id)
        if row is None:
            return None
        keys: crypto.KeyMaterial = request.app.state.keys
        name = keys.decrypt_field(row["id"], "name", row["name_enc"])
        return CurrentUser(id=row["id"], role=row["role"], display_name=name, session=session)

    # require_user: no valid session -> 401, which errors.py turns into a redirect to /login (C4).
    # https://fastapi.tiangolo.com/tutorial/handling-errors/#use-httpexception
    def require_user(user: Optional[CurrentUser] = Depends(current_user)) -> CurrentUser:
        if user is None:
            raise HTTPException(status_code=401)
        return user

    # require_admin: role comes from the user's own DB row, and never from a cookie or form (C8).
    # A non-admin gets 404 so admin routes are not confirmed and the attempt is logged (C10).
    # https://fastapi.tiangolo.com/tutorial/dependencies/sub-dependencies/
    # https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html#deny-by-default
    def require_admin(request: Request, conn: sqlite3.Connection = Depends(get_conn),
                      user: CurrentUser = Depends(require_user)) -> CurrentUser:
        if not user.is_admin:
            audit.record(conn, "authz_denied", user_id=user.id, client_ip=client_ip(request),
                         outcome="not_admin", detail=request.url.path[:64])
            raise HTTPException(status_code=404)
        return user

    # check_csrf: the form must carry the session's CSRF token (C4), so another site cannot
    # submit a request on the user's behalf. A wrong or missing token gets 403 and is logged (C10).
    # https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html#synchronizer-token-pattern
    def check_csrf(request: Request, user: CurrentUser, conn: sqlite3.Connection, token: Optional[str]) -> None:
        if not security.csrf_valid(user.session, token):
            audit.record(conn, "csrf_rejected", user_id=user.id, client_ip=client_ip(request), outcome="rejected")
            raise HTTPException(status_code=403)

    # deny_file: a file that is not yours does not exist as far as you know (C8), but the
    # attempt is recorded so an IDOR probe is visible in the audit trail (C10).
    # https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html
    def deny_file(request: Request, user: CurrentUser, conn: sqlite3.Connection, file_id: UUID) -> HTTPException:
        audit.record(conn, "authz_denied", user_id=user.id, client_ip=client_ip(request),
                     outcome="not_owner", detail=str(file_id))
        return HTTPException(status_code=404)

    # Render a template with the given context and status code (autoescaped, S6).
    # https://starlette.dev/templates/
    def page(request: Request, name: str, status: int = 200, **ctx: object) -> HTMLResponse:
        return templates.TemplateResponse(request, name, ctx, status_code=status)

    # Cookie flags per C4: HttpOnly, Secure (unless the explicit localhost override), SameSite=Strict,
    # Path=/, Max-Age equal to the absolute session timeout.
    # https://starlette.dev/responses/#set-cookie
    # https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#cookies
    def set_session_cookie(response: Response, value: str) -> None:
        response.set_cookie(security.COOKIE_NAME, value, max_age=settings.session_absolute_seconds,
                            httponly=True, secure=settings.secure_cookies, samesite="strict", path="/")



  
    # ========================= Routes ======================
    
    # Home page: /files with a valid session, otherwise /login.
    # https://fastapi.tiangolo.com/advanced/custom-response/#redirectresponse
    @app.get("/", response_class=HTMLResponse)
    def index(user: Optional[CurrentUser] = Depends(current_user)) -> Response:
        return RedirectResponse("/files" if user else "/login", status_code=303)

    # E1 /register: 
    # C1 typed form
    # C2 password policy + Argon2id
    # C7 PII encrypted before INSERT
    # C5 same page for new and duplicate email
    # C10 audit event.
    # https://fastapi.tiangolo.com/tutorial/request-forms/
    @app.get("/register", response_class=HTMLResponse)
    def register_form(request: Request) -> Response:
        return page(request, "register.html", errors=[])

    @app.post("/register", response_class=HTMLResponse)
    def register(request: Request, conn: sqlite3.Connection = Depends(get_conn),
                 email: str = Form(max_length=254), display_name: str = Form(max_length=60), # C1: length limits
                 phone: str = Form(max_length=20), password: str = Form(max_length=128)) -> Response:
        keys: crypto.KeyMaterial = request.app.state.keys
        # C1, C2: validate the form and the password policy. On failure the page shows the
        # rule that was broken but never the submitted value.
        try:
            form = validation.RegisterForm(email=email, display_name=display_name, phone=phone, password=password)
            security.check_password_policy(form.password, form.email)
        except ValidationError as exc:
            return page(request, "register.html", 422, errors=_field_errors(exc))
        except security.PasswordPolicyError as exc:
            return page(request, "register.html", 422, errors=[str(exc)])

        # The password is moved into a mutable buffer and wiped once hashed (C2, S4).
        pw = bytearray(form.password.encode("utf-8"))
        del password
        password_hash = security.hash_password(pw)
        email_index = keys.email_index(form.email)  # C7: blind index for lookup
        # Generate the id first so each PII ciphertext's AAD can bind to it (C7).
        new_id = repository.new_user_id()
        created = repository.create_user(
            conn, user_id=new_id, email_index=email_index,
            email_enc=keys.encrypt_field(new_id, "email", keys.normalise_email(form.email)),
            name_enc=keys.encrypt_field(new_id, "name", form.display_name),
            phone_enc=keys.encrypt_field(new_id, "phone", form.phone),
            password_hash=password_hash,
        )
        # Same response whether or not the email already existed (C5, account enumeration
        # in TH5); the confirmation page tells an existing owner to sign in instead.
        audit.record(conn, "register", user_id=new_id if created else None, client_ip=client_ip(request),
                     outcome="created" if created else "duplicate")
        return page(request, "registered.html")

    # E2 /login: 
    # C1 typed form + blind-index lookup 
    # C3 throttle check before password verification, dummy verify for unknown emails, and reset counters on success
    # C2 Argon2id verify + rehash
    # C4 new session token
    # C5 one generic failure message
    # C10 login_ok / login_fail / login_throttle events.
    # https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#authentication-and-error-messages
    @app.get("/login", response_class=HTMLResponse)
    def login_form(request: Request) -> Response:
        return page(request, "login.html", error=None)

    @app.post("/login", response_class=HTMLResponse)
    def login(request: Request, conn: sqlite3.Connection = Depends(get_conn),
              email: str = Form(max_length=254), password: str = Form(max_length=128)) -> Response:
        keys: crypto.KeyMaterial = request.app.state.keys
        ip = client_ip(request)
        generic = "Invalid email or password."  # C5: one message for every kind of failure (X1)
        try:
            form = validation.LoginForm(email=email, password=password)
        except ValidationError:
            # C10: a malformed login (e.g. an injection probe in the email field) is still a
            # failed login and is recorded; the submitted value itself is never logged.
            audit.record(conn, "login_fail", user_id=None, client_ip=ip, outcome="invalid_input")
            return page(request, "login.html", 422, error=generic)

        # C3: check the throttle before the password is looked at.
        email_index = keys.email_index(form.email)
        wait = security.check_throttle(conn, email_index, ip)
        if wait > 0:
            audit.record(conn, "login_throttle", user_id=None, client_ip=ip, outcome="throttled")
            return page(request, "login.html", 429, error="Too many attempts. Please wait a moment and try again.")

        # C7: find the user by blind index. C2/S4: the password goes into bytearrays that
        # verify_password and hash_password wipe. With no such user the dummy hash runs (C3).
        row = repository.get_user_by_index(conn, email_index)
        pw = bytearray(form.password.encode("utf-8"))
        pw_rehash = bytearray(pw)  # second copy, used only if the hash parameters are stale
        del password
        ok, needs_rehash = security.verify_password(row["password_hash"] if row else None, pw)
        if not ok:
            crypto.zero(pw_rehash)
            security.record_login_failure(conn, email_index, ip)
            audit.record(conn, "login_fail", user_id=row["id"] if row else None, client_ip=ip,
                         outcome="bad_credentials")
            return page(request, "login.html", 401, error=generic)

        if needs_rehash:  # C2: upgrade the stored hash if the Argon2 parameters changed
            repository.update_password_hash(conn, row["id"], security.hash_password(pw_rehash))
        else:
            crypto.zero(pw_rehash)
        # C3: reset the counters. C4: new session; any old one for this user is deleted.
        security.clear_login_failures(conn, email_index, ip)
        cookie = security.start_session(conn, row["id"], request.app.state.session_secret)
        audit.record(conn, "login_ok", user_id=row["id"], client_ip=ip, outcome="success")
        response = RedirectResponse("/files", status_code=303)
        set_session_cookie(response, cookie)
        return response

    # E3 /logout: 
    # C4 CSRF check, session row deleted and cookie cleared
    # C10 event.
    # https://starlette.dev/responses/#delete-cookie
    @app.post("/logout")
    def logout(request: Request, conn: sqlite3.Connection = Depends(get_conn),
               user: CurrentUser = Depends(require_user), csrf_token: str = Form(max_length=128)) -> Response:
        check_csrf(request, user, conn, csrf_token)
        security.end_session(conn, user.session)
        audit.record(conn, "logout", user_id=user.id, client_ip=client_ip(request), outcome="success")
        response = RedirectResponse("/login", status_code=303)
        response.delete_cookie(security.COOKIE_NAME, path="/")
        return response

    # E4 /files: 
    # C8 listing filtered by owner in SQL, never in Python after a full select.
    # https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
    @app.get("/files", response_class=HTMLResponse)
    def list_files(request: Request, conn: sqlite3.Connection = Depends(get_conn),
                   user: CurrentUser = Depends(require_user)) -> Response:
        # The e query parameter is a short code looked up in _ERROR_CODES; it is never shown as-is.
        files = repository.list_files_for_owner(conn, user.id)
        return page(request, "files.html", user=user, files=files,
                    error=error_message(request.query_params.get("e")),
                    max_mb=settings.max_upload_bytes // (1024 * 1024))

    # E5 /upload: 
    # C4 CSRF check 
    # C9 sanitised display name, extension allow-list, streaming
    # size cap, content sniffing, UUID storage name under uploads/ with 0o600 permissions, and server-side Content-Type; 
    # C10 events
    # https://fastapi.tiangolo.com/tutorial/request-files/#file-parameters-with-uploadfile
    # https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html
    @app.post("/upload")
    def upload(request: Request, conn: sqlite3.Connection = Depends(get_conn),
               user: CurrentUser = Depends(require_user), csrf_token: str = Form(max_length=128),
               description: str = Form(default="", max_length=200), file: UploadFile = File()) -> Response:
        check_csrf(request, user, conn, csrf_token)
        ip = client_ip(request)
        try:
            meta = validation.UploadMeta(description=description)
            display_name, ext = validation.sanitise_filename(file.filename or "", settings.allowed_extensions)
            file.file.seek(0)
            data = validation.read_limited(file.file, settings.max_upload_bytes)
            validation.sniff_content(data, ext)
        except (ValidationError, validation.UploadError) as exc:
            msg = exc.errors()[0]["msg"] if isinstance(exc, ValidationError) else str(exc)
            # detail is the validator's rule text, never the filename or content (C10).
            audit.record(conn, "upload_rejected", user_id=user.id, client_ip=ip, outcome="rejected",
                         detail=_error_code(msg))
            return RedirectResponse(f"/files?e={_error_code(msg)}", status_code=303)

        # C9: only now, after every check, are the bytes written and the row added.
        # The stored Content-Type comes from the server's own map, not from the client.
        file_id = store.save(data)
        # C9: if the row cannot be added, the bytes just written are removed again, so
        # uploads/ never keeps a file that no row owns. The error is re-raised and
        # answered by the generic 500 handler (C5).
        try:
            repository.create_file(conn, file_id=file_id, owner_id=user.id, display_name=display_name,
                                   size=len(data), content_type=validation.CONTENT_TYPES[ext],
                                   description=meta.description)
        except Exception:
            store.delete(file_id)
            raise
        audit.record(conn, "upload", user_id=user.id, client_ip=ip, outcome="success", detail=file_id)
        return RedirectResponse("/files", status_code=303)

    # E6 /files/{file_id}: 
    # C1 UUID-typed path parameter (a malformed ID is rejected before any lookup)
    # C8 owner-scoped lookup, 404 not 403 
    # C9 attachment with server-side type 
    # C10 
    # https://fastapi.tiangolo.com/tutorial/extra-data-types/
    # https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Disposition
    @app.get("/files/{file_id}")
    def download(request: Request, file_id: UUID, conn: sqlite3.Connection = Depends(get_conn),
                 user: CurrentUser = Depends(require_user)) -> Response:
        ip = client_ip(request)
        # C8: an admin (T4) may fetch any file; everyone else is limited to their own.
        row = repository.get_file(conn, str(file_id), None if user.is_admin else user.id)
        if row is None:
            raise deny_file(request, user, conn, file_id)
        # C9: sent as an attachment with nosniff, so the browser saves it and never renders it.
        data = store.read(row["id"])
        audit.record(conn, "download", user_id=user.id, client_ip=ip, outcome="success", detail=row["id"])
        return Response(content=data, media_type=row["content_type"], headers={
            "Content-Disposition": f'attachment; filename="{row["display_name"]}"',
            "X-Content-Type-Options": "nosniff",
        })

    # E7 /files/{file_id}/delete: 
    # C1 UUID-typed path parameter
    # C4 CSRF
    # C8 delete is keyed by (id, owner) in one statement, and 0 rows deleted is answered with 404
    # C10 event.
    # https://fastapi.tiangolo.com/tutorial/path-params/
    @app.post("/files/{file_id}/delete")
    def delete_file(request: Request, file_id: UUID, conn: sqlite3.Connection = Depends(get_conn),
                    user: CurrentUser = Depends(require_user), csrf_token: str = Form(max_length=128)) -> Response:
        check_csrf(request, user, conn, csrf_token)
        if repository.delete_file(conn, str(file_id), user.id) == 0:
            raise deny_file(request, user, conn, file_id)
        store.delete(str(file_id))
        audit.record(conn, "delete", user_id=user.id, client_ip=client_ip(request), outcome="success",
                     detail=str(file_id))
        return RedirectResponse("/files", status_code=303)



    # ===== admin (T4) =========================

    # C8: every admin route depends on require_admin. owner_id=None (any owner) is passed only
    # for an admin: in these routes, and in download above when user.is_admin is true.
    @app.get("/admin/files", response_class=HTMLResponse)
    def admin_files(request: Request, conn: sqlite3.Connection = Depends(get_conn),
                    user: CurrentUser = Depends(require_admin)) -> Response:
        return page(request, "admin_files.html", user=user, files=repository.list_all_files(conn))

    # Admin delete of any file: 
    # C1 UUID path parameter
    # C4 CSRF
    # C8 admin role
    # C10 event.
    @app.post("/admin/files/{file_id}/delete")
    def admin_delete(request: Request, file_id: UUID, conn: sqlite3.Connection = Depends(get_conn),
                     user: CurrentUser = Depends(require_admin), csrf_token: str = Form(max_length=128)) -> Response:
        check_csrf(request, user, conn, csrf_token)
        if repository.delete_file(conn, str(file_id), None) == 0:
            raise HTTPException(status_code=404)
        store.delete(str(file_id))
        audit.record(conn, "delete", user_id=user.id, client_ip=client_ip(request), outcome="admin",
                     detail=str(file_id))
        return RedirectResponse("/admin/files", status_code=303)

    # C10: the audit trail is readable by admins; nothing in the app can modify it.
    # https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
    @app.get("/admin/audit", response_class=HTMLResponse)
    def admin_audit(request: Request, conn: sqlite3.Connection = Depends(get_conn),
                    user: CurrentUser = Depends(require_admin)) -> Response:
        return page(request, "admin_audit.html", user=user, events=repository.recent_audit(conn, 200))

    return app

# C5: fixed messages for upload errors, selected by a short code.
_ERROR_CODES = {
    "limit": "File exceeds the size limit.",
    "type": "Only .csv and .pdf files are accepted.",
    "content": "The file content did not match its type.",
    "name": "The file name is not valid.",
    "empty": "The file is empty.",
    "desc": "The description is not valid.",
}

# Reduce a validation message to one of the codes above.
def _error_code(message: str) -> str:
    """Map an internal validation message to a short code for the redirect
    query string, so nothing user-controlled is reflected into the URL."""
    m = message.lower()
    if "limit" in m:
        return "limit"
    if "only .csv" in m or "unsupported" in m:
        return "type"
    if "empty" in m:
        return "empty"
    if "name" in m:
        return "name"
    if "description" in m or "control" in m and "csv" not in m:
        return "desc"
    return "content"

# The fixed message for a code, or None if the code is unknown.
def error_message(code: Optional[str]) -> Optional[str]:
    return _ERROR_CODES.get(code or "")
