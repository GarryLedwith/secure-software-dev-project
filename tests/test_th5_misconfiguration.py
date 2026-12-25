"""TH5 - Information disclosure through errors and configuration.

Controls under test: C5 (generic errors, debug off, hardened headers, no
Server banner), C6 (no secrets in source), C3 (unknown-email path is
indistinguishable from wrong-password).
"""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from stockdrop import config, middleware, repository
from stockdrop.app import create_app

from conftest import PASSWORD, login, register

# Verify that the application enforces security headers on every response and does not reveal server information in the headers, to prevent information disclosure through HTTP responses.
REQUIRED_HEADERS = {
    "content-security-policy": "default-src 'self'",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
}


# Verify that the login failure message is identical for unknown email addresses and wrong passwords, to prevent attackers from inferring valid email addresses through error messages.
def test_login_failure_message_is_identical_for_unknown_and_wrong_password(client: TestClient) -> None:
    register(client, "bob@example.ie")
    unknown = client.post("/login", data={"email": "nobody@example.ie", "password": "whatever-password-1"})
    wrong = client.post("/login", data={"email": "bob@example.ie", "password": "whatever-password-1"})
    malformed = client.post("/login", data={"email": "not-an-email", "password": "whatever-password-1"})
    assert unknown.status_code == wrong.status_code == 401
    assert unknown.text == wrong.text
    assert "Invalid email or password" in malformed.text
    for r in (unknown, wrong, malformed):
        assert "no such user" not in r.text.lower() and "not registered" not in r.text.lower()


# Verify that the registration endpoint does not reveal whether an email address is already registered, to prevent attackers from enumerating valid email addresses through the registration process.
def test_duplicate_registration_does_not_reveal_existence(client: TestClient) -> None:
    register(client, "carol@example.ie")
    fresh = client.post("/register", data={"email": "dave@example.ie", "display_name": "D", "phone": "0000000",
                                           "password": PASSWORD})
    dup = client.post("/register", data={"email": "carol@example.ie", "display_name": "D", "phone": "0000000",
                                         "password": PASSWORD})
    assert fresh.status_code == dup.status_code == 200 and fresh.text == dup.text
    assert "already registered" not in dup.text.lower().replace("not already registered", "")


# Verify that a forced exception in the repository layer results in a generic 500 Internal Server Error response without leaking sensitive information, and that the response includes a reference to the error for tracking purposes.
def test_forced_exception_gives_generic_500_with_reference(lenient_client: TestClient,
                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    register(lenient_client, "crash@example.ie")
    login(lenient_client, "crash@example.ie")

    def boom(*a, **k):
        raise RuntimeError("sqlite3.OperationalError at /home/parallels/stockdrop/db.py line 42")
    monkeypatch.setattr(repository, "list_files_for_owner", boom)
    r = lenient_client.get("/files")
    assert r.status_code == 500
    body = r.text.lower()
    for leak in ("traceback", "runtimeerror", "sqlite", "/home/", "db.py", "line 42"):
        assert leak not in body, leak
    assert "reference" in body and "an internal error occurred" in body
    assert "server" not in r.headers and r.headers["x-frame-options"] == "DENY"

# Verify that the application is running in production mode with debug disabled and that the API documentation endpoints are not accessible, to prevent information disclosure through debug output or API docs.
def test_debug_off_and_api_docs_disabled(client: TestClient) -> None:
    assert client.app.debug is False  # type: ignore[attr-defined]
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404, path

# Verify that all responses from the application include the required security headers and do not include a Server header, to prevent information disclosure through HTTP headers.
def test_security_headers_on_every_response_and_no_server_banner(client: TestClient) -> None:
    register(client, "hdr@example.ie")
    login(client, "hdr@example.ie")
    responses = [
        client.get("/login"),
        client.get("/files"),
        client.get("/no-such-page"),                      # 404 via errors.py
        client.get(f"/files/{uuid.uuid4()}"),             # 404 for a non-owned/non-existent file
        client.get("/files/not-a-uuid"),                  # 422 via errors.py
        client.post("/upload", headers={"content-length": str(50 * 1024 * 1024)}),  # 413 from middleware
    ]
    for r in responses:
        assert "server" not in r.headers, r.url
        for name, prefix in REQUIRED_HEADERS.items():
            assert r.headers.get(name, "").startswith(prefix), (r.url, name, r.headers.get(name))
    assert set(REQUIRED_HEADERS) <= {k.lower() for k in middleware.SECURITY_HEADERS}

# Verify that error pages do not leak sensitive information and that the messages are user-friendly, to prevent information disclosure through error responses.
def test_error_pages_are_fixed_messages(client: TestClient) -> None:
    register(client, "err@example.ie")
    login(client, "err@example.ie")
    not_found = client.get(f"/files/{uuid.uuid4()}")
    assert not_found.status_code == 404 and "could not be found" in not_found.text
    invalid = client.get("/files/not-a-uuid")
    assert invalid.status_code == 422 and "not valid" in invalid.text
    for r in (not_found, invalid):
        assert "uuid" not in r.text.lower() and "detail" not in r.text.lower()
    assert client.get("/admin/files").status_code == 404  # admin routes not confirmed to non-admins

# Verify that registration validation errors do not reflect raw input values in the error messages, to prevent cross-site scripting (XSS) vulnerabilities and information disclosure through error responses.
def test_registration_validation_errors_describe_rules_not_input(client: TestClient) -> None:
    r = client.post("/register", data={"email": "x@example.ie", "display_name": "<b>Garry</b>",
                                       "phone": "call-me", "password": PASSWORD})
    assert r.status_code == 422
    assert "<b>Garry</b>" not in r.text          # input is not reflected raw (autoescape + rule text)
    assert "may contain" in r.text               # the rule is

# Verify that the command-line serve subcommand does not enable automatic code reloading and that it explicitly disables the Server header in the HTTP responses, to prevent information disclosure through server headers and to avoid exposing the development environment.
def test_serve_subcommand_has_no_reload_and_strips_server_header() -> None:
    from pathlib import Path
    src = (Path(__file__).resolve().parents[1] / "stockdrop" / "__main__.py").read_text()
    assert "server_header=False" in src and "reload" not in src

# Verify that the secure cookie setting defaults to True and cannot be disabled through environment variables, to ensure that cookies are always transmitted securely in production environments.
def test_secure_cookie_default_is_on(settings: config.Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("STOCKDROP_INSECURE_DEV_COOKIES")
    assert config.load_settings().secure_cookies is True
    monkeypatch.setenv("STOCKDROP_INSECURE_DEV_COOKIES", "0")
    assert config.load_settings().secure_cookies is True
    assert create_app(settings).debug is False
