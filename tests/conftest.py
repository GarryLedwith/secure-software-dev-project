"""Shared fixtures for the StockDrop v2.0 regression suite.

One test file per threat in the Threat Model (TH1-TH7).  

https://docs.pytest.org/en/stable/reference/fixtures.html#fixtures
"""

from __future__ import annotations

import base64
import os
import re
import sqlite3
from pathlib import Path
from typing import Iterator

import pytest
from fastapi.testclient import TestClient

from stockdrop import config, security
from stockdrop.app import create_app

# Fixtures and helpers for the tests.  Each test file imports these from conftest.py.
PASSWORD = "testywesty123"
DISPLAY_NAME = "Test User"
PHONE = "+353 1 111111"
CSV_BODY = b"sku,qty\nA1,5\n"

ADMIN_EMAIL = "ops@example.ie"
ADMIN_PASSWORD = "operator passphrase 42"

# Fixtures ========================
# Shared test fixtures for the StockDrop v2.0 regression suite.
@pytest.fixture()
def settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> config.Settings:
    monkeypatch.setenv("STOCKDROP_MASTER_KEY", base64.b64encode(os.urandom(32)).decode())
    monkeypatch.setenv("STOCKDROP_SESSION_SECRET", base64.b64encode(os.urandom(32)).decode())
    monkeypatch.setenv("STOCKDROP_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("STOCKDROP_INSECURE_DEV_COOKIES", "1")
    return config.load_settings()


# Test client fixture
@pytest.fixture()
def client(settings: config.Settings) -> Iterator[TestClient]:
    with TestClient(create_app(settings), base_url="http://testserver") as c:
        yield c


# Lenient test client fixture
@pytest.fixture()
def lenient_client(settings: config.Settings) -> Iterator[TestClient]:
    """Like ``client`` but lets the app's own 500 handler answer instead of re-raising."""
    with TestClient(create_app(settings), base_url="http://testserver", raise_server_exceptions=False) as c:
        yield c


# Admin user fixture
@pytest.fixture()
def admin(settings: config.Settings, monkeypatch: pytest.MonkeyPatch) -> str:
    """Create the first admin through the real ``init-db`` CLI and return its email.

    Must run before any user registers, because ``init-db`` refuses a populated DB."""
    from stockdrop.__main__ import main

    monkeypatch.setattr("stockdrop.__main__.getpass.getpass", lambda prompt="": ADMIN_PASSWORD)
    rc = main(["init-db", "--admin-email", ADMIN_EMAIL, "--admin-name", "Ops Admin",
               "--admin-phone", "+353 1 234 5678"])
    assert rc == 0
    return ADMIN_EMAIL


# === helpers (plain functions so each test reads top to bottom) ===================
def register(client: TestClient, email: str, password: str = PASSWORD, *, name: str = DISPLAY_NAME,
             phone: str = PHONE) -> None:
    r = client.post("/register", data={"email": email, "display_name": name, "phone": phone,
                                       "password": password})
    assert r.status_code == 200, r.text


# login helper returns the session cookie value for the given user, or raises if login fails.
def login(client: TestClient, email: str, password: str = PASSWORD) -> str:
    r = client.post("/login", data={"email": email, "password": password}, follow_redirects=False)
    assert r.status_code == 303, r.text
    assert security.COOKIE_NAME in r.cookies
    return r.cookies[security.COOKIE_NAME]


# logout helper posts to /logout and checks for a redirect to /login.
def logout(client: TestClient) -> None:
    r = client.post("/logout", data={"csrf_token": csrf(client)}, follow_redirects=False)
    assert r.status_code == 303


# CSRF token helper scrapes the current user's /files page for the hidden input value.
def csrf(client: TestClient) -> str:
    html = client.get("/files").text
    marker = 'name="csrf_token" value="'
    start = html.index(marker) + len(marker)
    return html[start: html.index('"', start)]


# Upload helper posts a file to /upload with the given name, body and content type.
def upload(client: TestClient, name: str = "stock.csv", body: bytes = CSV_BODY,
           content_type: str = "text/csv", description: str = "test"):
    return client.post("/upload", data={"csrf_token": csrf(client), "description": description},
                       files={"file": (name, body, content_type)}, follow_redirects=False)


# Upload helper that checks the upload succeeded and returns the new file's UUID.
def upload_ok(client: TestClient, name: str = "stock.csv", body: bytes = CSV_BODY,
              content_type: str = "text/csv") -> str:
    before = file_ids(client)
    r = upload(client, name, body, content_type)
    assert r.status_code == 303 and r.headers["location"] == "/files", r.text
    new = file_ids(client) - before
    assert len(new) == 1, new
    return new.pop()


# file_ids helper scrapes the current user's /files page for the UUIDs of all files listed there.
def file_ids(client: TestClient) -> set[str]:
    """UUIDs linked from the current user's /files page."""
    html = client.get("/files").text
    return set(re.findall(r'href="/files/([0-9a-f-]{36})"', html))


# raw_db helper provides direct read-only access to the SQLite database.
def raw_db(settings: config.Settings) -> sqlite3.Connection:
    """Direct read-only access for 'what is actually on disk' assertions."""
    conn = sqlite3.connect(settings.db_path)
    conn.row_factory = sqlite3.Row
    return conn


# audit_events helper returns all rows from the audit_log table, ordered by ID.
def audit_events(settings: config.Settings) -> list[sqlite3.Row]:
    with raw_db(settings) as conn:
        return conn.execute("SELECT * FROM audit_log ORDER BY id").fetchall()


# log_text helper returns the contents of the log file as a string, with invalid UTF-8 replaced.
def log_text(settings: config.Settings) -> str:
    return settings.log_path.read_text(encoding="utf-8", errors="replace")
