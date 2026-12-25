"""TH2 - Tampering: SQL injection through form fields.

Control under test: C1 (parameterised SQL in repository.py only; typed input
through Pydantic and UUID path parameters).
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from stockdrop import config, repository

from conftest import PASSWORD, login, raw_db, register

PAYLOADS = ["' OR '1'='1' --", "'; DROP TABLE users; --", "admin'--", "\" OR 1=1 --"]

# Count the number of users in the database, to verify that injection attempts do not create or delete users.
def _user_count(settings: config.Settings) -> int:
    with raw_db(settings) as conn:
        return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]

# Test that injection attempts in login fields are inert
@pytest.mark.parametrize("payload", PAYLOADS)
def test_injection_in_login_fields_is_inert(client: TestClient, settings: config.Settings, payload: str) -> None:
    register(client, "alice@example.ie")
    before = _user_count(settings)

    as_password = client.post("/login", data={"email": "alice@example.ie", "password": payload})
    assert as_password.status_code == 401 and "Invalid email or password" in as_password.text

    as_email = client.post("/login", data={"email": payload, "password": PASSWORD})
    assert as_email.status_code in (401, 422) and "Invalid email or password" in as_email.text

    for r in (as_password, as_email):
        assert "sqlite" not in r.text.lower() and "traceback" not in r.text.lower()
    assert _user_count(settings) == before
    login(client, "alice@example.ie")  # the real account is untouched

# Test that injection attempts in registration fields are inert
@pytest.mark.parametrize("payload", PAYLOADS)
def test_injection_in_register_fields_is_inert(client: TestClient, settings: config.Settings, payload: str) -> None:
    register(client, "bob@example.ie")
    before = _user_count(settings)
    r = client.post("/register", data={"email": payload, "display_name": payload, "phone": payload,
                                       "password": PASSWORD})
    assert r.status_code == 422
    assert "sqlite" not in r.text.lower() and "traceback" not in r.text.lower()
    assert _user_count(settings) == before
    with raw_db(settings) as conn:  # table still exists, schema intact
        assert conn.execute("SELECT name FROM sqlite_master WHERE name='users'").fetchone() is not None

# Test that the repository refuses to run any SQL that is not in the allow-list of declared constants.
def test_repository_refuses_sql_that_is_not_a_declared_constant(settings: config.Settings) -> None:
    conn = sqlite3.connect(settings.db_path)
    try:
        with pytest.raises(repository.RepositoryError):
            repository._run(conn, "SELECT 1")
        with pytest.raises(repository.RepositoryError):
            repository._run(conn, repository.SELECT_USER_BY_ID + " ")  # any deviation is refused
    finally:
        conn.close()

# Test that all SQL statements in the allow-list use placeholders and no literals.
def test_every_statement_uses_placeholders_and_no_literals() -> None:
    assert repository._ALLOWED, "statement allow-list is empty"
    for sql in repository._ALLOWED:
        assert "'" not in sql and '"' not in sql, sql        # no embedded string literals
        assert "%" not in sql and "{" not in sql, sql        # nothing that smells of formatting
        if "WHERE" in sql or "VALUES" in sql:
            assert "?" in sql, sql

# Test that no SQL execution occurs outside of the repository and schema files.
def test_sql_only_in_repository_and_schema() -> None:
    src = Path(__file__).resolve().parents[1] / "stockdrop"
    for py in src.glob("*.py"):
        text = py.read_text()
        if py.name == "repository.py":
            continue
        code = "\n".join(l for l in text.splitlines() if not l.strip().startswith("#"))
        if py.name == "db.py":
            assert code.count("executescript") == 1 and "executescript(SCHEMA)" in code
            assert "execute(\"PRAGMA" in text  # the only other execute calls are fixed PRAGMAs
            continue
        assert ".execute(" not in code and "executescript" not in code, py.name

# Test that non-UUID file IDs are rejected before any database lookup occurs.
def test_non_uuid_file_id_is_rejected_before_any_lookup(client: TestClient) -> None:
    register(client, "ivan@example.ie")
    login(client, "ivan@example.ie")
    for bad in ["not-a-uuid", "1", "1 OR 1=1", "../../etc/passwd"]:
        r = client.get(f"/files/{bad}")
        assert r.status_code in (404, 422), bad
        assert "traceback" not in r.text.lower() and "uuid" not in r.text.lower()
        r = client.post(f"/files/{bad}/delete", data={"csrf_token": "x"})
        assert r.status_code in (404, 422), bad
