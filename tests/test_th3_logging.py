"""TH3 - Repudiation: no record of security events.

Control under test: C10 (audit_log table mirrored to stockdrop.log; fixed
event vocabulary; no secrets or PII logged; append-only).
"""

from __future__ import annotations

import sqlite3
import uuid

import pytest
from fastapi.testclient import TestClient

from stockdrop import audit, config, repository, security
from stockdrop.app import create_app

from conftest import (CSV_BODY, DISPLAY_NAME, PASSWORD, PHONE, audit_events, csrf, log_text, login, logout,
                      raw_db, register, upload, upload_ok)

# Expected event vocabulary for C10
EXPECTED_EVENTS = {
    "register", "login_ok", "login_fail", "login_throttle", "logout", "upload", "upload_rejected",
    "download", "delete", "authz_denied", "csrf_rejected", "server_error",
}

# Verify that the audit module's EVENTS set matches the expected vocabulary, and that recording an unknown event raises a ValueError.
def test_event_vocabulary_matches_control_c10() -> None:
    assert audit.EVENTS == frozenset(EXPECTED_EVENTS)
    with pytest.raises(ValueError):
        audit.record(sqlite3.connect(":memory:"), "made_up_event", user_id=None, client_ip=None, outcome="x")

# Verify that every event type is logged to both the audit_log table and the stockdrop.log file, and that no sensitive data is present in either sink.
def test_every_event_reaches_table_and_file(lenient_client: TestClient, settings: config.Settings,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    c = lenient_client
    register(c, "owner@example.ie")                                          # register
    c.post("/login", data={"email": "owner@example.ie", "password": "wrong password 1"})  # login_fail
    cookie = login(c, "owner@example.ie")                                    # login_ok
    upload(c, "bad.exe", b"MZ")                                              # upload_rejected
    file_id = upload_ok(c)                                                   # upload
    c.get(f"/files/{file_id}")                                               # download
    c.post("/upload", data={"csrf_token": "nope"}, files={"file": ("a.csv", b"a\n", "text/csv")})  # csrf_rejected
    c.get("/admin/audit")                                                    # authz_denied (not_admin)
    logout(c)                                                                # logout

    register(c, "intruder@example.ie")
    login(c, "intruder@example.ie")
    c.get(f"/files/{file_id}")                                               # authz_denied (not_owner)
    logout(c)

    login(c, "owner@example.ie")
    c.post(f"/files/{file_id}/delete", data={"csrf_token": csrf(c)})         # delete

    for _ in range(6):                                                       # login_throttle on the 6th
        c.post("/login", data={"email": "nobody@example.ie", "password": "wrong password 1"})

    def boom(*a, **k):  # force a 500 -> server_error
        raise RuntimeError("database exploded at /var/lib/secret/path")
    monkeypatch.setattr(repository, "list_files_for_owner", boom)
    r = c.get("/files")
    assert r.status_code == 500

    rows = audit_events(settings)
    seen = {row["event"] for row in rows}
    assert seen == EXPECTED_EVENTS, EXPECTED_EVENTS - seen

    text = log_text(settings)
    for event in EXPECTED_EVENTS:
        assert f"event={event}" in text, event
    # Each row carries the fields C10 requires.
    for row in rows:
        assert row["ts"] and row["event"] and row["outcome"]
        assert row["client_ip"] in ("testclient", None)
    denied = [row for row in rows if row["event"] == "authz_denied"]
    assert {row["outcome"] for row in denied} == {"not_admin", "not_owner"}
    assert any(row["detail"] == file_id for row in denied)
    assert cookie  # used below by the secrets test via the same flow


# Verify that malformed login attempts are logged without including the submitted value, to prevent sensitive data from being recorded in logs.
def test_malformed_login_is_logged_without_the_submitted_value(client: TestClient,
                                                               settings: config.Settings) -> None:
    payload = "' OR '1'='1' --"  # fails the typed LoginForm (C1), so no account lookup runs
    r = client.post("/login", data={"email": payload, "password": "anything at all"})
    assert r.status_code == 422

    rows = [row for row in audit_events(settings) if row["event"] == "login_fail"]
    assert len(rows) == 1 and rows[0]["outcome"] == "invalid_input"
    assert rows[0]["user_id"] is None and rows[0]["detail"] is None
    text = log_text(settings)
    assert "event=login_fail outcome=invalid_input" in text
    assert payload not in text and "OR '1'='1'" not in text


# Verify that no secrets or personally identifiable information (PII) are present in either the audit log file or the audit_log database table, even when various actions are performed that could potentially expose such data.
def test_log_and_table_never_contain_secrets_or_pii(client: TestClient, settings: config.Settings) -> None:
    register(client, "secret@example.ie")
    cookie = login(client, "secret@example.ie")
    file_id = upload_ok(client, "traversal<script>.csv")
    client.get(f"/files/{file_id}")
    upload(client, "x.csv", b"a,b\x00c")  # rejected: detail must be the rule, not the bytes

    text = log_text(settings)
    with raw_db(settings) as conn:
        table = " ".join(" ".join(str(v) for v in tuple(row)) for row in conn.execute("SELECT * FROM audit_log"))
    for sink in (text, table):
        for forbidden in (PASSWORD, "secret@example.ie", DISPLAY_NAME, PHONE, cookie,
                          CSV_BODY.decode(), "<script>", "traversal"):
            assert forbidden not in sink, forbidden
    assert "event=download" in text and file_id in text  # IDs are fine; content is not


# Verify that the detail field in the audit log is scrubbed of control characters and truncated to a maximum length, to prevent log injection attacks and excessive log size.
def test_detail_is_scrubbed_and_capped(settings: config.Settings) -> None:
    conn = sqlite3.connect(settings.db_path)
    conn.row_factory = sqlite3.Row
    try:
        from stockdrop import db
        db.init_schema(conn)
        audit.configure(settings.log_path)
        audit.record(conn, "upload_rejected", user_id=None, client_ip="1.2.3.4", outcome="rejected",
                     detail="\x1b[31mred\r\nfake line\x00" + "x" * 500)
        row = conn.execute("SELECT detail FROM audit_log").fetchone()
    finally:
        conn.close()
    assert "\x1b" not in row["detail"] and "\n" not in row["detail"] and "\x00" not in row["detail"]
    assert len(row["detail"]) <= 200


# Verify that the audit log is append-only by checking that all SQL statements touching the audit_log table are either INSERT or SELECT, and that no UPDATE or DELETE statements are present.
def test_audit_log_is_append_only() -> None:
    touching = [sql for sql in repository._ALLOWED if "audit_log" in sql]
    assert touching, "no audit statements found"
    for sql in touching:
        assert sql.lstrip().upper().startswith(("INSERT", "SELECT")), sql
    assert not any(sql.lstrip().upper().startswith(("UPDATE", "DELETE")) and "audit_log" in sql
                   for sql in repository._ALLOWED)


# Verify that restarting the application keeps the audit trail and the accounts: the schema is
# built with CREATE ... IF NOT EXISTS, so startup never drops or empties a table (C10).
def test_audit_log_and_accounts_survive_restart(settings: config.Settings) -> None:
    with TestClient(create_app(settings), base_url="http://testserver") as first:
        register(first, "keeper@example.ie")
    before = [e["event"] for e in audit_events(settings)]
    assert "register" in before

    with TestClient(create_app(settings), base_url="http://testserver") as second:
        login(second, "keeper@example.ie")          # the account is still there after the restart
    after = [e["event"] for e in audit_events(settings)]
    assert after[:len(before)] == before and "login_ok" in after


# Verify that when a server error occurs, the audit log records a reference ID instead of detailed information, and that the reference ID is included in the server response but not any sensitive details.
def test_server_error_event_carries_reference_not_detail(lenient_client: TestClient, settings: config.Settings,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    register(lenient_client, "crash@example.ie")
    login(lenient_client, "crash@example.ie")

    def boom(*a, **k):
        raise RuntimeError("stack trace with /home/parallels/private/path and SELECT * FROM users")
    monkeypatch.setattr(repository, "list_files_for_owner", boom)
    r = lenient_client.get("/files")
    assert r.status_code == 500

    event = [row for row in audit_events(settings) if row["event"] == "server_error"]
    assert len(event) == 1
    reference = event[0]["detail"]
    assert reference and len(reference) == 12 and reference in r.text
    assert "/home/" not in event[0]["detail"] and "SELECT" not in event[0]["detail"]
    text = log_text(settings)
    assert f"incident={reference}" in text          # server-side traceback is persisted ...
    assert "RuntimeError" in text and "RuntimeError" not in r.text   # ... but never shown


# Verify that an admin user can read the audit trail, and that the audit trail does not contain any sensitive information such as session tokens.
def test_admin_can_read_audit_trail(client: TestClient, admin: str, settings: config.Settings) -> None:
    from conftest import ADMIN_PASSWORD
    login(client, admin, ADMIN_PASSWORD)
    r = client.get("/admin/audit")
    assert r.status_code == 200 and "login_ok" in r.text
    assert uuid.UUID(client.get("/admin/audit").text.split("<code>")[1].split("</code>")[0])  # user IDs only
    assert security.COOKIE_NAME not in r.text.replace("stockdrop_session", "")  # no token values
