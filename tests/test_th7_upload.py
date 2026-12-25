"""TH7 - Tampering: path traversal and unrestricted upload.

Control under test: C9 (content-verified allow-list, streaming size cap at two
layers, UUID storage names, sanitised display names, path containment,
0o600 files, attachment download with server-side Content-Type).
"""

from __future__ import annotations

import asyncio
import io
import os
import sqlite3
import stat
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.routing import Mount

from stockdrop import config, repository, storage, validation

from conftest import CSV_BODY, audit_events, csrf, file_ids, login, register, upload, upload_ok

EXTS = frozenset({".csv", ".pdf"})


# ====== filename sanitising and storage names ========================
@pytest.mark.parametrize("raw", ["../../etc/passwd.csv", "..\\..\\boot.ini.csv", "/etc/x.csv", "a/b/c.csv",
                                 "C:\\Users\\x\\sheet.csv"])
def test_traversal_is_stripped_from_display_name(raw: str) -> None:
    name, ext = validation.sanitise_filename(raw, EXTS)
    assert "/" not in name and "\\" not in name and ".." not in name and ext == ".csv"


@pytest.mark.parametrize("raw", ["shell.php", "page.html", "notes.csv.exe", "x", "", ".csv", "script.js",
                                 "a.pdf.html", "..", "."])
# Verify that disallowed extensions and names are rejected, and that the sanitisation function raises an UploadError for invalid filenames.
def test_disallowed_names_rejected(raw: str) -> None:
    with pytest.raises(validation.UploadError):
        validation.sanitise_filename(raw, EXTS)

# Verify that the display name is properly allowed and its length is capped.
def test_display_name_allow_list_and_length() -> None:
    name, _ = validation.sanitise_filename("x" * 300 + ".csv", EXTS)
    assert len(name) <= validation.MAX_DISPLAY_NAME and name.endswith(".csv")
    name, _ = validation.sanitise_filename("é<script>\x00bad name;.csv", EXTS)
    assert set(name) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._ -")

# Verify that uploaded files are stored with UUID names in the uploads directory, and that the original filename is not reflected in the stored path to prevent path traversal attacks.
def test_traversal_upload_lands_as_uuid_inside_uploads(client: TestClient, settings: config.Settings,
                                                       tmp_path: Path) -> None:
    register(client, "trav@example.ie")
    login(client, "trav@example.ie")
    file_id = upload_ok(client, "../../etc/passwd.csv")
    on_disk = list(settings.upload_dir.iterdir())
    assert len(on_disk) == 1 and on_disk[0].name == file_id and uuid.UUID(file_id)
    assert on_disk[0].resolve().parent == settings.upload_dir.resolve()
    assert not (tmp_path / "etc").exists() and not (settings.upload_dir.parent / "etc").exists()
    page = client.get("/files").text
    assert ".." not in page.split("passwd.csv")[0][-20:] and "passwd.csv" in page
    assert stat.S_IMODE(on_disk[0].stat().st_mode) == 0o600


# C9: a failed database insert must not leave the written bytes behind in uploads/.
def test_failed_row_insert_removes_the_stored_file(lenient_client: TestClient, settings: config.Settings,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    register(lenient_client, "orphan@example.ie")
    login(lenient_client, "orphan@example.ie")

    def failing_create_file(*args: object, **kwargs: object) -> None:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(repository, "create_file", failing_create_file)
    r = upload(lenient_client)
    assert r.status_code == 500 and "database is locked" not in r.text
    assert list(settings.upload_dir.iterdir()) == []
    monkeypatch.undo()
    assert file_ids(lenient_client) == set()
    assert "upload" not in [e["event"] for e in audit_events(settings)]

# Verify that failed uploads do not leave behind any files in the uploads directory.
def test_store_refuses_non_uuid_and_escapes(tmp_path: Path) -> None:
    store = storage.FileStore(tmp_path / "uploads")
    for bad in ["../secret", "/etc/passwd", "..", "not-a-uuid", str(uuid.uuid4()) + "/../x"]:
        with pytest.raises(storage.StorageError):
            store.read(bad)
    file_id = store.save(b"data")
    uuid.UUID(file_id)
    assert (tmp_path / "uploads" / file_id).stat().st_mode & 0o777 == 0o600
    assert stat.S_IMODE((tmp_path / "uploads").stat().st_mode) == 0o700
    with pytest.raises(FileExistsError):
        os.open(tmp_path / "uploads" / file_id, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)


# === content verification ================================
# Verify that the content sniffing function correctly identifies file types based on their content.
def test_content_sniffing_rules() -> None:
    validation.sniff_content(b"%PDF-1.7\n%...", ".pdf")
    validation.sniff_content(b"sku,qty\nA1,5\n", ".csv")
    for data, ext in [(b"<html><script>", ".pdf"), (b"MZ\x90\x00", ".pdf"),
                      (b"a,b\n<script>alert(1)</script>", ".csv"), (b"a,b\x00c", ".csv"),
                      (b"\xff\xfe\x00bad", ".csv"), (b"a,b\x07c", ".csv"), (b"", ".csv"),
                      (b"anything", ".exe")]:
        with pytest.raises(validation.UploadError):
            validation.sniff_content(data, ext)


@pytest.mark.parametrize("name,body,code", [
    ("shell.exe", b"MZ\x90", "type"),
    ("page.html", b"<html>", "type"),
    ("sheet.csv.exe", b"a,b\n", "type"),
    ("doc.pdf", b"<html>not a pdf", "content"),
    ("doc.pdf", b"MZ\x90\x00\x03", "content"),
    ("nul.csv", b"a,b\x00c\n", "content"),
    ("markup.csv", b"a,b\n<script>alert(1)</script>\n", "content"),
    ("binary.csv", b"\xff\xfe\x00\x01", "content"),
    ("empty.csv", b"", "empty"),
])
# Verify that bad uploads are rejected via HTTP and that no files are written to the uploads directory.
def test_bad_uploads_rejected_via_http_and_nothing_written(client: TestClient, settings: config.Settings,
                                                           name: str, body: bytes, code: str) -> None:
    register(client, "rej@example.ie")
    login(client, "rej@example.ie")
    r = upload(client, name, body)
    assert r.status_code == 303 and r.headers["location"] == f"/files?e={code}", r.headers.get("location")
    assert list(settings.upload_dir.iterdir()) == []
    assert "No files yet" in client.get("/files").text

# Verify that the Content-Type header provided by the client is ignored and does not affect the content verification or storage of uploaded files.
def test_client_content_type_is_ignored(client: TestClient) -> None:
    register(client, "ct@example.ie")
    login(client, "ct@example.ie")
    # Lying Content-Type does not get a bad file in ...
    assert upload(client, "shell.exe", b"MZ", content_type="text/csv").headers["location"].endswith("e=type")
    assert upload(client, "fake.pdf", b"a,b\n", content_type="application/pdf").headers["location"].endswith("e=content")
    # ... and a wrong Content-Type does not keep a good file out, nor change how it is served.
    file_id = upload_ok(client, "ok.csv", CSV_BODY, content_type="application/x-msdownload")
    r = client.get(f"/files/{file_id}")
    assert r.headers["content-type"].startswith("text/csv")


# === size limits at both layers ============================================
# Verify that the read_limited function raises an UploadError when the input exceeds the specified maximum byte limit, and that it correctly reads data up to the limit without error.
def test_read_limited_aborts_early() -> None:
    with pytest.raises(validation.UploadError):
        validation.read_limited(io.BytesIO(b"x" * 11), max_bytes=10)
    assert validation.read_limited(io.BytesIO(b"x" * 10), max_bytes=10) == b"x" * 10

# Verify that an upload that exceeds the maximum allowed size by one byte is rejected and does not result in any files being written to the uploads directory.
def test_exactly_one_byte_over_limit_rejected_while_reading(client: TestClient, settings: config.Settings) -> None:
    register(client, "big@example.ie")
    login(client, "big@example.ie")
    body = b"a,b\n" * (settings.max_upload_bytes // 4) + b"x"          # max + 1 bytes, valid CSV text
    assert len(body) == settings.max_upload_bytes + 1
    r = upload(client, "big.csv", body)
    assert r.status_code == 303 and r.headers["location"] == "/files?e=limit"
    assert list(settings.upload_dir.iterdir()) == []
    ok = upload(client, "fits.csv", body[:-1])                           # exactly the limit is fine
    assert ok.status_code == 303 and ok.headers["location"] == "/files"

# Verify that a request with a declared Content-Length exceeding the maximum allowed size is rejected with a 413 Payload Too Large status code before any body is read.
def test_declared_content_length_over_cap_rejected_before_body(client: TestClient) -> None:
    r = client.post("/upload", headers={"content-length": str(100 * 1024 * 1024)})
    assert r.status_code == 413

# Verify that a request with a chunked body that exceeds the maximum allowed size is rejected with a 413 Payload Too Large status code, and that the server stops reading the body once the limit is reached.
def test_chunked_body_without_content_length_is_cut_off_at_asgi_layer(client: TestClient,
                                                                       settings: config.Settings) -> None:
    """The test client always buffers and declares a Content-Length, so drive the ASGI app
    directly with a chunked body that never ends unless the middleware stops reading it."""
    register(client, "chunk@example.ie")
    cookie = login(client, "chunk@example.ie")
    cap = settings.max_upload_bytes + 64 * 1024
    chunk = b"x" * 65536
    delivered = {"bytes": 0}
    sent: list[dict] = []

    preamble = (b"--abc\r\nContent-Disposition: form-data; name=\"file\"; filename=\"big.csv\"\r\n"
                b"Content-Type: text/csv\r\n\r\n")                   # a well-formed part that never ends

    async def receive() -> dict:
        if delivered["bytes"] >= cap * 4:                               # 20+ MB if nothing stops it
            return {"type": "http.request", "body": b"", "more_body": False}
        part = (preamble if delivered["bytes"] == 0 else b"") + chunk
        delivered["bytes"] += len(part)
        return {"type": "http.request", "body": part, "more_body": True}

    async def send(message: dict) -> None:
        sent.append(message)

    scope = {
        "type": "http", "http_version": "1.1", "method": "POST", "scheme": "http", "path": "/upload",
        "raw_path": b"/upload", "query_string": b"", "root_path": "", "server": ("testserver", 80),
        "client": ("testclient", 50000), "app": client.app,
        "headers": [(b"host", b"testserver"), (b"content-type", b"multipart/form-data; boundary=abc"),
                    (b"cookie", f"stockdrop_session={cookie}".encode())],   # no content-length
    }
    asyncio.run(client.app(scope, receive, send))  # type: ignore[arg-type]

    start = next(m for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    assert start["status"] == 413 and b"too large" in body.lower()
    assert delivered["bytes"] <= cap + 2 * len(chunk), delivered       # stopped at the cap, not at the end
    assert list(settings.upload_dir.iterdir()) == []


# === download =============================
# Verify that downloaded files are served with an attachment disposition, that the Content-Type is determined server-side based on the file content, and that the response includes security headers to prevent content sniffing.
def test_download_is_attachment_with_server_side_type(client: TestClient) -> None:
    register(client, "eve@example.ie")
    login(client, "eve@example.ie")
    file_id = upload_ok(client, name="../../evil<script>.csv")
    r = client.get(f"/files/{file_id}")
    disposition = r.headers["content-disposition"]
    assert disposition.startswith("attachment;") and ".." not in disposition and "<" not in disposition
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["content-type"].startswith("text/csv")
    assert r.content == CSV_BODY
    pdf_id = upload_ok(client, name="sheet.pdf", body=b"%PDF-1.4\n%fake\n", content_type="text/plain")
    assert client.get(f"/files/{pdf_id}").headers["content-type"].startswith("application/pdf")
    assert set(validation.CONTENT_TYPES) == EXTS

# Verify that failed uploads do not leave behind any files in the uploads directory.
def test_uploads_directory_is_never_served_statically(client: TestClient, settings: config.Settings) -> None:
    register(client, "static@example.ie")
    login(client, "static@example.ie")
    file_id = upload_ok(client)
    for path in (f"/uploads/{file_id}", f"/static/uploads/{file_id}", f"/static/../uploads/{file_id}",
                 f"/data/uploads/{file_id}"):
        assert client.get(path).status_code == 404, path
    mounts = [r.path for r in client.app.routes if isinstance(r, Mount)]  # type: ignore[attr-defined]
    assert mounts == ["/static"]
