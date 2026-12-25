"""TH6 - Elevation of privilege: IDOR on file download and delete.

Controls under test: C8 (owner-scoped lookups, 404 not 403, admin role from
the user row), C1 (UUID-typed identifiers).
"""

from __future__ import annotations

import uuid

from fastapi.testclient import TestClient

from stockdrop import config, repository

from conftest import ADMIN_PASSWORD, PASSWORD, csrf, login, logout, raw_db, register, upload_ok


# Verify that a user cannot download or delete files owned by another user, and that the application returns a 404 Not Found response instead of a 403 Forbidden response to prevent information disclosure about the existence of the file.
def test_other_users_file_is_404_for_download_and_delete(client: TestClient, settings: config.Settings) -> None:
    register(client, "owner@example.ie")
    login(client, "owner@example.ie")
    file_id = upload_ok(client)
    assert client.get(f"/files/{file_id}").status_code == 200
    logout(client)

    register(client, "intruder@example.ie")
    login(client, "intruder@example.ie")
    assert client.get(f"/files/{file_id}").status_code == 404           # not 403: existence not confirmed
    r = client.post(f"/files/{file_id}/delete", data={"csrf_token": csrf(client)}, follow_redirects=False)
    assert r.status_code == 404
    assert (settings.upload_dir / file_id).exists()                     # nothing was deleted
    logout(client)

    login(client, "owner@example.ie")
    assert client.get(f"/files/{file_id}").status_code == 200

# Verify that a user cannot distinguish between a file that does not exist and a file that exists but is owned by another user, to prevent information disclosure about the existence of files.
def test_nonexistent_and_foreign_ids_are_indistinguishable(client: TestClient) -> None:
    register(client, "a@example.ie")
    login(client, "a@example.ie")
    file_id = upload_ok(client)
    logout(client)
    register(client, "b@example.ie")
    login(client, "b@example.ie")
    foreign = client.get(f"/files/{file_id}")
    missing = client.get(f"/files/{uuid.uuid4()}")
    assert foreign.status_code == missing.status_code == 404
    assert foreign.text == missing.text

# Verify that the file listing page only shows files owned by the logged-in user, and that the SQL queries used for listing, retrieving, and deleting files are properly filtered by the owner ID to prevent unauthorized access to other users' files.
def test_listing_is_filtered_by_owner_in_sql(client: TestClient) -> None:
    register(client, "a@example.ie")
    login(client, "a@example.ie")
    a_file = upload_ok(client, "a-sheet.csv")
    logout(client)
    register(client, "b@example.ie")
    login(client, "b@example.ie")
    b_file = upload_ok(client, "b-sheet.csv")
    page = client.get("/files").text
    assert b_file in page and a_file not in page and "a-sheet" not in page
    assert "WHERE owner_id = ?" in repository.SELECT_FILES_FOR_OWNER
    assert "AND owner_id = ?" in repository.SELECT_FILE_FOR_OWNER
    assert "AND owner_id = ?" in repository.DELETE_FILE_FOR_OWNER

# Verify that an admin user can list, download, and delete any file regardless of ownership, to ensure that the admin role has the necessary privileges to manage files across all users.
def test_admin_can_list_download_and_delete_any_file(client: TestClient, admin: str,
                                                     settings: config.Settings) -> None:
    register(client, "user@example.ie")
    login(client, "user@example.ie")
    file_id = upload_ok(client, "supplier-prices.csv")
    logout(client)

    login(client, admin, ADMIN_PASSWORD)
    listing = client.get("/admin/files")
    assert listing.status_code == 200 and file_id in listing.text
    assert client.get(f"/files/{file_id}").status_code == 200
    r = client.post(f"/admin/files/{file_id}/delete", data={"csrf_token": csrf(client)}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/admin/files"
    assert not (settings.upload_dir / file_id).exists()
    assert client.get(f"/files/{file_id}").status_code == 404

# Verify that a non-admin user cannot access any admin routes and receives a 404 Not Found response, to prevent unauthorized access to administrative functionality.
def test_non_admin_gets_404_on_every_admin_route(client: TestClient) -> None:
    register(client, "plain@example.ie")
    login(client, "plain@example.ie")
    assert client.get("/admin/files").status_code == 404
    assert client.get("/admin/audit").status_code == 404
    r = client.post(f"/admin/files/{uuid.uuid4()}/delete", data={"csrf_token": csrf(client)})
    assert r.status_code == 404
    assert "All files" not in client.get("/files").text  # no admin links rendered either

# Verify that a user cannot register with an admin role or escalate their privileges by manipulating cookies, and that the application enforces the correct role assignment to prevent unauthorized access to administrative functionality.
def test_role_cannot_be_chosen_by_the_client(client: TestClient, settings: config.Settings) -> None:
    client.post("/register", data={"email": "wannabe@example.ie", "display_name": "W", "phone": "0000000",
                                   "password": PASSWORD, "role": "admin", "is_admin": "1"})
    with raw_db(settings) as conn:
        assert conn.execute("SELECT role FROM users").fetchone()["role"] == "user"
    login(client, "wannabe@example.ie")
    client.cookies.set("role", "admin")
    assert client.get("/admin/files", headers={"X-Role": "admin"}).status_code == 404

# Verify that the repository layer correctly enforces owner-scoped access to files, and that attempts to access or delete files with the wrong owner ID return None or 0, while access with the correct owner ID succeeds.
def test_owner_scoped_repository_api(settings: config.Settings, client: TestClient) -> None:
    import sqlite3
    conn = sqlite3.connect(settings.db_path)
    conn.row_factory = sqlite3.Row
    try:
        repository.create_file(conn, file_id=str(uuid.uuid4()), owner_id="owner-1", display_name="x.csv",
                               size=1, content_type="text/csv", description="")
        fid = repository.list_files_for_owner(conn, "owner-1")[0]["id"]
        assert repository.get_file(conn, fid, "owner-2") is None
        assert repository.delete_file(conn, fid, "owner-2") == 0
        assert repository.get_file(conn, fid, "owner-1") is not None
        assert repository.get_file(conn, fid, None) is not None       # admin path only
        assert repository.delete_file(conn, fid, "owner-1") == 1
    finally:
        conn.close()
