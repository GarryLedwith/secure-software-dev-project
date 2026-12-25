"""Data access layer: this is the ONLY module that executes SQL.

Control C1 (parameterised SQL, mitigates TH2 and TH6): every statement is a module-level
constant using ``?`` placeholders, and ``_run`` refuses any SQL string that is
not in the ``_ALLOWED`` frozenset.  That makes it impossible for a future
change elsewhere to sneak an f-string query past review: the statement text
is fixed at import time and user data can only ever travel in ``params``.

Control C8 (object-level authorisation, mitigates TH6): file lookups always take the owner
ID as part of the key, so "which file" and "whose file" are one query.

The statements for C3 (login_attempts), C4 (sessions) and C10 (audit_log) also
live here, so that no other module ever touches the database directly.
There is deliberately no UPDATE or DELETE statement for audit_log (C10).

Stack item S1: no string-built SQL.  

OWASP Top 10:2025: 
A05 Injection (C1),
A01 Broken Access Control (C8).
"""

from __future__ import annotations

import sqlite3
import time
import uuid
from datetime import datetime, timezone
from typing import Final, Optional

# === statements ===========================
# C1, S1: every statement is a fixed string with ``?`` placeholders. User data
# only ever travels in the params tuple, so it cannot change the SQL (TH2).
# https://docs.python.org/3/library/sqlite3.html#sqlite3-placeholders
# https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html#parameterized-queries

# users: id is a UUID4 string. email_index is the HMAC-SHA256 blind index of
# the normalised email (C7). email_enc, name_enc and phone_enc are AES-256-GCM
# ciphertexts (C7). password_hash is an Argon2id string (C2). role is "user"
# or "admin" (C8). created_at is an ISO 8601 timestamp.
INSERT_USER: Final = (
    "INSERT INTO users (id, email_index, email_enc, name_enc, phone_enc, password_hash, role, "
    "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
)
SELECT_USER_BY_INDEX: Final = "SELECT * FROM users WHERE email_index = ?"
SELECT_USER_BY_ID: Final = "SELECT * FROM users WHERE id = ?"
UPDATE_PASSWORD_HASH: Final = "UPDATE users SET password_hash = ? WHERE id = ?"
COUNT_USERS: Final = "SELECT COUNT(*) AS n FROM users"

# sessions (C4): token_hash is the SHA-256 of the cookie token; the token
# itself is never stored. csrf_token is the per-session CSRF token. created_at
# and last_seen are UNIX timestamps used for the absolute and idle timeouts.
INSERT_SESSION: Final = (
    "INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, last_seen) VALUES (?, ?, ?, ?, ?)"
)
SELECT_SESSION: Final = "SELECT * FROM sessions WHERE token_hash = ?"
TOUCH_SESSION: Final = "UPDATE sessions SET last_seen = ? WHERE token_hash = ?"
DELETE_SESSION: Final = "DELETE FROM sessions WHERE token_hash = ?"
DELETE_USER_SESSIONS: Final = "DELETE FROM sessions WHERE user_id = ?"

# files: id is a UUID4 string and is also the name on disk (C9). display_name
# is the sanitised original name, for display only (C9). content_type is set
# by the server from the extension (C9).
# C8: the ..._FOR_OWNER statements put owner_id in the WHERE clause, so a user
# can only reach their own rows (TH6). The ..._ANY_OWNER statements and
# SELECT_ALL_FILES are for admins only.
INSERT_FILE: Final = (
    "INSERT INTO files (id, owner_id, display_name, size, content_type, description, created_at) "
    "VALUES (?, ?, ?, ?, ?, ?, ?)"
)
SELECT_FILES_FOR_OWNER: Final = (
    "SELECT id, display_name, size, content_type, description, created_at FROM files "
    "WHERE owner_id = ? ORDER BY created_at DESC"
)
SELECT_ALL_FILES: Final = (
    "SELECT id, owner_id, display_name, size, content_type, description, created_at FROM files "
    "ORDER BY created_at DESC"
)
SELECT_FILE_FOR_OWNER: Final = "SELECT * FROM files WHERE id = ? AND owner_id = ?"
SELECT_FILE_ANY_OWNER: Final = "SELECT * FROM files WHERE id = ?"
DELETE_FILE_FOR_OWNER: Final = "DELETE FROM files WHERE id = ? AND owner_id = ?"
DELETE_FILE_ANY_OWNER: Final = "DELETE FROM files WHERE id = ?"

# login_attempts (C3): key is 'acct:<hex blind index>' or 'ip:<address>',
# never the email itself. failures is a counter; last_failure is a UNIX timestamp.
# https://www.sqlite.org/lang_upsert.html
SELECT_ATTEMPTS: Final = "SELECT failures, last_failure FROM login_attempts WHERE key = ?"
UPSERT_ATTEMPT: Final = (
    "INSERT INTO login_attempts (key, failures, last_failure) VALUES (?, 1, ?) "
    "ON CONFLICT(key) DO UPDATE SET failures = failures + 1, last_failure = excluded.last_failure"
)
CLEAR_ATTEMPTS: Final = "DELETE FROM login_attempts WHERE key = ?"

# audit_log (C10): INSERT and SELECT only. There is no UPDATE or DELETE, so
# the application cannot change or remove an audit record (TH3).
INSERT_AUDIT: Final = (
    "INSERT INTO audit_log (ts, event, user_id, client_ip, outcome, detail) VALUES (?, ?, ?, ?, ?, ?)"
)
SELECT_AUDIT_RECENT: Final = "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?"

# C1: allow-list of every statement above, built once at import time from the
# upper-case string constants in this module. _run() refuses any other SQL.
# https://docs.python.org/3/builtins/stdtypes.html#frozenset
# https://docs.python.org/3/builtins/functions.html#globals
_ALLOWED: Final[frozenset[str]] = frozenset(
    v for k, v in globals().items() if k.isupper() and isinstance(v, str) and v.lstrip()[:6].upper() in
    {"INSERT", "SELECT", "UPDATE", "DELETE"}
)

# === exceptions =====================
# Raised when code asks _run() for SQL that is not in the allow-list (C1).
# https://docs.python.org/3/tutorial/errors.html#user-defined-exceptions
class RepositoryError(RuntimeError):
    pass

# === helpers =========================
# The only place in the package that runs request-time SQL (C1, S1). A string
# built at runtime, such as an f-string, is not in _ALLOWED and is refused.
# https://docs.python.org/3/library/sqlite3.html#sqlite3.Connection.execute
def _run(conn: sqlite3.Connection, sql: str, params: tuple = ()) -> sqlite3.Cursor:
    if sql not in _ALLOWED:
        
        raise RepositoryError("refusing to execute SQL that is not a predeclared statement")
    return conn.execute(sql, params)

# === timestamps ====================

# return the current UTC time as an ISO 8601 string with seconds precision.
# https://docs.python.org/3/library/datetime.html#datetime.datetime.isoformat
def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# === users ======================================


# New user ID: a random UUID4 string, the primary key of users. Unlike the
# baseline's sequential integers it cannot be guessed (TH6).
# https://docs.python.org/3/library/uuid.html#uuid.uuid4
def new_user_id() -> str:
    """Generated before the INSERT so the PII ciphertexts' AAD can bind to it (C7)."""
    return str(uuid.uuid4())

# Insert a user. email_index is UNIQUE, so a duplicate email raises
# IntegrityError and this returns False. The caller shows the same page either
# way (C5).
# https://docs.python.org/3/library/sqlite3.html#sqlite3.IntegrityError
def create_user(conn: sqlite3.Connection, *, user_id: str, email_index: bytes, email_enc: bytes,
                name_enc: bytes, phone_enc: bytes, password_hash: str, role: str = "user") -> bool:
    """Insert one user. Returns False (and inserts nothing) if the email index exists."""
    try:
        _run(conn, INSERT_USER, (user_id, email_index, email_enc, name_enc, phone_enc, password_hash,
                                 role, _now_iso()))
    except sqlite3.IntegrityError:
        return False
    return True

# Look a user up by the email blind index (C7), so login never decrypts or
# compares emails. Returns None if not found.
# https://docs.python.org/3/library/sqlite3.html#sqlite3.Cursor.fetchone
def get_user_by_index(conn: sqlite3.Connection, email_index: bytes) -> Optional[sqlite3.Row]:
    return _run(conn, SELECT_USER_BY_INDEX, (email_index,)).fetchone()

# Look a user up by ID (UUID string). Returns None if not found.
def get_user_by_id(conn: sqlite3.Connection, user_id: str) -> Optional[sqlite3.Row]:
    return _run(conn, SELECT_USER_BY_ID, (user_id,)).fetchone()

# Replace a user's password hash. Used at login when the Argon2 parameters
# have changed and the hash needs upgrading (C2). There is no password-change
# feature.
def update_password_hash(conn: sqlite3.Connection, user_id: str, password_hash: str) -> None:
    _run(conn, UPDATE_PASSWORD_HASH, (password_hash, user_id))

# Count the users. init-db uses this to refuse to create a second admin.
# https://docs.python.org/3/library/sqlite3.html#sqlite3.Row
def count_users(conn: sqlite3.Connection) -> int:
    return int(_run(conn, COUNT_USERS).fetchone()["n"])


# ==== sessions ======================================

# Insert a session row at login (C4). created_at and last_seen start equal.
# https://docs.python.org/3/library/time.html#time.time
def create_session(conn: sqlite3.Connection, token_hash: bytes, user_id: str, csrf_token: str) -> None:
    now = time.time()
    _run(conn, INSERT_SESSION, (token_hash, user_id, csrf_token, now, now))

# Look a session up by the hash of the cookie token (C4, S3). Returns None if not found.
def get_session(conn: sqlite3.Connection, token_hash: bytes) -> Optional[sqlite3.Row]:
    return _run(conn, SELECT_SESSION, (token_hash,)).fetchone()

# Update last_seen on every request; this is what the idle timeout measures (C4).
def touch_session(conn: sqlite3.Connection, token_hash: bytes) -> None:
    _run(conn, TOUCH_SESSION, (time.time(), token_hash))

# Delete one session: at logout, or when it has expired (C4).
def delete_session(conn: sqlite3.Connection, token_hash: bytes) -> None:
    _run(conn, DELETE_SESSION, (token_hash,))

# Delete all of a user's sessions. Called at login so the session identifier
# is always rotated (C4).
def delete_user_sessions(conn: sqlite3.Connection, user_id: str) -> None:
    _run(conn, DELETE_USER_SESSIONS, (user_id,))


# === files ======================================

# Insert the metadata row for an uploaded file (flow F9). The bytes are on
# disk under the same UUID (C9).
def create_file(conn: sqlite3.Connection, *, file_id: str, owner_id: str, display_name: str, size: int,
                content_type: str, description: str) -> None:
    _run(conn, INSERT_FILE, (file_id, owner_id, display_name, size, content_type, description,
                             _now_iso()))

# List one owner's files; the filter is in the SQL (C8).
# https://docs.python.org/3/library/sqlite3.html#sqlite3.Cursor.fetchall
def list_files_for_owner(conn: sqlite3.Connection, owner_id: str) -> list[sqlite3.Row]:
    return _run(conn, SELECT_FILES_FOR_OWNER, (owner_id,)).fetchall()

# List every file. Admin only: the route sits behind require_admin (C8).
def list_all_files(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return _run(conn, SELECT_ALL_FILES).fetchall()

# Fetch a file by (file_id, owner_id) in one query (C8). A file owned by
# someone else comes back as None, exactly like a file that does not exist, so
# the route answers 404 for both (TH6). owner_id=None skips the owner filter
# and is for admins only.
# https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html
def get_file(conn: sqlite3.Connection, file_id: str, owner_id: Optional[str]) -> Optional[sqlite3.Row]:
    """owner_id=None is reserved for admins (checked by the caller via require_admin)."""
    if owner_id is None:
        return _run(conn, SELECT_FILE_ANY_OWNER, (file_id,)).fetchone()
    return _run(conn, SELECT_FILE_FOR_OWNER, (file_id, owner_id)).fetchone()

# Delete a file row by (file_id, owner_id) in one statement (C8). Returns the
# number of rows deleted: 0 means not found or not the caller's file.
# owner_id=None is for admins only.
# https://docs.python.org/3/library/sqlite3.html#sqlite3.Cursor.rowcount
def delete_file(conn: sqlite3.Connection, file_id: str, owner_id: Optional[str]) -> int:
    if owner_id is None:
        return _run(conn, DELETE_FILE_ANY_OWNER, (file_id,)).rowcount
    return _run(conn, DELETE_FILE_FOR_OWNER, (file_id, owner_id)).rowcount



# === login throttling (C3) ===============================================

# Failure count and time of the last failure for one throttle key (account or IP).
def get_attempts(conn: sqlite3.Connection, key: str) -> tuple[int, float]:
    row = _run(conn, SELECT_ATTEMPTS, (key,)).fetchone()
    return (int(row["failures"]), float(row["last_failure"])) if row else (0, 0.0)

# Count one failed login for a key: insert the row, or add 1 if it exists.
def record_failure(conn: sqlite3.Connection, key: str) -> None:
    _run(conn, UPSERT_ATTEMPT, (key, time.time()))

# Remove a key's counter after a successful login.
def clear_attempts(conn: sqlite3.Connection, key: str) -> None:
    _run(conn, CLEAR_ATTEMPTS, (key,))


# === audit (C10): insert and read only, never update or delete ============

# Insert one audit event. Called only through audit.record, which checks the
# event name and cleans the detail field first.
# https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#event-attributes
def insert_audit(conn: sqlite3.Connection, *, event: str, user_id: Optional[str], client_ip: Optional[str],
                 outcome: str, detail: Optional[str]) -> None:
    _run(conn, INSERT_AUDIT, (_now_iso(), event, user_id, client_ip, outcome, detail))


# The most recent audit events, newest first, for the admin audit page.
def recent_audit(conn: sqlite3.Connection, limit: int = 100) -> list[sqlite3.Row]:
    return _run(conn, SELECT_AUDIT_RECENT, (int(limit),)).fetchall()
