"""Authentication: passwords, login throttling, sessions and CSRF.

Controls implemented here (Threat Model v1.1, Section 9):
  C2   Password hashing and policy (mitigates TH1, TH4). Argon2id; 12-128
       characters; the plaintext travels in a bytearray and is wiped after use.
  C3   Login throttling (mitigates TH1, TH5). Per-account and per-IP
       progressive delay, never a permanent lock-out; a dummy Argon2 verify
       for unknown emails so response time does not reveal who has an account.
  C4   Server-side sessions (mitigates TH1). Random 32-byte token, only its
       SHA-256 stored, idle and absolute expiry, rotation on login, and a
       per-session CSRF token required on every state-changing form.

Stack items: S2 (tokens from ``secrets``), S3 (constant-time comparison),
S4 (password buffers zeroed).  

OWASP Top 10:2025: A07 Authentication Failures.
"""

from __future__ import annotations

import base64
import gc
import hashlib
import hmac
import sqlite3
import time
from dataclasses import dataclass
from typing import Final, Optional

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

from . import crypto, repository

# ========= passwords (C2) ============================================
MIN_PASSWORD: Final = 12
MAX_PASSWORD: Final = 128

# C2: Argon2id with the parameters 
# https://argon2-cffi.readthedocs.io/en/stable/api.html#argon2.PasswordHasher
# https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#argon2id
# https://datatracker.ietf.org/doc/html/rfc9106
_hasher = PasswordHasher(
    time_cost=3,          # iterations
    memory_cost=64 * 1024,  # 64 MiB
    parallelism=2,
    hash_len=32,
    salt_len=16,
)

# C3: a real hash of a random value. It is verified when the email is unknown,
# so that path takes as long as a real check and response time does not reveal
# whether an account exists (the account-enumeration part of TH5).
_DUMMY_HASH: Final = _hasher.hash(base64.b64encode(crypto.random_token(24)).decode())


# Raised when a password breaks the policy (C2).
class PasswordPolicyError(ValueError):
    """Message is safe to show to the user; it describes the rule, not the input."""

# Check a new password against the policy (C2).
# https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#implement-proper-password-strength-controls
def check_password_policy(password: str, email: str) -> None:
    """C2: 12-128 characters, at least four distinct characters, not equal to the
    email address (case-insensitive) and not containing its local part."""
    if len(password) < MIN_PASSWORD:
        raise PasswordPolicyError(f"Password must be at least {MIN_PASSWORD} characters")
    if len(password) > MAX_PASSWORD:
        raise PasswordPolicyError(f"Password must be at most {MAX_PASSWORD} characters")
    if len(set(password)) < 4:
        raise PasswordPolicyError("Password must use at least four different characters")
    lowered = password.lower()
    normalised_email = email.strip().lower()
    if lowered == normalised_email:
        raise PasswordPolicyError("Password must not be your email address")
    local_part = normalised_email.split("@", 1)[0]
    if len(local_part) >= 4 and local_part in lowered:
        raise PasswordPolicyError("Password must not contain your email address")

# ========= hashing and verification (C2, C3) =============
# Hash a password with Argon2id (C2). The password arrives in a bytearray so it
# can be overwritten afterwards (S4). The returned hash is a string that can be stored in the database.
# https://argon2-cffi.readthedocs.io/en/stable/api.html#argon2.PasswordHasher.hash
def hash_password(password: bytearray) -> str:
    """Takes a *mutable* buffer and wipes it once the hash exists (C2, S4)."""
    try:
        return _hasher.hash(bytes(password))
    finally:
        crypto.zero(password)
        gc.collect()

# Verify a password against the stored Argon2id hash (C2). With no stored hash
# (unknown email) the dummy hash is verified instead (C3). The buffer is wiped
# either way (S4). The second return value tells the caller to rehash because
# the Argon2 parameters have changed since the hash was made (C2).
# https://argon2-cffi.readthedocs.io/en/stable/api.html#argon2.PasswordHasher.verify
# https://argon2-cffi.readthedocs.io/en/stable/api.html#argon2.PasswordHasher.check_needs_rehash
def verify_password(stored_hash: Optional[str], password: bytearray) -> tuple[bool, bool]:
    """Return (ok, needs_rehash). Runs the dummy hash when no account exists."""
    target = stored_hash if stored_hash else _DUMMY_HASH
    try:
        ok = _hasher.verify(target, bytes(password))
    except (VerifyMismatchError, InvalidHashError):
        ok = False
    finally:
        crypto.zero(password)
        gc.collect()
    if not stored_hash:
        return False, False
    return ok, (ok and _hasher.check_needs_rehash(target))



# ========= throttling (C3) ================================
# The first 5 failures are allowed, but after that the delay starts at 0.5 s and
# doubles per failure up to 30 s. Counters reset 15 minutes after the last
# failure.
# https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#login-throttling
THROTTLE_FREE_ATTEMPTS: Final = 5
THROTTLE_BASE_DELAY: Final = 0.5    # seconds, doubles per extra failure
THROTTLE_MAX_DELAY: Final = 30.0
THROTTLE_RESET_AFTER: Final = 15 * 60

# Work out how long the caller must still wait, from the failure count and the
# time of the last failure (C3).
# https://community.owasp.org/controls/Blocking_Brute_Force_Attacks
def required_delay(failures: int, last_failure: float, now: Optional[float] = None) -> float:
    """Seconds the caller must still wait, or 0. Progressive delay, never a permanent
    lock-out: C3 specifies throttling so that failed attempts cannot be used to deny a
    legitimate user access to their own account."""
    now = time.time() if now is None else now
    if failures < THROTTLE_FREE_ATTEMPTS or now - last_failure > THROTTLE_RESET_AFTER:
        return 0.0
    delay = min(THROTTLE_BASE_DELAY * (2 ** (failures - THROTTLE_FREE_ATTEMPTS)), THROTTLE_MAX_DELAY)
    remaining = delay - (now - last_failure)
    return max(remaining, 0.0)



# The two login_attempts keys for one login (C3). The account key uses the
# email blind index, never the email itself, so no PII is stored in this table.
# https://docs.python.org/3/builtins/stdtypes.html#bytes.hex
def throttle_keys(email_index: bytes, client_ip: str) -> tuple[str, str]:
    """C3: one per-account key and one per-IP key, both in ``login_attempts``."""
    return f"acct:{email_index.hex()}", f"ip:{client_ip}"

# Called before the password is checked (C3).
def check_throttle(conn: sqlite3.Connection, email_index: bytes, client_ip: str) -> float:
    """Largest remaining delay across the account key and the IP key."""
    return max(required_delay(*repository.get_attempts(conn, k))
               for k in throttle_keys(email_index, client_ip))

# Count one failed login against both the account key and the IP key (C3).
def record_login_failure(conn: sqlite3.Connection, email_index: bytes, client_ip: str) -> None:
    for k in throttle_keys(email_index, client_ip):
        repository.record_failure(conn, k)

# Reset both counters after a successful login (C3).
def clear_login_failures(conn: sqlite3.Connection, email_index: bytes, client_ip: str) -> None:
    for k in throttle_keys(email_index, client_ip):
        repository.clear_attempts(conn, k)


# ============= sessions (C4) ==============================================
# Name of the session cookie (entry point E8 in the threat model).
COOKIE_NAME: Final = "stockdrop_session"

# One validated session (C4). It holds the hash of the token, never the token.
# Frozen with slots, so it cannot be changed or given extra attributes.
# https://docs.python.org/3/library/dataclasses.html#frozen-instances
@dataclass(frozen=True, slots=True)
class Session:
    token_hash: bytes
    user_id: str
    csrf_token: str

# https://docs.python.org/3/library/hashlib.html#hashlib.sha256
def _hash_token(token: bytes) -> bytes:
    # C4: only the SHA-256 of the token is stored, so the DB never holds a usable cookie.
    # Lookup is by hash equality in SQL, never ``==`` on the raw token (S3).
    return hashlib.sha256(token).digest()


# Encode the raw token as a URL-safe cookie value (C4).
# https://docs.python.org/3/library/base64.html#base64.urlsafe_b64encode
def _encode_cookie(token: bytes) -> str:
    return base64.urlsafe_b64encode(token).decode("ascii").rstrip("=")

# Decode a cookie value back into a token (C4). The cookie is untrusted input
# (E8), so its length and alphabet are checked first; anything odd gives None.
# https://docs.python.org/3/library/base64.html#base64.urlsafe_b64decode
def _decode_cookie(value: str) -> Optional[bytes]:
    if not value or len(value) > 64 or not value.replace("-", "").replace("_", "").isalnum():
        return None
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, TypeError):
        return None

# Start a session at login (C4). The user's old sessions are deleted first, so
# every login gets a new identifier (prevents session fixation). The CSRF token
# is an HMAC keyed with STOCKDROP_SESSION_SECRET over the token hash and 16
# random bytes.
# https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#renew-the-session-id-after-any-privilege-level-change
# https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#session-id-entropy
def start_session(conn: sqlite3.Connection, user_id: str, session_secret: bytes) -> str:
    """Create a fresh session and return the cookie value. Old sessions are
    dropped first so a login always rotates the identifier (C4)."""
    repository.delete_user_sessions(conn, user_id)
    token = crypto.random_token(32)  # secrets.token_bytes (S2)
    token_hash = _hash_token(token)
    csrf = hmac.new(session_secret, token_hash + crypto.random_token(16), hashlib.sha256).hexdigest()
    repository.create_session(conn, token_hash, user_id, csrf)
    return _encode_cookie(token)

# Load the session for a cookie value (C4). The session is deleted if it has
# been idle too long (15 minutes) or is older than the absolute limit (8 hours);
# otherwise last_seen is updated.
# https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#session-expiration
def load_session(conn: sqlite3.Connection, cookie_value: Optional[str], *, idle_seconds: int,
                 absolute_seconds: int) -> Optional[Session]:
    """Validate the cookie; expire on idle or absolute timeout; slide last_seen."""
    token = _decode_cookie(cookie_value or "")
    if token is None:
        return None
    token_hash = _hash_token(token)
    row = repository.get_session(conn, token_hash)
    if row is None:
        return None
    now = time.time()
    if now - row["last_seen"] > idle_seconds or now - row["created_at"] > absolute_seconds:
        repository.delete_session(conn, token_hash)
        return None
    repository.touch_session(conn, token_hash)
    return Session(token_hash=token_hash, user_id=row["user_id"], csrf_token=row["csrf_token"])

# End a session at logout by deleting its row (C4). The cookie is then useless.
def end_session(conn: sqlite3.Connection, session: Session) -> None:
    repository.delete_session(conn, session.token_hash)


# ========= CSRF (C4) ================================================
# Compare the token from a form with the one stored for the session.
# https://docs.python.org/3/library/hmac.html#hmac.compare_digest
# https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html#synchronizer-token-pattern
def csrf_valid(session: Session, submitted: Optional[str]) -> bool:
    """Defence in depth beside ``SameSite=Strict``; constant-time compare (S3)."""
    if not submitted or len(submitted) != len(session.csrf_token):
        return False
    return hmac.compare_digest(session.csrf_token, submitted)
