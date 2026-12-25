"""Application settings and secret loading.

Control C6 (secrets outside source, mitigates TH5 and TH4): every secret comes
from the environment and is required at startup.  Nothing in this file  is
hard-coded, and the master key is returned as a *mutable* ``bytearray`` so that
crypto.KeyMaterial can wipe it once the sub-keys have been derived (S4).

Dependencies: D5 (the host supplies both secrets; they are never committed) and
D2 (the data directories are created with mode 0o700) 0o700 means readable and writable by the service account only, not group or world.

OWASP Top 10:2025: A02 Security Misconfiguration.
"""

from __future__ import annotations

import base64
import binascii
import os
from dataclasses import dataclass
from pathlib import Path

# C6: the names of the environment variables that hold the two secrets. Only
# the names are in source; the values never are.
_MASTER_KEY_ENV = "STOCKDROP_MASTER_KEY" # master key; the PII and blind-index sub-keys are derived from it (C7)
_SESSION_SECRET_ENV = "STOCKDROP_SESSION_SECRET"  # nosec B105 - variable *name*, not a value
_KEY_BYTES = 32  # both secrets must be exactly 32 bytes (256 bits)

# Raised when a secret is missing or malformed (C6). The message names the
# variable but never its value (C5).
# https://docs.python.org/3/tutorial/errors.html#user-defined-exceptions
class ConfigError(RuntimeError):
    """Raised when the environment is missing or malformed. Never echoes values."""


# https://docs.python.org/3/library/dataclasses.html#frozen-instances
@dataclass(frozen=True, slots=True)
class Settings:
    """Immutable runtime settings. ``frozen`` + ``slots`` stop attribute injection."""

    db_path: Path
    upload_dir: Path
    log_path: Path
    max_upload_bytes: int = 5 * 1024 * 1024      # C9: 5 MB upload limit
    session_idle_seconds: int = 15 * 60          # C4: 15-minute idle timeout
    session_absolute_seconds: int = 8 * 60 * 60  # C4: 8-hour absolute timeout
    secure_cookies: bool = True                  # C4 (set False only for http://localhost dev)
    allowed_extensions: frozenset[str] = frozenset({".csv", ".pdf"})  # C9: upload allow-list

# C6: fail fast if a required environment variable is missing or empty.
# https://docs.python.org/3/library/os.html#os.environ
def _require(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise ConfigError(f"Environment variable {name} is required but not set")
    return value

# Decode a base64 secret from the environment and check it is exactly 32
# bytes (C6). Returned as a bytearray so the caller can wipe it (S4).
# https://docs.python.org/3/library/base64.html#base64.b64decode
# https://docs.python.org/3/builtins/stdtypes.html#bytearray
def _decode_key(name: str) -> bytearray:
    raw = _require(name)
    try:
        key = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ConfigError(f"{name} must be base64") from exc
    if len(key) != _KEY_BYTES:
        raise ConfigError(f"{name} must decode to exactly {_KEY_BYTES} bytes")
    return bytearray(key)

# Load the master key (asset A5). Caller must zero it after use.
# https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
def load_master_key() -> bytearray:
    """32 random bytes, base64 in the environment. Caller must zero it after use."""
    return _decode_key(_MASTER_KEY_ENV)

# Load the session secret from the environment. This is used to key the CSRF-token HMAC.
def load_session_secret() -> bytearray:
    """32 random bytes used to key the CSRF-token HMAC."""
    return _decode_key(_SESSION_SECRET_ENV)

# Build the settings and create the data directory and upload store if
# needed. Secure cookies stay on unless the localhost override is set (C4, D4).
# https://docs.python.org/3/library/pathlib.html#pathlib.Path.mkdir
def load_settings() -> Settings:
    base = Path(os.environ.get("STOCKDROP_DATA_DIR", "./data")).resolve()
    # D2: data directory and upload store are readable by the service account only.
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    upload_dir = base / "uploads"
    upload_dir.mkdir(mode=0o700, exist_ok=True)
    return Settings(
        db_path=base / "stockdrop.db",
        upload_dir=upload_dir,
        log_path=base / "stockdrop.log",
        secure_cookies=os.environ.get("STOCKDROP_INSECURE_DEV_COOKIES", "") != "1",
    )
