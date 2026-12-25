"""Input validation and sanitisation (Threat Model C1 and C9).

C1 is typed input (mitigates TH2, TH6): every form field is typed with Pydantic before a route body
runs, and the same validators back the ``init-db`` CLI arguments.

C9 is upload validation (mitigates TH7): every uploaded file is checked by extension
allow-list, size (aborting as soon as the limit is passed) and content
sniffing; the client-supplied Content-Type is never read.
"""

from __future__ import annotations

import csv
import io
import re
from pathlib import PurePosixPath
from typing import Final, Protocol

from pydantic import BaseModel, EmailStr, Field, TypeAdapter, field_validator

# ================ field validators (C1) ============================
# https://docs.python.org/3/library/re.html#re.compile
# https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html#allowlist-vs-denylist
_NAME_RE: Final = re.compile(r"^[A-Za-z0-9 .'\-]{1,60}$") # allow letters, digits, spaces, . ' and -; length 1-60


_PHONE_RE: Final = re.compile(r"^\+?[0-9 ]{6,20}$") # allow digits, spaces and a leading +; length 6-20

# Validate a display name against an allow-list of characters (C1).
# https://docs.python.org/3/library/re.html#re.Pattern.fullmatch
def validate_display_name(v: str) -> str:
    v = v.strip()
    if not _NAME_RE.fullmatch(v):
        raise ValueError("Display name may contain letters, digits, spaces, . ' and -")
    return v

# Validate a phone number against an allow-list of characters (C1).
def validate_phone(v: str) -> str:
    v = v.strip()
    if not _PHONE_RE.fullmatch(v):
        raise ValueError("Phone may contain digits, spaces and a leading +")
    return v

# Validate an email address with Pydantic's EmailStr (C1). Used by the CLI.
# https://pydantic.dev/docs/validation/latest/concepts/type_adapter/
# https://pydantic.dev/docs/validation/latest/api/pydantic/networks/#pydantic.networks.EmailStr
def validate_email(v: str) -> str:
    return TypeAdapter(EmailStr).validate_python(v.strip())

# =========== form models (C1) =====================================================
# Registration form (entry point E1).
# https://pydantic.dev/docs/validation/latest/concepts/models/
# https://pydantic.dev/docs/validation/latest/concepts/fields/
# https://pydantic.dev/docs/validation/latest/concepts/validators/#field-validators
class RegisterForm(BaseModel):
    email: EmailStr = Field(max_length=254)
    display_name: str = Field(min_length=1, max_length=60)
    phone: str = Field(min_length=6, max_length=20)
    password: str = Field(min_length=1, max_length=128)

    _name = field_validator("display_name")(validate_display_name)
    _phone = field_validator("phone")(validate_phone)

# Login form (entry point E2). No password policy here: an old password must
# still be accepted for checking.
class LoginForm(BaseModel):
    email: EmailStr = Field(max_length=254)
    password: str = Field(min_length=1, max_length=128)


# Upload description (entry point E5): at most 200 characters, no control characters (C1).
class UploadMeta(BaseModel):
    description: str = Field(default="", max_length=200)

    @field_validator("description")
    @classmethod
    def _desc(cls, v: str) -> str:
        v = v.strip()
        if any(ord(ch) < 32 for ch in v):
            raise ValueError("Description may not contain control characters")
        return v


# ==== filenames (C9) =========================================================

# Characters allowed in a display name; anything else is replaced (C9).
# https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html#filename-safety
_SAFE_CHARS: Final = re.compile(r"[^A-Za-z0-9._ -]") # strip any character that is not a letter, digit, dot, underscore, space or hyphen
MAX_DISPLAY_NAME: Final = 100 # maximum length for the display name of the file (C9)

# https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html#content-type-validation
# C9: the Content-Type for downloads is chosen here by the server, from the
# extension. The type the client sent is never used.
CONTENT_TYPES: Final[dict[str, str]] = {
    ".csv": "text/csv",
    ".pdf": "application/pdf",
}


class UploadError(ValueError):
    """Safe to display: describes the rule, never the content."""


# Sanitise the uploaded file name and check its extension (C9). The result is
# only shown in pages and stored in the database; it is never used as a path,
# so a name such as ../../etc/passwd cannot cause traversal (TH7).
# https://docs.python.org/3/library/pathlib.html#pathlib.PurePosixPath
# https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html#list-allowed-extensions
def sanitise_filename(raw: str, allowed_extensions: frozenset[str]) -> tuple[str, str]:
    """Return (display_name, extension). The display name is for the UI and
    the database only; the on-disk name is always a UUID (storage.py)."""
    # Strip any directory component from either path convention (C9, TH7).
    name = PurePosixPath(raw.replace("\\", "/")).name
    name = _SAFE_CHARS.sub("_", name).strip(" .")
    if not name or name in {".", ".."}:
        raise UploadError("File name is not valid")
    ext = PurePosixPath(name).suffix.lower()
    if ext not in allowed_extensions:
        raise UploadError("Only .csv and .pdf files are accepted")
    stem = name[: -len(ext)]
    if len(stem) > MAX_DISPLAY_NAME - len(ext):
        stem = stem[: MAX_DISPLAY_NAME - len(ext)]
    return stem + ext, ext


# =================== upload content (C9) =================================
# https://docs.python.org/3/library/typing.html#typing.Protocol
class _Readable(Protocol):
    def read(self, n: int = -1) -> bytes: ...

# Read the upload in chunks and stop as soon as it passes the size limit (C9).
# https://docs.python.org/3/library/io.html#io.BytesIO
# https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html#upload-and-download-limits
def read_limited(stream: _Readable, max_bytes: int, chunk: int = 64 * 1024) -> bytes:
    """Read at most max_bytes; abort as soon as the limit is exceeded rather
    than buffering the whole body first (C9, the disk-filling part of TH7).
    The ASGI layer (middleware.BodySizeLimitMiddleware) enforces the same cap
    on the raw request body before it reaches the multipart parser."""
    buf = io.BytesIO()
    total = 0
    while True:
        part = stream.read(chunk)
        if not part:
            break
        total += len(part)
        if total > max_bytes:
            raise UploadError(f"File exceeds the {max_bytes // (1024 * 1024)} MB limit")
        buf.write(part)
    if total == 0:
        raise UploadError("File is empty")
    return buf.getvalue()

# Check that the bytes match the extension (C9): a PDF must start with %PDF-;
# a CSV must be UTF-8 text with no control characters or markup, and must parse.
# https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html#file-signature-validation
# https://en.wikipedia.org/wiki/List_of_file_signatures
# https://docs.python.org/3/library/csv.html#csv.reader
def sniff_content(data: bytes, ext: str) -> None:
    """Confirm the bytes are what the extension claims (C9, TH7): the client
    Content-Type is never consulted."""
    if ext == ".pdf":
        if not data.startswith(b"%PDF-"):
            raise UploadError("File does not look like a PDF")
        return
    if ext == ".csv":
        if b"\x00" in data:
            raise UploadError("CSV contains binary data") 
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise UploadError("CSV must be UTF-8 text") from exc
        if any(ord(ch) < 32 and ch not in "\t\r\n" for ch in text):
            raise UploadError("CSV contains control characters")
        lowered = text[:4096].lower()
        if "<script" in lowered or "<html" in lowered or "<?php" in lowered:
            raise UploadError("CSV contains markup")
        try:
            rows = list(csv.reader(io.StringIO(text)))
        except csv.Error as exc:
            raise UploadError("CSV could not be parsed") from exc
        if not rows:
            raise UploadError("CSV has no rows")
        return
    raise UploadError("Unsupported file type")
