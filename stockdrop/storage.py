"""File store on local disk, data store DS2 (control C9, mitigates TH7; stack item S5).

Files are written under ``uploads/`` (path built in config.py) with a UUID4 name and mode 0o600, created
with O_EXCL so an existing path can never be overwritten.  Every path is
resolved and checked to lie inside the upload directory before any I/O, so
even a bug upstream cannot turn into traversal (TH7).  

OWASP Top 10:2025: A01 Broken Access Control (path traversal).
"""

from __future__ import annotations

import os
import uuid
from pathlib import Path


# Raised when a file ID is not a UUID or a path would leave the upload directory (C9).
# https://docs.python.org/3/tutorial/errors.html#user-defined-exceptions
class StorageError(RuntimeError):
    pass

# Saves, reads and deletes uploaded files. Files are named by UUID only (C9);
# the original filename never becomes part of a path.
# https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html#file-storage-location
# https://docs.python.org/3/reference/datamodel.html#slots
class FileStore:
    __slots__ = ("_root",)

    # https://docs.python.org/3/library/pathlib.html#pathlib.Path.mkdir
    def __init__(self, root: Path) -> None:
        self._root = root.resolve()
        self._root.mkdir(mode=0o700, parents=True, exist_ok=True)

    @property
    def root(self) -> Path:
        return self._root

    # Every read, write and delete gets its path from here. The ID must parse
    # as a UUID, and the resolved path must sit directly inside the upload
    # directory; otherwise StorageError is raised.
    # https://docs.python.org/3/library/pathlib.html#pathlib.Path.resolve
    # https://docs.python.org/3/library/pathlib.html#pathlib.PurePath.is_relative_to
    # https://community.owasp.org/attacks/Path_Traversal
    def _path_for(self, file_id: str) -> Path:
        # Only a UUID is accepted as an on-disk name; anything else is refused (C9).
        # pathlib resolve() + is_relative_to(); user input is never joined onto a path (S5).
        try:
            canonical = str(uuid.UUID(file_id))
        except ValueError as exc:
            raise StorageError("invalid file identifier") from exc
        path = (self._root / canonical).resolve()
        if not path.is_relative_to(self._root) or path.parent != self._root:
            raise StorageError("path escapes the upload directory")
        return path

    # Save validated bytes under a new UUID4 name (C9). O_EXCL means
    # the call fails if the path already exists, so nothing is ever overwritten.
    # Mode 0o600 lets only the service account read the file (D2). If the write
    # fails, the partial file is removed.
    # https://docs.python.org/3/library/os.html#os.open
    # https://docs.python.org/3/library/os.html#os.O_EXCL
    # https://docs.python.org/3/library/os.html#os.fsync
    def save(self, data: bytes) -> str:
        """Write bytes to a new UUID-named file and return the id."""
        file_id = str(uuid.uuid4())
        path = self._path_for(file_id)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
        except Exception:
            path.unlink(missing_ok=True)
            raise
        return file_id

    # Read a file's bytes for download . The path comes from
    # _path_for, so an invalid ID raises StorageError.
    def read(self, file_id: str) -> bytes:
        path = self._path_for(file_id)
        with open(path, "rb") as fh:
            return fh.read()

    # Delete a file. A missing file is ignored (missing_ok=True);
    # an invalid ID raises StorageError.
    # https://docs.python.org/3/library/pathlib.html#pathlib.Path.unlink
    def delete(self, file_id: str) -> None:
        self._path_for(file_id).unlink(missing_ok=True)
