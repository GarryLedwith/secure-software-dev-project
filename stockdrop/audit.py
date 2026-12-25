"""Security event logging (control C10, mitigates TH3).

The v1.0 baseline logged nothing, so an upload, a deletion or a run of failed
logins could be denied later.  OWASP Top 10:2025: A09 Security Logging &
Alerting Failures.

Every event is written to the ``audit_log`` table (DS1) and mirrored to
``stockdrop.log`` through a rotating file handler attached to the ``stockdrop``
logger, so the 500 handler's server-side incident lines go  in the same file.

"""

from __future__ import annotations

import logging
import sqlite3
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Final, Optional

from . import repository

# https://docs.python.org/3/library/logging.html#logging.getLogger
# https://docs.python.org/3/library/typing.html#typing.Final
_ROOT: Final = logging.getLogger("stockdrop")
_LOG: Final = logging.getLogger("stockdrop.audit")
_MAX_DETAIL: Final = 200

# Event vocabulary (C10). Outcomes are short fixed words; ``detail`` carries only IDs
# or a validator rule name, and never user-supplied text.
# A frozenset, so the list of events cannot be changed at runtime.
# https://docs.python.org/3/builtins/stdtypes.html#frozenset
# https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#which-events-to-log
EVENTS: Final = frozenset({
    "register", "login_ok", "login_fail", "login_throttle", "logout",
    "upload", "upload_rejected", "download", "delete",
    "authz_denied", "csrf_rejected", "server_error",
})

# Set up the log file that mirrors the audit_log table (C10).
# https://docs.python.org/3/library/logging.handlers.html#rotatingfilehandler
# https://docs.python.org/3/library/pathlib.html#pathlib.Path.chmod
def configure(log_path: Path) -> None: 
    """Attach one rotating file handler for ``log_path`` to the ``stockdrop`` logger (C10).

    Idempotent for the same path; a different path (tests, or a changed data
    directory) replaces the previous handler so events never go to a stale file."""
    # Loop over a copy of the handler list, so removing a handler inside the loop is safe.
    for existing in list(_ROOT.handlers):
        if isinstance(existing, RotatingFileHandler):
            if Path(existing.baseFilename) == log_path.resolve():
                return
            _ROOT.removeHandler(existing)
            existing.close()
    handler = RotatingFileHandler(log_path, maxBytes=5 * 1024 * 1024, backupCount=3)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    _ROOT.addHandler(handler)
    _ROOT.setLevel(logging.INFO)
    try:
        log_path.chmod(0o600)  # D2: service account only
    except FileNotFoundError:
        pass

# Clean the detail field (C10): remove control characters, so a value cannot
# add fake lines to the log file, and cap the length at 200.
# https://community.owasp.org/attacks/Log_Injection
def _clean(detail: Optional[str]) -> Optional[str]:
    if detail is None:
        return None
    return "".join(ch for ch in detail if ord(ch) >= 32)[:_MAX_DETAIL]

# Record one event in the audit_log table and mirror it to the log file (C10).
# Unknown event names are refused. Callers pass IDs and outcomes only; never
# passwords, tokens, PII or file contents.
# https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#data-to-exclude
# https://docs.python.org/3/library/logging.html#logging.Logger.info
def record(conn: sqlite3.Connection, event: str, *, user_id: Optional[str], client_ip: Optional[str],
           outcome: str, detail: Optional[str] = None) -> None:
    if event not in EVENTS:
        raise ValueError("unknown audit event")
    detail = _clean(detail)
    repository.insert_audit(conn, event=event, user_id=user_id, client_ip=client_ip, outcome=outcome,
                            detail=detail)
    _LOG.info("event=%s outcome=%s user=%s ip=%s detail=%s", event, outcome, user_id or "-",
              client_ip or "-", detail or "-")
