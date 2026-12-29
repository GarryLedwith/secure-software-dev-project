# StockDrop v2.0:  secured supplier stock-sheet portal

This package is the secured version of StockDrop. 

It is the "after" state: every
weakness carried by the v1.0 baseline in `../insecure_app/` has been removed
here, and every security mechanism in this package traces to one control.

The StockDrop Threat Model Document
defines seven threats, TH1–TH7 , ten controls, C1–C10
seven stack items S1–S7  and five deployment dependencies D1–D5


## File structure

```
stockdrop/
  README.md         this file
  __init__.py       package marker, version string
  __main__.py       CLI: keygen (C6), init-db (C1 validators, C2 getpass), serve (C5, D3)
  config.py         Settings dataclass (frozen, slots); secrets from the environment, fail-fast (C6); data dirs 0o700 (D2)
  crypto.py         AES-256-GCM PII encryption with AAD, HKDF sub-keys, email blind index, bytearray zeroing (C7, S2, S4)
  db.py             SQLite connection + static SCHEMA constant; tables for users, sessions, files, login_attempts, audit_log (C1/S1, D2)
  repository.py     THE ONLY module that runs SQL: allow-listed constants with ? placeholders, owner-scoped file lookups (C1, C8, C10)
  security.py       Argon2id hashing + password policy (C2), login throttling + dummy verify (C3), server-side sessions + CSRF (C4, S3)
  validation.py     Pydantic form models, filename sanitising, streaming size cap, CSV/PDF content sniffing (C1, C9)
  storage.py        UUID-named files under data/uploads/, pathlib containment, O_EXCL 0o600 (C9, S5)
  audit.py          audit_log table + rotating stockdrop.log, fixed event vocabulary, nothing user-controlled logged (C10)
  middleware.py     security headers + Server banner removed (C5); two-layer request-body cap (C9)
  errors.py         fixed-text error pages, incident references, server_error audit event (C5, C10)
  app.py            FastAPI routes E1–E8; the module docstring maps every route to its controls
  templates/
    base.html         layout; CSP-compatible (no inline script or style); logout is a POST form with csrf_token (C4, S6)
    register.html     email, display name, phone, password; limits mirror validation.py (C1, C2)
    registered.html   same "Thanks" page whether or not the email was already registered (C5)
    login.html        one fixed "Invalid email or password" message for every failure (C5)
    files.html        the current user's files only; upload form with csrf_token; delete is a POST (C4, C8, C9)
    admin_files.html  every file, admin role only (C8)
    admin_audit.html  latest 200 audit rows, admin role only (C8, C10)
    error.html        status code + fixed sentence + incident reference, never exception text (C5)
  static/
    app.css           the only stylesheet; served from /static, which never points at data/ (C5, C9)

created at runtime under $STOCKDROP_DATA_DIR (default ./data), mode 0o700 (D2):
  stockdrop.db      SQLite file, 0o600; PII columns are AES-256-GCM blobs (C7)
  stockdrop.log     rotating audit mirror, 0o600, 5 MiB x 3 (C10)
  uploads/          one file per UUID, 0o600, never served as static content (C9)
```


## Run it

Full instructions are in the repository
`README.md` one level up. 