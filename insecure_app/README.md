# StockDrop v1.0 
# This is the insecure baseline

This folder has the **insecure** first version of StockDrop app. 
It is only as the "before" state for the threat model
and the change log, and the secured release, v2.0, is the
`stockdrop/` package one level up.


## File structure

```
insecure_app/
  README.md               this file
  requirements.txt        unpinned: fastapi, uvicorn, jinja2, python-multipart (D1 not applied)
  app.py                  routes, SQL, login check, upload/download/delete (TH1-TH7)
  config.py               SECRET_KEY, ADMIN_EMAIL / ADMIN_PASSWORD, DB_PATH, UPLOAD_DIR, DEBUG (TH5)
  db.py                   schema + admin seed: users(id, email, name, phone, password), files(id, owner, filename, path, content_type) (TH1, TH2, TH3, TH4, TH6)
  templates/
    base.html             layout; inline <style>; logout as a GET link (TH1)
    login.html            email + password form; shows "No such user" / "Wrong password" (TH5)
    register.html         email, display name, phone, password; no rules enforced (TH1)
    registered.html       "Email already registered" page when the email exists (TH5)
    files.html            lists every row in files; delete is a GET link with an inline onclick (TH6, TH1)
    error.html            renders the stack trace (TH5)

created at runtime, in the working directory, with default permissions:
  stockdrop.db            SQLite file, 0o644 (D2 not applied)
  static/uploads/         uploaded files under their original names, served as static content (TH7)
```

## What is here

| Path | Purpose |
| --- | --- |
| `app.py` | Every route, all SQL, password checks and file handling in one module |
| `config.py` | Hard-coded secret key, admin credentials, database and upload paths, debug flag |
| `db.py` | SQLite schema: plain-text `users` and `files` tables with integer IDs; admin seed |
| `templates/` | Jinja2 pages with inline CSS and an inline event handler |
| `requirements.txt` | Unpinned dependencies |

There is no CLI, no test suite, no `.env`, and no application log beyond
Uvicorn's access log. The admin account is created from the literals in
`config.py` when the schema is first built.

## Run it (local only)

```bash
cd insecure_app
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app:app --reload          # http://127.0.0.1:8000
```

No secrets need to be exported because everything the app needs is in `config.py`.

 The database and the uploads directory are
created in the working directory at startup with default permissions.

The upload directory is served as a static path and
the login form is injectable, so anything reachable from another machine is a
live target.

## Weaknesses and Threats

One row per threat in threat model Section 8. The second column is that row's
"Baseline weakness (v1.0)" text; the third says where it lives in this folder;
the last names the controls (threat model Section 9, change log sections) that
remove it in v2.0, as listed in the DREAD table (Section 8.1).

| Threat | Baseline weakness (v1.0) | Where in v1.0 | Fixed in v2.0 by |
| --- | --- | --- | --- |
| TH1 Spoofing | Passwords stored in plaintext with no length rule; no delay or limit on failed logins; session cookie is an unsigned, non-expiring user ID with no `HttpOnly`/`Secure`/`SameSite` flags | `app.py` `/register`, `/login`, `/logout`; `db.py` `users.password` | C2, C3, C4 |
| TH2 Tampering | Login and registration build their SQL by string formatting with the submitted email instead of parameterised queries | `app.py` `/login`, `/register`, `/files/{id}`, `/delete/{id}`; `db.py` admin seed | C1 |
| TH3 Repudiation | No application logging of security events | nowhere: no log calls, no `audit_log` table | C10 |
| TH4 Information disclosure | PII and passwords stored in clear text in the `users` table | `db.py` schema; `app.py` `/register` INSERT | C7, C2, C6 |
| TH5 Information disclosure | FastAPI `debug=True`; login distinguishes "no such user" from "wrong password"; secrets hard-coded in `config.py` | `config.py`; `app.py` `/login`, `/register`, exception handler; `templates/error.html`, `registered.html` | C5, C6, C3 |
| TH6 Elevation of privilege | Download and delete look files up by sequential integer ID with no ownership check | `app.py` `/files`, `/files/{id}`, `/delete/{id}`; `db.py` integer keys, no role column | C8, C1 |
| TH7 Tampering | Upload accepts any file type and size, trusts the client `Content-Type`, and joins the raw original filename to the upload directory | `app.py` `/upload`; `config.py` `UPLOAD_DIR` inside the static root | C9 |

