# StockDrop v2.0 is the secured supplier stock-sheet portal

Secured version of the insecure StockDrop v1.0 baseline

## Run both apps locally

The repository has two versions of the same application (both have their own README):

| Folder | Version | What it is |
| --- | --- | --- |
| `insecure_app/` | v1.0 | The insecure baseline app. |
| `stockdrop/` | v2.0 | The secured version. |

You need Python 3.12 and git. 

### 1. Clone and install

```bash
git clone https://github.com/GarryLedwith/secure-software-dev-project.git
cd secure-software-dev-project

python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

One virtual environment is enough for both apps: `requirements.txt` includes
everything the insecure app needs.

### 2. Run the insecure app (v1.0)

```bash
cd insecure_app
uvicorn app:app --port 8001           # http://127.0.0.1:8001
```

Run it from inside `insecure_app/`, because it finds its templates, database
and upload folder relative to the current directory. It needs no setup: the
database is created on first start and an admin account is seeded from
`insecure_app/config.py`.

- Admin login: `admin@stockdrop.local` / `password`
- Or register a new user at `/register`.


### 3. Run the secured app (v2.0)

Open a second terminal in the repository root and activate the same virtual
environment (`source .venv/bin/activate`).

```bash
python -m stockdrop keygen            # prints two `export ...` lines but  it does NOT set them
```

`keygen` only prints the secrets. Copy the two `export` lines it prints and run
them in the same terminal, then set the dev-cookie flag. Until this is done,
every `stockdrop` command fails with `Configuration error: Environment variable
STOCKDROP_MASTER_KEY is required but not set` (control C6).

```bash
export STOCKDROP_MASTER_KEY=<value from keygen>
export STOCKDROP_SESSION_SECRET=<value from keygen>
export STOCKDROP_INSECURE_DEV_COOKIES=1   # only for http://localhost without TLS

python -m stockdrop init-db --admin-email ops@example.ie --admin-name "Ops Admin" --admin-phone "+353 1 234 5678"
python -m stockdrop serve             # http://127.0.0.1:8000
```

`init-db` asks you to type an admin password twice. It must be at least 12
characters. Log in with the admin email and that password, or register a new
user at `/register`.




### 4. Run both at once

The two apps use different ports (8001 and 8000), so they can run side by side
in two terminals. They do not share a database, so an account made in one does
not exist in the other.

### Tests and static analysis

```bash
python -m pytest -q                   # 112 tests: one file per threat TH1-TH7
python -m bandit -r stockdrop -ll     # must report 0 issues
pip-audit -r requirements.txt         # must report no known vulnerabilities
```

| Test file | Threat | Controls exercised |
| --- | --- | --- |
| `tests/test_th1_authentication.py` | TH1 Spoofing | C2, C3, C4 |
| `tests/test_th2_injection.py` | TH2 SQL injection | C1 |
| `tests/test_th3_logging.py` | TH3 Repudiation | C10 |
| `tests/test_th4_data_at_rest.py` | TH4 Database read | C7, C2, C6 |
| `tests/test_th5_misconfiguration.py` | TH5 Errors and configuration | C5, C6, C3 |
| `tests/test_th6_idor.py` | TH6 IDOR | C8, C1 |
| `tests/test_th7_upload.py` | TH7 Traversal and upload | C9 |


## Where each control lives

| Control | File(s) |
| --- | --- |
| C1 Parameterised SQL, statement allow-list, typed input | `repository.py` (`_run`, `_ALLOWED`), `db.py` (static `SCHEMA`), `validation.py` (Pydantic models), `app.py` (`file_id: UUID`), `__main__.py` (argparse validators) |
| C2 Argon2id + password policy | `security.py` (`_hasher`, `check_password_policy`, `hash_password`, `verify_password`), `app.py` register/login, `__main__.py` `init-db` |
| C3 Login throttling, dummy verify | `security.py` (`required_delay`, `check_throttle`, `_DUMMY_HASH`), `db.py` `login_attempts`, `app.py` `/login` |
| C4 Server-side sessions, expiry, rotation, cookie flags, CSRF token | `security.py` (sessions, `csrf_valid`), `db.py` `sessions`, `app.py` (`set_session_cookie`, `check_csrf`, `require_user`), `templates/` (POST forms with `csrf_token`) |
| C5 Generic errors, debug off, hardened headers, no Server banner | `errors.py`, `middleware.py` (`SecurityHeadersMiddleware`), `app.py` (`debug=False`, docs disabled, single login message), `__main__.py` `serve` |
| C6 Secrets from the environment, fail-fast | `config.py`, `.env.example`, `.gitignore`, `__main__.py` `keygen` |
| C7 AES-256-GCM PII at rest, AAD binding, blind index, key handling | `crypto.py`, `db.py` (`*_enc`, `email_index` columns), `app.py` lifespan + register/login, `__main__.py` `init-db` |
| C8 Owner-scoped lookups, admin role from the DB row, 404 not 403 | `repository.py` (`get_file`, `delete_file`, `list_files_for_owner`), `app.py` (`require_admin`, `deny_file`) |
| C9 Upload allow-list + sniffing, two-layer size cap, UUID names, path containment, attachment download | `validation.py`, `storage.py`, `middleware.py` (`BodySizeLimitMiddleware`), `app.py` `/upload` and `/files/{id}` |
| C10 Audit log table + rotating file, fixed event vocabulary, append-only | `audit.py`, `db.py` `audit_log`, `repository.py` (insert/select only), `app.py` event emission, `errors.py` `server_error` |




