# StockDrop v2.0 is the secured supplier stock-sheet portal

Secured version of the insecure StockDrop v1.0 baseline

## Run it

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python -m stockdrop keygen            # prints two `export ...` lines; it does NOT set them
```

`keygen` only prints the secrets. 

Copy the two `export` lines that is printed and run
them in the same terminal, and then set the dev-cookie flag. 
Every `stockdrop` command fails with `Configuration error: Environment variable STOCKDROP_MASTER_KEY is
required but not set` until this is step is complete (control C6).

```bash
export STOCKDROP_MASTER_KEY=<value from keygen>
export STOCKDROP_SESSION_SECRET=<value from keygen>
export STOCKDROP_INSECURE_DEV_COOKIES=1   # only for http://localhost without TLS

python -m stockdrop init-db --admin-email ops@example.ie --admin-name "Ops Admin" --admin-phone "+353 1 234 5678"
python -m stockdrop serve             # http://127.0.0.1:8000
```

### Tests and static analysis

```bash
scripts/check.sh                      # pytest + bandit + pip-audit + stale-identifier grep
python -m pytest -q                   # 118 tests: one file per threat TH1-TH7, plus S1-S7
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




