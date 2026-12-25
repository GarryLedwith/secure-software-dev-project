# StockDrop v1.0 - insecure baseline: db.py
#
#
# Threats in this file:
#   TH1 Spoofing (A07 Authentication Failures)
#       Password column holds the password as typed; no length rule.
#   TH2 Tampering (A05 Injection)
#       The admin seed builds its SQL with f-strings. 
#   TH3 Repudiation (A09 Security Logging & Alerting Failures)
#       No audit table.
#   TH4 Information disclosure (A04 Cryptographic Failures)
#       Email, name, phone and password are stored in clear text.   
#   TH6 Elevation of privilege (A01 Broken Access Control)
#       Sequential integer IDs and no role column. 

import sqlite3

import config

# Schema:
#   users(id, email, name, phone, password)
#   files(id, owner, filename, path, content_type)
# TH1, TH4: password stored as typed - no hash, no length rule.
# TH4: email, name and phone (asset A1) stored in clear text.
# TH6: INTEGER PRIMARY KEY AUTOINCREMENT on both tables, so IDs are sequential
#      and easy to guess. There is no role column, so the app cannot tell an
#      admin (T4) from a user (T3).
# TH3: no audit_log table.
# The v2.0 sessions and login_attempts tables (C4, C3) are also missing.

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    email    TEXT,
    name     TEXT,
    phone    TEXT,
    password TEXT
);

CREATE TABLE IF NOT EXISTS files (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    owner        INTEGER,
    filename     TEXT,
    path         TEXT,
    content_type TEXT
);
"""

def get_conn() -> sqlite3.Connection:
    return sqlite3.connect(config.DB_PATH)


def init() -> None:
    # Called once at startup from app.py. Creates the tables if they are
    # missing and seeds the admin account if it does not exist yet.
    conn = get_conn()
    conn.executescript(SCHEMA)

    # TH2: f-string SQL, the same pattern the routes use.
    # TH5: the admin email and password come from literals in config.py.
    # TH4: the admin password is inserted in clear text.
    row = conn.execute(
        f"SELECT id FROM users WHERE email = '{config.ADMIN_EMAIL}'"
    ).fetchone()
    if row is None:
        conn.execute(
            f"""INSERT INTO users (email, name, phone, password)
                VALUES ('{config.ADMIN_EMAIL}', 'Administrator', '', '{config.ADMIN_PASSWORD}')"""
        )
    conn.commit()
    conn.close()
