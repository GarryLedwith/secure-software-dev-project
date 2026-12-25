"""TH4 - Information disclosure: the database file or a backup is read.

Controls under test: C7 (AES-256-GCM PII with per-row AAD, blind index,
key handling), C2 (Argon2id, no plaintext password), C6 (secrets from the
environment only, fail-fast).
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from stockdrop import config, crypto
from stockdrop.app import create_app

from conftest import ADMIN_PASSWORD, DISPLAY_NAME, PASSWORD, PHONE, login, raw_db, register

SRC = Path(__file__).resolve().parents[1]


# ======== C7: what is actually on disk ==========================
def test_users_table_holds_no_plaintext(client: TestClient, settings: config.Settings) -> None:
    register(client, "Garry.Ledwith@Example.ie")
    with raw_db(settings) as conn:
        row = conn.execute("SELECT * FROM users").fetchone()
        columns = set(row.keys())
    assert columns == {"id", "email_index", "email_enc", "name_enc", "phone_enc", "password_hash", "role",
                       "created_at"}
    blob = b"".join(v if isinstance(v, bytes) else str(v).encode() for v in tuple(row))
    for secret in (b"garry.ledwith@example.ie", b"Garry.Ledwith", DISPLAY_NAME.encode(), PHONE.encode(),
                   PASSWORD.encode()):
        assert secret.lower() not in blob.lower(), secret
    assert row["password_hash"].startswith("$argon2id$")
    # Each PII blob is nonce(12) || ciphertext || tag(16): longer than the plaintext by 28 bytes.
    assert len(row["email_enc"]) == len("garry.ledwith@example.ie") + 28
    assert len(row["name_enc"]) == len(DISPLAY_NAME) + 28


# Verify that the raw database file bytes do not contain any PII.
def test_raw_database_file_bytes_contain_no_pii(client: TestClient, settings: config.Settings) -> None:
    register(client, "diskread@example.ie")
    login(client, "diskread@example.ie")
    with raw_db(settings) as conn:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    raw = settings.db_path.read_bytes().lower()
    for secret in (b"diskread@example.ie", DISPLAY_NAME.lower().encode(), PHONE.encode(), PASSWORD.encode()):
        assert secret not in raw, secret


# Verify that the crypto.KeyMaterial class correctly encrypts and decrypts PII fields, and that it enforces AAD binding to prevent ciphertext from being used in the wrong context.
def test_pii_roundtrip_and_aad_binding() -> None:
    keys = crypto.KeyMaterial(bytearray(os.urandom(32)))
    blob = keys.encrypt_field("user-a", "email", "garry@example.ie")
    assert keys.decrypt_field("user-a", "email", blob) == "garry@example.ie"
    with pytest.raises(crypto.CryptoError):
        keys.decrypt_field("user-b", "email", blob)          # copied to another user's row
    with pytest.raises(crypto.CryptoError):
        keys.decrypt_field("user-a", "phone", blob)          # moved to another column
    tampered = bytearray(blob)
    tampered[-1] ^= 0x01
    with pytest.raises(crypto.CryptoError):
        keys.decrypt_field("user-a", "email", bytes(tampered))
    with pytest.raises(crypto.CryptoError):
        keys.decrypt_field("user-a", "email", blob[:20])     # too short to hold nonce + tag


# Verify that swapping ciphertext between rows fails because the AAD binding prevents decryption with the wrong user ID.
def test_swapping_ciphertext_between_rows_fails(client: TestClient, settings: config.Settings) -> None:
    register(client, "one@example.ie")
    register(client, "two@example.ie")
    with raw_db(settings) as conn:
        rows = conn.execute("SELECT id, name_enc FROM users ORDER BY created_at").fetchall()
        conn.execute("UPDATE users SET name_enc = ? WHERE id = ?", (rows[0]["name_enc"], rows[1]["id"]))
    # The second user's session can no longer decrypt a name bound to the first user's ID.
    with pytest.raises(crypto.CryptoError):
        login(client, "two@example.ie")
        client.get("/files")


# Verify that encrypting the same plaintext multiple times produces different ciphertexts due to the use of fresh nonces, and that the ciphertext length is as expected.
def test_nonces_are_fresh() -> None:
    keys = crypto.KeyMaterial(bytearray(os.urandom(32)))
    a = keys.encrypt_field("u", "f", "same")
    b = keys.encrypt_field("u", "f", "same")
    assert a[:12] != b[:12] and a != b
    assert len(a) == 12 + len("same") + 16


# Verify that the blind index for an email address is consistent regardless of case or whitespace, is keyed to the master key, and is not a simple hash of the email.
def test_blind_index_is_keyed_and_normalised() -> None:
    keys = crypto.KeyMaterial(bytearray(os.urandom(32)))
    other = crypto.KeyMaterial(bytearray(os.urandom(32)))
    assert keys.email_index("A@B.ie") == keys.email_index("  a@b.ie ")
    assert keys.email_index("a@b.ie") != other.email_index("a@b.ie")          # keyed
    assert keys.email_index("a@b.ie") != hashlib.sha256(b"a@b.ie").digest()   # not a bare hash
    assert len(keys.email_index("a@b.ie")) == 32


# Verify that the KeyMaterial class has exactly two subkey slots and that it wipes the master key after derivation, preventing further use of the keys.
def test_key_material_has_two_subkeys_slots_and_wipes() -> None:
    assert crypto.KeyMaterial.__slots__ == ("__pii", "__index", "__closed")
    master = bytearray(os.urandom(32))
    keys = crypto.KeyMaterial(master)
    assert master == bytearray(32)                       # master wiped after derivation
    with pytest.raises(AttributeError):
        keys.extra = 1                                   # type: ignore[attr-defined]
    assert not any(k.startswith("_") for k in getattr(keys, "__dict__", {}))
    keys.close()
    with pytest.raises(crypto.CryptoError):
        keys.encrypt_field("u", "f", "x")                # unusable once zeroed
    with pytest.raises(crypto.CryptoError):
        crypto.KeyMaterial(bytearray(16))                # wrong size refused


# ======= C2 via the CLI ==========================
def test_init_db_admin_is_encrypted_and_hashed(client: TestClient, admin: str, settings: config.Settings) -> None:
    with raw_db(settings) as conn:
        row = conn.execute("SELECT * FROM users").fetchone()
    assert row["role"] == "admin" and row["password_hash"].startswith("$argon2id$")
    blob = b"".join(v if isinstance(v, bytes) else str(v).encode() for v in tuple(row))
    assert admin.encode() not in blob and ADMIN_PASSWORD.encode() not in blob and b"Ops Admin" not in blob
    login(client, admin, ADMIN_PASSWORD)


# === C6: secrets outside source ==========================================
def test_app_refuses_to_start_without_secrets(settings: config.Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("STOCKDROP_MASTER_KEY")
    with pytest.raises(config.ConfigError):
        with TestClient(create_app(settings)):
            pass

# Verify that malformed secrets are rejected and that the error message does not echo the secret value, to prevent accidental disclosure of sensitive information in logs or error messages.
@pytest.mark.parametrize("value", ["", "not base64!!", base64.b64encode(b"short").decode(),
                                   base64.b64encode(os.urandom(33)).decode()])
def test_malformed_secret_is_rejected_without_echoing_it(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("STOCKDROP_SESSION_SECRET", value)
    with pytest.raises(config.ConfigError) as info:
        config.load_session_secret()
    assert "STOCKDROP_SESSION_SECRET" in str(info.value)
    if value:
        assert value not in str(info.value)

# Verify that no secret literals are present in the source code, and that the .env file is ignored by git, to prevent accidental commits of sensitive information.
def test_no_secret_literal_in_source_and_env_is_ignored() -> None:
    pattern = re.compile(r"STOCKDROP_(MASTER_KEY|SESSION_SECRET)\s*=\s*['\"][A-Za-z0-9+/=]{8,}")
    for py in (SRC / "stockdrop").rglob("*.py"):
        assert not pattern.search(py.read_text()), py
    assert ".env" in (SRC / ".gitignore").read_text().split()
    example = (SRC / ".env.example").read_text()
    assert re.search(r"STOCKDROP_MASTER_KEY=\s*$", example, re.M)
