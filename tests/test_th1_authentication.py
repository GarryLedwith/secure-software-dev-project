"""TH1 - Spoofing: account takeover by password guessing or session forgery.

Controls under test: C2 (Argon2id + password policy), C3 (progressive
throttling, dummy verify, no lock-out), C4 (server-side sessions, expiry,
rotation, cookie flags, CSRF clause).
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import os
import statistics
import time
import types

import pytest
from fastapi.testclient import TestClient

from stockdrop import config, security
from stockdrop.app import create_app

from conftest import PASSWORD, csrf, login, logout, raw_db, register, upload_ok


# === C2: password policy and hashing =======================================================
@pytest.mark.parametrize("bad", ["short", "aaaaaaaaaaaaaaaa", "garryledwith2026", "x" * 129])
def test_weak_passwords_rejected_by_policy(bad: str) -> None:
    with pytest.raises(security.PasswordPolicyError):
        security.check_password_policy(bad, "garryledwith@example.ie")
    security.check_password_policy(PASSWORD, "a@b.ie")

# C2: equality rule is checked before containment rule, so a short local part does not bypass the equality check.
def test_password_equal_to_email_rejected_even_with_short_local_part() -> None:
    # Local part "ab" is too short for the containment rule; the equality rule must catch it.
    with pytest.raises(security.PasswordPolicyError):
        security.check_password_policy("AB@example.com", "ab@example.com")

# C2: equality rule is checked before containment rule, so a short local part does not bypass the equality check.
def test_register_rejects_short_password(client: TestClient) -> None:
    r = client.post("/register", data={"email": "a@example.ie", "display_name": "A", "phone": "0000000",
                                       "password": "short"})
    assert r.status_code == 422 and "at least 12" in r.text

# C2: Argon2id parameters must match the control
def test_argon2id_parameters_match_control_c2() -> None:
    h = security.hash_password(bytearray(PASSWORD.encode()))
    # $argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>
    assert h.startswith("$argon2id$v=19$m=65536,t=3,p=2$")
    salt_b64, hash_b64 = h.split("$")[4:6]
    assert len(base64.b64decode(salt_b64 + "==")) == 16
    assert len(base64.b64decode(hash_b64 + "==")) == 32

# C2: password hashing must wipe the input buffer and verify must succeed for correct password and fail for wrong password
def test_hash_wipes_buffer_and_verifies() -> None:
    buf = bytearray(PASSWORD.encode())
    h = security.hash_password(buf)
    assert buf == bytearray(len(PASSWORD))
    ok, _ = security.verify_password(h, bytearray(PASSWORD.encode()))
    assert ok
    ok, _ = security.verify_password(h, bytearray(b"wrong password here"))
    assert not ok

# C2: stored password hash must be Argon2id and not contain the plaintext password
def test_stored_hash_is_argon2id_only(client: TestClient, settings: config.Settings) -> None:
    register(client, "hash@example.ie")
    with raw_db(settings) as conn:
        row = conn.execute("SELECT password_hash FROM users").fetchone()
    assert row["password_hash"].startswith("$argon2id$")
    assert PASSWORD not in row["password_hash"]


# === C3: throttling =========================================================
def test_delay_schedule_doubles_to_cap_and_resets() -> None:
    now = 1000.0
    assert security.required_delay(4, now, now) == 0
    expected = {5: 0.5, 6: 1, 7: 2, 8: 4, 9: 8, 10: 16, 11: 30, 20: 30}
    for failures, delay in expected.items():
        assert security.required_delay(failures, now, now) == pytest.approx(delay)
    assert security.required_delay(20, now - 16 * 60, now) == 0  # 15 min reset

# C3: six failed logins in a row triggers throttling, but the account is never locked out
def test_six_bad_logins_throttle_without_locking_out(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    register(client, "brute@example.ie")
    clock = {"now": time.time()}
    monkeypatch.setattr(security, "time", types.SimpleNamespace(time=lambda: clock["now"]))

    for _ in range(5):
        r = client.post("/login", data={"email": "brute@example.ie", "password": "wrong password x"})
        assert r.status_code == 401
    sixth = client.post("/login", data={"email": "brute@example.ie", "password": "wrong password x"})
    assert sixth.status_code == 429 and "Too many attempts" in sixth.text

    # Even the correct password is delayed while the window is open ...
    assert client.post("/login", data={"email": "brute@example.ie", "password": PASSWORD}).status_code == 429
    # ... but the account is never locked: once the delay has elapsed the owner gets in.
    clock["now"] += 31
    r = client.post("/login", data={"email": "brute@example.ie", "password": PASSWORD}, follow_redirects=False)
    assert r.status_code == 303

# C3: unknown email addresses are verified with a dummy hash to avoid timing attacks
def test_unknown_email_runs_dummy_verify(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    real = security._hasher

    class Spy:
        def verify(self, h: str, pw: bytes) -> bool:
            calls.append(h)
            return real.verify(h, pw)

        def check_needs_rehash(self, h: str) -> bool:
            return real.check_needs_rehash(h)

    monkeypatch.setattr(security, "_hasher", Spy())
    ok, rehash = security.verify_password(None, bytearray(b"whatever-password-1"))
    assert (ok, rehash) == (False, False)
    assert calls == [security._DUMMY_HASH]


def test_unknown_and_known_email_take_similar_time(client: TestClient) -> None:
    register(client, "timing@example.ie")

    def median_ms(email: str) -> float:
        samples = []
        for _ in range(3):
            t0 = time.perf_counter()
            client.post("/login", data={"email": email, "password": "not the password 1"})
            samples.append((time.perf_counter() - t0) * 1000)
        return statistics.median(samples)

    known, unknown = median_ms("timing@example.ie"), median_ms("nobody@example.ie")
    # Argon2 dominates both paths; without the dummy verify "unknown" would be ~10x faster.
    assert unknown >= 0.5 * known, (known, unknown)


# =================== C4: sessions =======================================================
def test_unauthenticated_request_redirects_to_login(client: TestClient) -> None:
    r = client.get("/files", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"

# C4: session cookie flags must be set correctly
def test_cookie_flags(client: TestClient, settings: config.Settings) -> None:
    register(client, "flags@example.ie")
    r = client.post("/login", data={"email": "flags@example.ie", "password": PASSWORD}, follow_redirects=False)
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/" in cookie
    assert f"max-age={settings.session_absolute_seconds}" in cookie
    assert "secure" not in cookie  # only because STOCKDROP_INSECURE_DEV_COOKIES=1 in tests

# C4: secure flag must be set if STOCKDROP_INSECURE_DEV_COOKIES is not set
def test_secure_flag_set_by_default(settings: config.Settings) -> None:
    strict = dataclasses.replace(settings, secure_cookies=True)
    with TestClient(create_app(strict)) as c:
        register(c, "secure@example.ie")
        r = c.post("/login", data={"email": "secure@example.ie", "password": PASSWORD}, follow_redirects=False)
        assert "secure" in r.headers["set-cookie"].lower()

# C4: only the hash of the session token is stored in the database, not the token itself
def test_only_token_hash_is_stored(client: TestClient, settings: config.Settings) -> None:
    register(client, "hashonly@example.ie")
    cookie = login(client, "hashonly@example.ie")
    token = base64.urlsafe_b64decode(cookie + "=" * (-len(cookie) % 4))
    with raw_db(settings) as conn:
        stored = conn.execute("SELECT token_hash FROM sessions").fetchone()["token_hash"]
    assert stored == hashlib.sha256(token).digest()
    assert stored != token

# C4: forged or tampered cookies must be rejected
@pytest.mark.parametrize("forged", [
    base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("="),   # random, well-formed
    "../../etc/passwd",                                                # malformed
    "",                                                                # empty
    "A" * 65,                                                          # too long
])
def test_forged_cookie_is_rejected(client: TestClient, forged: str) -> None:
    client.cookies.set(security.COOKIE_NAME, forged)
    r = client.get("/files", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_tampered_cookie_is_rejected(client: TestClient) -> None:
    register(client, "tamper@example.ie")
    cookie = login(client, "tamper@example.ie")
    flipped = ("A" if cookie[0] != "A" else "B") + cookie[1:]
    client.cookies.set(security.COOKIE_NAME, flipped)
    assert client.get("/files", follow_redirects=False).status_code == 303


def test_idle_and_absolute_expiry(client: TestClient, settings: config.Settings,
                                  monkeypatch: pytest.MonkeyPatch) -> None:
    register(client, "expire@example.ie")
    clock = {"now": time.time()}
    monkeypatch.setattr(security, "time", types.SimpleNamespace(time=lambda: clock["now"]))

    login(client, "expire@example.ie")
    clock["now"] += settings.session_idle_seconds - 5
    assert client.get("/files").status_code == 200           # still inside idle window, slides
    clock["now"] += settings.session_idle_seconds + 1
    assert client.get("/files", follow_redirects=False).status_code == 303  # idle expiry

    login(client, "expire@example.ie")
    step = settings.session_idle_seconds - 60
    while clock["now"] - time.time() < settings.session_absolute_seconds - step:
        clock["now"] += step
        assert client.get("/files").status_code == 200       # kept alive by activity
    clock["now"] += step * 2
    assert client.get("/files", follow_redirects=False).status_code == 303  # absolute expiry


def test_login_rotates_token_and_logout_invalidates(client: TestClient) -> None:
    register(client, "rotate@example.ie")
    first = login(client, "rotate@example.ie")
    second = login(client, "rotate@example.ie")
    assert first != second
    client.cookies.set(security.COOKIE_NAME, first)
    assert client.get("/files", follow_redirects=False).status_code == 303  # old token dead

    client.cookies.set(security.COOKIE_NAME, second)
    assert client.get("/files").status_code == 200
    logout(client)
    client.cookies.set(security.COOKIE_NAME, second)
    assert client.get("/files", follow_redirects=False).status_code == 303


def test_csrf_token_required_on_state_changing_forms(client: TestClient) -> None:
    register(client, "csrf@example.ie")
    login(client, "csrf@example.ie")
    file_id = upload_ok(client)
    bad = {"csrf_token": "nope"}
    assert client.post("/upload", data=bad, files={"file": ("a.csv", b"a,b\n", "text/csv")}).status_code == 403
    assert client.post(f"/files/{file_id}/delete", data=bad).status_code == 403
    assert client.post("/logout", data=bad).status_code == 403
    assert client.get(f"/files/{file_id}").status_code == 200  # nothing happened
    # Token is per-session: a second login gets a different one.
    token_a = csrf(client)
    login(client, "csrf@example.ie")
    assert csrf(client) != token_a
