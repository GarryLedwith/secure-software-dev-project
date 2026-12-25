"""Cryptographic primitives for StockDrop.

Controls implemented here based on the Threat Model:
  C7   PII encryption at rest (mitigates TH4) - AES-256-GCM, fresh 96-bit nonce
       per field, AAD binds each ciphertext to (user_id, field).  Blind index =
       HMAC-SHA256 of the normalised email, keyed with its own sub-key.
  S4   Key handling in memory  - sub-keys derived with HKDF into bytearrays held in
       a __slots__ class with name-mangled attributes; wiped on close().
  S2   Random values come from ``os.urandom`` (nonces) and ``secrets`` (tokens).

OWASP Top 10:2025: A04 Cryptographic Failures.
"""

from __future__ import annotations

import gc # collect dropped copies of key material after wiping (S4)
import hashlib # SHA-256 for the HMAC blind index (C7)
import hmac # HMAC-SHA256 for the email blind index (C7)
import os # os.urandom for GCM nonces (S2)
import secrets # secrets.token_bytes for session and CSRF tokens (S2)
from typing import Final 

# Cryptography library for AES-GCM and HKDF
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Sizes of keys, nonces and tags in bytes (C7).  
# The sub-keys are derived from the master key with HKDF-SHA256 (C7).  
# The nonce is generated fresh per field with os.urandom(12) (S2).  
# The tag is produced by AES-GCM and checked on decryption.  
# The sub-keys are held in memory only, never written to disk or the database.
# https://csrc.nist.gov/pubs/sp/800/38/d/final
NONCE_BYTES: Final = 12   # 96-bit GCM nonce (used for AES-GCM)
TAG_BYTES: Final = 16     # 128-bit GCM tag
SUBKEY_BYTES: Final = 32  # 256-bit sub-keys

# Raised when decryption or authentication fails, or the keys have been wiped.
# https://docs.python.org/3/tutorial/errors.html#user-defined-exceptions
class CryptoError(Exception):
    """Decryption or verification failed. Message never contains key material."""

# Wipe a mutable buffer in place (S4).
# https://docs.python.org/3/builtins/stdtypes.html#bytearray
def zero(buf: bytearray) -> None:
    """Overwrite a mutable buffer in place (S4, best-effort in CPython). No-op for empty buffers."""
    if buf:
        buf[:] = b"\x00" * len(buf)

# Derive one sub-key from the master key with HKDF-SHA256 (C7).
#   HKDF   - a key derivation function built on HMAC. It turns one secret into
#            several keys; knowing one derived key does not reveal another, or
#            the master key.
#   master - 32 random bytes from STOCKDROP_MASTER_KEY (C6). It is never used
#            to encrypt anything directly.
#   salt   - fixed and public here. It only separates StockDrop's keys from
#            any other use of the same master key.
#   info   - a different label per sub-key ("stockdrop-pii-enc", "stockdrop-email-index"). This is
#            what makes the two sub-keys independent of each other.
# The sub-keys exist only in memory and are never written to the database or
# to disk.
# https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions/#cryptography.hazmat.primitives.kdf.hkdf.HKDF
# https://datatracker.ietf.org/doc/html/rfc5869
def _hkdf(master: bytes, info: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=SUBKEY_BYTES,
        salt=b"stockdrop-v2",   # fixed, public salt: domain separation only
        info=info,
    ).derive(master)

# Holds the two sub-keys while the process runs (C7, S4).
# https://docs.python.org/3/reference/datamodel.html#slots
# https://docs.python.org/3/tutorial/classes.html#private-variables
class KeyMaterial:
    """Holds the derived sub-keys for the lifetime of the process.

    ``__slots__`` prevents new attributes being set (no attribute injection)
    and the double-underscore names are mangled so that casual reflection
    (``obj.pii``) does not reach them.  Mangling is not a security boundary
    on its own; it marks intent and keeps keys out of ``vars()`` dumps.
    """

    __slots__ = ("__pii", "__index", "__closed")

    # Derives both sub-keys, then wipes the caller's copy of the master key (S4).
    def __init__(self, master: bytearray) -> None:
        if len(master) != SUBKEY_BYTES:
            raise CryptoError("master key must be 32 bytes")
        master_bytes = bytes(master)
        try:
            self.__pii = bytearray(_hkdf(master_bytes, b"stockdrop-pii-enc"))        # C7
            self.__index = bytearray(_hkdf(master_bytes, b"stockdrop-email-index"))  # C7
        finally:
            zero(master)          # caller's copy
            del master_bytes      # immutable copy: drop the reference, then collect
            gc.collect()
        self.__closed = False

    # === lifecycle =====================================================
    # Zero both sub-keys at shutdown (S4, best-effort in CPython). After
    # close(), any attempt to use the keys raises CryptoError.
    # https://docs.python.org/3/library/gc.html#gc.collect
    def close(self) -> None:
        for buf in (self.__pii, self.__index):
            zero(buf)
        self.__closed = True
        gc.collect()

    def _check_open(self) -> None:
        if self.__closed:
            raise CryptoError("key material has been wiped")

    # ================= PII at rest (C7) ===============================================
    # Email, display name and phone are encrypted with the one PII
    # sub-key before they reach SQLite (DS1).

    # Additional authenticated data: "<user_id>:<field>". GCM checks it on
    # decryption, so a ciphertext copied to another user's row or another
    # column fails the tag check.
    @staticmethod
    def _aad(user_id: str, field: str) -> bytes:
        return f"{user_id}:{field}".encode("utf-8")

    # Encrypt one PII field (C7). AES-GCM is authenticated encryption: it hides
    # the value and also detects any change to it. A nonce is a value used only
    # once; a fresh random one per call means the same plaintext never gives
    # the same ciphertext. The stored value is nonce || ciphertext || tag.
    # https://cryptography.io/en/latest/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.AESGCM
    # https://docs.python.org/3/library/os.html#os.urandom
    # https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html#cipher-modes
    def encrypt_field(self, user_id: str, field: str, plaintext: str) -> bytes:
        """Return nonce || ciphertext || tag for one PII column."""
        self._check_open()
        nonce = os.urandom(NONCE_BYTES)  # S2: CSPRNG nonce, fresh per call
        aead = AESGCM(bytes(self.__pii))
        return nonce + aead.encrypt(nonce, plaintext.encode("utf-8"), self._aad(user_id, field))

    # Decrypt one PII field (C7). Splits the stored value into nonce and
    # ciphertext+tag, then decrypts with the same AAD. A wrong key, a changed
    # ciphertext or a different user/field raises CryptoError.
    # https://cryptography.io/en/latest/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.AESGCM.decrypt

    def decrypt_field(self, user_id: str, field: str, blob: bytes) -> str:
        self._check_open()
        if len(blob) < NONCE_BYTES + TAG_BYTES:
            raise CryptoError("ciphertext too short")
        nonce, body = blob[:NONCE_BYTES], blob[NONCE_BYTES:]
        aead = AESGCM(bytes(self.__pii))
        try:
            plain = bytearray(aead.decrypt(nonce, body, self._aad(user_id, field)))
        except InvalidTag as exc:
            raise CryptoError("ciphertext failed authentication") from exc
        try:
            # S4: the mutable copy is wiped; the returned str is immutable and lives
            # only as long as the page that needed it (best-effort in CPython).
            return plain.decode("utf-8")
        finally:
            zero(plain)

    # === blind index for login lookup (C7) =================================
    # The email column is encrypted with a random nonce, so it cannot be
    # searched. Login instead looks up HMAC-SHA256(index sub-key, normalised
    # email). HMAC is a keyed hash: without the key an attacker who reads the
    # database cannot test guessed emails against the index.

    # Trim and lowercase, so the same address always gives the same index.
    @staticmethod
    def normalise_email(email: str) -> str:
        return email.strip().lower()

    # Compute the blind index for an email address (C7).
    # https://docs.python.org/3/library/hmac.html#hmac.new
    # https://datatracker.ietf.org/doc/html/rfc2104
    def email_index(self, email: str) -> bytes:
        self._check_open()
        return hmac.new(bytes(self.__index), self.normalise_email(email).encode("utf-8"),
                        hashlib.sha256).digest()

# Random bytes for session and CSRF tokens (C4, S2).
# https://docs.python.org/3/library/secrets.html#secrets.token_bytes
def random_token(nbytes: int = 32) -> bytes:
    """CSPRNG token for sessions and CSRF (C4, S2). Never use ``random`` for this."""
    return secrets.token_bytes(nbytes)

# Plain SHA-256 helper. Nothing in the package calls it at present.
# https://docs.python.org/3/library/hashlib.html#hashlib.sha256
def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()
