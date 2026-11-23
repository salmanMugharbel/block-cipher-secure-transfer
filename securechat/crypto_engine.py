"""
Cryptographic core of the system.

* AES-256-GCM record protection (the block cipher + authenticated mode)
* Deterministic, never-repeating nonces: 4-byte direction prefix || 64-bit counter
* X25519 ephemeral key agreement + HKDF-SHA256 key derivation
* Ed25519 long-term server identity key (load / create / pin)

All primitives come from the audited `cryptography` package (OpenSSL backend).
Nothing in here is "home-made crypto" - see aes_explained.py for the
educational from-scratch version that is NOT used for real traffic.
"""
from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL_LABEL = b"SecureTransfer-v1"
KEY_SIZE = 32            # 256-bit AES key
NONCE_SIZE = 12          # 96-bit GCM nonce (the recommended size)
TAG_SIZE = 16            # 128-bit authentication tag
NONCE_PREFIX_C2S = b"C2S\x00"   # client -> server direction
NONCE_PREFIX_S2C = b"S2C\x00"   # server -> client direction
MAX_SEQ = 2**64 - 1

# Record header = 1 byte record type + 8 byte sequence number.
# It is sent in clear but authenticated as GCM "associated data" (AAD).
HEADER = struct.Struct(">BQ")


class CryptoError(Exception):
    """Base class for cryptographic failures."""


class IntegrityError(CryptoError):
    """AES-GCM authentication tag did not verify (data was modified)."""


class ReplayError(CryptoError):
    """A record arrived with an unexpected sequence number."""


class HandshakeError(CryptoError):
    """Key exchange / server authentication failed."""


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def fingerprint(public_raw: bytes) -> str:
    """Human-readable SHA-256 fingerprint of a public key."""
    h = hashlib.sha256(public_raw).hexdigest()
    return " ".join(h[i:i + 4] for i in range(0, 32, 4))  # first 128 bits


def key_check_value(key: bytes) -> str:
    """A short value that proves two parties hold the same key WITHOUT
    revealing it (one-way hash). Used only for display."""
    return hashlib.sha256(b"KCV" + key).hexdigest()[:12]


# --------------------------------------------------------------------------
# Long-term server identity (Ed25519)
# --------------------------------------------------------------------------
def load_or_create_identity(key_dir: Path) -> Ed25519PrivateKey:
    """Load the server's Ed25519 identity key, generating it on first run.

    The private key is stored as PKCS#8 PEM. If the environment variable
    SERVER_KEY_PASSPHRASE is set, the file is encrypted with it
    (BestAvailableEncryption). The public key is written as hex to
    `server_identity.pub` - this is the file you hand to clients out-of-band.
    """
    key_dir = Path(key_dir)
    priv_path = key_dir / "server_identity.pem"
    pub_path = key_dir / "server_identity.pub"
    passphrase = os.environ.get("SERVER_KEY_PASSPHRASE")
    password = passphrase.encode() if passphrase else None

    if priv_path.exists():
        key = serialization.load_pem_private_key(priv_path.read_bytes(), password=password)
        if not isinstance(key, Ed25519PrivateKey):
            raise CryptoError(f"{priv_path} is not an Ed25519 private key")
    else:
        key_dir.mkdir(parents=True, exist_ok=True)
        key = Ed25519PrivateKey.generate()          # uses the OS CSPRNG
        encryption = (serialization.BestAvailableEncryption(password)
                      if password else serialization.NoEncryption())
        pem = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.PKCS8, encryption)
        priv_path.write_bytes(pem)
        try:
            os.chmod(priv_path, 0o600)              # owner read/write only (POSIX)
        except OSError:
            pass

    pub_raw = key.public_key().public_bytes_raw()
    pub_path.write_text(pub_raw.hex() + "\n", encoding="ascii")
    return key


def load_pinned_server_key(path: Path) -> Ed25519PublicKey:
    """Load the server public key the client trusts (key pinning)."""
    try:
        raw = bytes.fromhex(Path(path).read_text(encoding="ascii").strip())
        return Ed25519PublicKey.from_public_bytes(raw)
    except FileNotFoundError:
        raise HandshakeError(
            f"Pinned server key not found: {path}. Start the server once so it "
            f"generates keys/server_identity.pub, then give that file to the client."
        ) from None
    except ValueError as exc:
        raise HandshakeError(f"Invalid server public key file {path}: {exc}") from None


# --------------------------------------------------------------------------
# Session key derivation
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class SessionKeys:
    c2s_key: bytes        # AES-256 key for client -> server records
    s2c_key: bytes        # AES-256 key for server -> client records
    session_id: bytes     # 8 bytes, for display / logging
    transcript_hash: bytes


def derive_session_keys(shared_secret: bytes, client_random: bytes,
                        server_random: bytes, transcript_hash: bytes) -> SessionKeys:
    """HKDF-SHA256(shared ECDH secret) -> two independent AES-256 keys.

    salt = client_random || server_random  (fresh per session)
    info = protocol label || transcript hash (binds keys to this handshake)
    """
    if shared_secret == bytes(len(shared_secret)):
        raise HandshakeError("X25519 produced an all-zero shared secret (invalid peer key)")
    okm = HKDF(
        algorithm=hashes.SHA256(),
        length=2 * KEY_SIZE,
        salt=client_random + server_random,
        info=PROTOCOL_LABEL + b" key expansion" + transcript_hash,
    ).derive(shared_secret)
    return SessionKeys(okm[:KEY_SIZE], okm[KEY_SIZE:], transcript_hash[:8], transcript_hash)


# --------------------------------------------------------------------------
# AES-256-GCM record layer
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class SealedRecord:
    rtype: int
    seq: int
    nonce: bytes
    header: bytes
    ciphertext: bytes
    tag: bytes

    @property
    def wire(self) -> bytes:
        """Exactly the bytes that go on the network (inside the length frame)."""
        return self.header + self.ciphertext + self.tag


@dataclass(frozen=True)
class OpenedRecord:
    rtype: int
    seq: int
    nonce: bytes
    header: bytes
    ciphertext: bytes
    tag: bytes
    plaintext: bytes
    frame_size: int


class RecordCipher:
    """One direction of the encrypted channel.

    Each direction has its own key AND its own nonce prefix, and the 64-bit
    counter only ever increases, so a (key, nonce) pair is never reused -
    the single most important rule for GCM security.
    """

    def __init__(self, key: bytes, nonce_prefix: bytes):
        if len(key) != KEY_SIZE:
            raise ValueError("AES-256 key must be 32 bytes")
        if len(nonce_prefix) != 4:
            raise ValueError("nonce prefix must be 4 bytes")
        self._aead = AESGCM(key)
        self._prefix = nonce_prefix
        self._seq = 0

    @property
    def next_seq(self) -> int:
        return self._seq

    def _nonce(self, seq: int) -> bytes:
        return self._prefix + struct.pack(">Q", seq)   # 4 + 8 = 12 bytes

    def seal(self, rtype: int, plaintext: bytes) -> SealedRecord:
        """Encrypt + authenticate one record."""
        if self._seq > MAX_SEQ:
            raise CryptoError("sequence number space exhausted - re-key required")
        seq = self._seq
        header = HEADER.pack(rtype, seq)
        nonce = self._nonce(seq)
        out = self._aead.encrypt(nonce, plaintext, header)   # ciphertext || tag
        self._seq += 1
        return SealedRecord(rtype, seq, nonce, header, out[:-TAG_SIZE], out[-TAG_SIZE:])

    def open(self, frame: bytes) -> OpenedRecord:
        """Verify + decrypt one record. Raises before releasing any plaintext
        if the record was modified, replayed or reordered."""
        if len(frame) < HEADER.size + TAG_SIZE:
            raise IntegrityError("record too short to contain header and tag")
        header = frame[:HEADER.size]
        rtype, seq = HEADER.unpack(header)
        if seq != self._seq:
            raise ReplayError(
                f"unexpected sequence number {seq} (expected {self._seq}) - "
                f"replayed, reordered or dropped record")
        nonce = self._nonce(seq)
        body = frame[HEADER.size:]
        try:
            plaintext = self._aead.decrypt(nonce, body, header)
        except InvalidTag:
            raise IntegrityError(
                "authentication tag mismatch - ciphertext, tag or header was modified") from None
        self._seq += 1
        return OpenedRecord(rtype, seq, nonce, header, body[:-TAG_SIZE],
                            body[-TAG_SIZE:], plaintext, len(frame))
