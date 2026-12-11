"""
Cryptographic core of the system.

* AEAD record protection with a negotiated cipher suite (v3):
    suite 1 = AES-256-GCM        (block cipher in an authenticated mode, default)
    suite 2 = ChaCha20-Poly1305  (stream cipher + MAC, fast without AES-NI)
* Deterministic, never-repeating nonces: 4-byte direction prefix || 64-bit counter
* Automatic re-keying (v3): after a byte / record / time limit the sender
  derives the next key with HKDF and resets the counter (key update)
* X25519 ephemeral key agreement + HKDF-SHA256 key derivation
* Ed25519 long-term identity keys for the server AND (v3) every client

All primitives come from the audited `cryptography` package (OpenSSL backend).
Nothing in here is "home-made crypto" - see aes_explained.py for the
educational from-scratch version that is NOT used for real traffic.
"""
from __future__ import annotations

import hashlib
import os
import struct
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL_LABEL = b"SecureTransfer-v3"
KEY_SIZE = 32            # 256-bit AES key
NONCE_SIZE = 12          # 96-bit GCM nonce (the recommended size)
TAG_SIZE = 16            # 128-bit authentication tag
NONCE_PREFIX_C2S = b"C2S\x00"   # client -> server direction
NONCE_PREFIX_S2C = b"S2C\x00"   # server -> client direction
MAX_SEQ = 2**64 - 1

# Record header = 1 byte record type + 8 byte sequence number.
# It is sent in clear but authenticated as GCM "associated data" (AAD).
HEADER = struct.Struct(">BQ")

# Length hiding (v2): before encryption every plaintext becomes
#   4-byte true length || plaintext || zero bytes up to a multiple of PAD_BLOCK
# so an observer only learns which 256-byte size bucket a message falls in.
PAD_BLOCK = 256
_LEN = struct.Struct(">I")

MIN_PASSPHRASE = 8

# --------------------------------------------------------------------------
# Cipher suites (improvement P4). Both are AEAD with a 256-bit key, a 96-bit
# nonce and a 128-bit tag, so the record format is identical for both.
# --------------------------------------------------------------------------
SUITE_AES_GCM = 1
SUITE_CHACHA20 = 2
SUITES: dict[int, tuple[str, type]] = {
    SUITE_AES_GCM: ("AES-256-GCM", AESGCM),
    SUITE_CHACHA20: ("ChaCha20-Poly1305", ChaCha20Poly1305),
}
SUITE_BY_NAME = {name.lower(): sid for sid, (name, _) in SUITES.items()}
DEFAULT_SUITES = (SUITE_AES_GCM, SUITE_CHACHA20)       # preference order


def suite_name(suite: int) -> str:
    return SUITES[suite][0] if suite in SUITES else f"unknown suite {suite}"


def parse_suites(text: str) -> tuple[int, ...]:
    """'aes-256-gcm,chacha20-poly1305' -> (1, 2). Short names 'aes'/'chacha' work too."""
    out = []
    for part in text.split(","):
        key = part.strip().lower()
        if not key:
            continue
        sid = SUITE_BY_NAME.get(key) or {"aes": SUITE_AES_GCM, "gcm": SUITE_AES_GCM,
                                         "chacha": SUITE_CHACHA20, "chacha20": SUITE_CHACHA20}.get(key)
        if sid is None:
            raise ValueError(f"unknown cipher suite {part!r} (use aes-256-gcm or chacha20-poly1305)")
        if sid not in out:
            out.append(sid)
    if not out:
        raise ValueError("no cipher suite given")
    return tuple(out)


# --------------------------------------------------------------------------
# Re-keying limits (improvement S2)
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class RekeyPolicy:
    """When the SENDER switches to the next key. Real defaults follow the
    proposal: 1 GiB, 1 million records or 1 hour, whichever comes first."""
    max_bytes: int = 1 << 30
    max_records: int = 1_000_000
    max_seconds: float = 3600.0


def next_traffic_key(key: bytes, epoch: int) -> bytes:
    """K_{i+1} = HKDF-SHA256(K_i, info = label | "key update" | i+1).

    One-way: knowing K_{i+1} does not reveal K_i, so the old key is useless
    once it is dropped (a later key leak exposes only its own window)."""
    return HKDF(algorithm=hashes.SHA256(), length=KEY_SIZE, salt=None,
                info=PROTOCOL_LABEL + b" key update" + struct.pack(">I", epoch + 1)).derive(key)
_ENCRYPTED_PEM = b"-----BEGIN ENCRYPTED PRIVATE KEY-----"


def pad(plaintext: bytes) -> bytes:
    body = _LEN.pack(len(plaintext)) + plaintext
    total = -(-len(body) // PAD_BLOCK) * PAD_BLOCK
    return body + bytes(total - len(body))


def unpad(padded: bytes) -> bytes:
    if len(padded) < _LEN.size or len(padded) % PAD_BLOCK:
        raise IntegrityError("malformed padding")
    (n,) = _LEN.unpack_from(padded)
    if n > len(padded) - _LEN.size or any(padded[_LEN.size + n:]):
        raise IntegrityError("malformed padding")
    return padded[_LEN.size:_LEN.size + n]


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
def _write_private_key(path: Path, key: Ed25519PrivateKey, password: bytes | None) -> None:
    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(password) if password
        else serialization.NoEncryption())
    pem = key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8, encryption)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(pem)
    try:
        os.chmod(tmp, 0o600)                        # owner read/write only (POSIX)
    except OSError:
        pass
    os.replace(tmp, path)                           # atomic: never a half-written key


def key_file_is_encrypted(key_dir: Path, name: str = "server_identity") -> bool | None:
    """True/False for an existing key file, None when no key exists yet."""
    priv_path = Path(key_dir) / f"{name}.pem"
    if not priv_path.exists():
        return None
    return priv_path.read_bytes().lstrip().startswith(_ENCRYPTED_PEM)


def load_or_create_identity(key_dir: Path, passphrase: str | None = None,
                            allow_plaintext: bool = False,
                            name: str = "server_identity") -> Ed25519PrivateKey:
    """Load an Ed25519 identity key, generating it on first run.

    `name` selects the files: server_identity.pem/.pub for the server,
    client_identity.pem/.pub for a client (v3 mutual authentication).

    Since v2 the private key is ENCRYPTED AT REST by default (PKCS#8 PEM with
    password-based encryption, `BestAvailableEncryption`):

    * new key + passphrase            -> generated and stored encrypted
    * existing unencrypted key + pass -> migrated: re-written encrypted in place
    * existing encrypted key          -> needs the right passphrase
    * no passphrase                   -> refused, unless allow_plaintext=True
                                         (development / demo / tests only)

    The public key is written as hex to `server_identity.pub` - the file you
    hand to clients out-of-band.
    """
    key_dir = Path(key_dir)
    priv_path = key_dir / f"{name}.pem"
    pub_path = key_dir / f"{name}.pub"
    password = passphrase.encode() if passphrase else None
    if password is not None and len(passphrase or "") < MIN_PASSPHRASE:
        raise CryptoError(f"passphrase must be at least {MIN_PASSPHRASE} characters")

    encrypted = key_file_is_encrypted(key_dir, name)
    if encrypted is None:                                   # first run
        if password is None and not allow_plaintext:
            raise CryptoError("a passphrase is required to protect the new server key "
                              "(or use --insecure-dev for a throw-away development key)")
        key_dir.mkdir(parents=True, exist_ok=True)
        key = Ed25519PrivateKey.generate()                  # uses the OS CSPRNG
        _write_private_key(priv_path, key, password)
    elif encrypted:
        if password is None:
            raise CryptoError("the server key is encrypted - provide its passphrase "
                              "(SERVER_KEY_PASSPHRASE or the prompt)")
        try:
            loaded = serialization.load_pem_private_key(priv_path.read_bytes(), password=password)
        except ValueError:
            raise CryptoError("wrong passphrase for the server key") from None
        if not isinstance(loaded, Ed25519PrivateKey):
            raise CryptoError(f"{priv_path} is not an Ed25519 private key")
        key = loaded
    else:                                                   # existing plaintext key
        loaded = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise CryptoError(f"{priv_path} is not an Ed25519 private key")
        key = loaded
        if password is not None:
            _write_private_key(priv_path, key, password)    # migrate to encrypted
        elif not allow_plaintext:
            raise CryptoError("the server key is stored UNENCRYPTED - provide a passphrase "
                              "to encrypt it, or use --insecure-dev")

    pub_raw = key.public_key().public_bytes_raw()
    pub_path.write_text(pub_raw.hex() + "\n", encoding="ascii")
    return key


def read_public_key_file(path: Path) -> bytes:
    """Raw 32-byte Ed25519 public key from a .pub file (hex)."""
    raw = bytes.fromhex(Path(path).read_text(encoding="ascii").strip())
    Ed25519PublicKey.from_public_bytes(raw)                 # validates the length/encoding
    return raw


# --------------------------------------------------------------------------
# Authorized clients (improvement S1)
# --------------------------------------------------------------------------
AUTHORIZED_FILE = "authorized_clients.txt"


def load_authorized_clients(key_dir: Path) -> dict[bytes, str]:
    """keys/authorized_clients.txt: one '<public key hex> <name>' per line."""
    path = Path(key_dir) / AUTHORIZED_FILE
    out: dict[bytes, str] = {}
    if not path.exists():
        return out
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        hex_key, _, name = line.partition(" ")
        try:
            raw = bytes.fromhex(hex_key)
            Ed25519PublicKey.from_public_bytes(raw)
        except ValueError:
            raise CryptoError(f"{path}:{n}: invalid client public key") from None
        out[raw] = name.strip() or fingerprint(raw)[:9]
    return out


def authorize_client(key_dir: Path, public_raw: bytes, name: str) -> bool:
    """Add a client key to the authorized list. False if it was already there."""
    Ed25519PublicKey.from_public_bytes(public_raw)
    if public_raw in load_authorized_clients(key_dir):
        return False
    name = "".join(ch for ch in name if ch.isalnum() or ch in "-_.") or "client"
    path = Path(key_dir) / AUTHORIZED_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    new = not path.exists()
    with open(path, "a", encoding="utf-8") as fh:
        if new:
            fh.write("# Clients allowed to connect: <Ed25519 public key hex> <name>\n")
        fh.write(f"{public_raw.hex()} {name}\n")
    return True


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
    plaintext_len: int = 0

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
    the single most important rule for GCM (and ChaCha20-Poly1305) security.

    v3: the cipher suite is negotiated, and the key is replaced by
    `rekey()` (HKDF of the old key) when the sender's RekeyPolicy says so.
    The counter restarts at 0 under the new key, which is safe because the
    key is different.
    """

    def __init__(self, key: bytes, nonce_prefix: bytes, suite: int = SUITE_AES_GCM,
                 policy: RekeyPolicy | None = None):
        if len(key) != KEY_SIZE:
            raise ValueError("AES-256 key must be 32 bytes")
        if len(nonce_prefix) != 4:
            raise ValueError("nonce prefix must be 4 bytes")
        if suite not in SUITES:
            raise ValueError(f"unsupported cipher suite {suite}")
        self.suite = suite
        self._cls = SUITES[suite][1]
        self._key = key
        self._aead = self._cls(key)
        self._prefix = nonce_prefix
        self._seq = 0
        self.policy = policy or RekeyPolicy()
        self.epoch = 0                    # how many key updates so far
        self.bytes_in_epoch = 0
        self._epoch_start = time.monotonic()

    @property
    def next_seq(self) -> int:
        return self._seq

    @property
    def key_check(self) -> str:
        return key_check_value(self._key)

    def needs_rekey(self) -> bool:
        p = self.policy
        return (self.bytes_in_epoch >= p.max_bytes or self._seq >= p.max_records
                or time.monotonic() - self._epoch_start >= p.max_seconds)

    def rekey(self) -> None:
        """Switch to the next traffic key; the old one is dropped."""
        self._key = next_traffic_key(self._key, self.epoch)
        self._aead = self._cls(self._key)
        self.epoch += 1
        self._seq = 0
        self.bytes_in_epoch = 0
        self._epoch_start = time.monotonic()

    def _nonce(self, seq: int) -> bytes:
        return self._prefix + struct.pack(">Q", seq)   # 4 + 8 = 12 bytes

    def seal(self, rtype: int, plaintext: bytes) -> SealedRecord:
        """Encrypt + authenticate one record."""
        if self._seq > MAX_SEQ:
            raise CryptoError("sequence number space exhausted - re-key required")
        seq = self._seq
        header = HEADER.pack(rtype, seq)
        nonce = self._nonce(seq)
        out = self._aead.encrypt(nonce, pad(plaintext), header)   # ciphertext || tag
        self._seq += 1
        self.bytes_in_epoch += len(plaintext)
        return SealedRecord(rtype, seq, nonce, header, out[:-TAG_SIZE], out[-TAG_SIZE:],
                            len(plaintext))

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
            plaintext = unpad(self._aead.decrypt(nonce, body, header))
        except InvalidTag:
            raise IntegrityError(
                "authentication tag mismatch - ciphertext, tag or header was modified") from None
        self._seq += 1
        self.bytes_in_epoch += len(plaintext)
        return OpenedRecord(rtype, seq, nonce, header, body[:-TAG_SIZE],
                            body[-TAG_SIZE:], plaintext, len(frame))
