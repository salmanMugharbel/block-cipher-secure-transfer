"""
Wire protocol: framing, authenticated handshake and the SecureChannel.

Frame on the wire:   [4-byte big-endian length][payload]

Handshake (unencrypted, but authenticated by the server signature):
  ClientHello  = "STv1" | client X25519 public (32) | client_random (32)   = 68 B
  ServerHello  = server X25519 public (32) | server_random (32) | Ed25519 sig (64) = 128 B
  transcript   = SHA-256(label | ClientHello | server pub | server_random | server identity pub)
  signature    = Ed25519_sign(identity_key, "…server handshake signature" | transcript)

Encrypted record payload:  header(type 1B, seq 8B) | AES-GCM ciphertext | 16B tag
"""
from __future__ import annotations

import hashlib
import os
import socket
import struct
import threading
from dataclasses import dataclass
from enum import IntEnum

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from .crypto_engine import (
    HEADER,
    NONCE_PREFIX_C2S,
    NONCE_PREFIX_S2C,
    PROTOCOL_LABEL,
    HandshakeError,
    OpenedRecord,
    RecordCipher,
    SealedRecord,
    SessionKeys,
    derive_session_keys,
    fingerprint,
    key_check_value,
)

MAGIC = b"STv2"          # v2 = length-padded records (v1 peers are refused)
LENGTH = struct.Struct(">I")
MAX_FRAME = 1024 * 1024          # hard cap per frame (DoS protection)
CHUNK_SIZE = 64 * 1024           # file chunk size (plaintext bytes per record)
SIG_CONTEXT = PROTOCOL_LABEL + b" server handshake signature"


class RecordType(IntEnum):
    TEXT = 1
    FILE_START = 2
    FILE_CHUNK = 3
    FILE_END = 4
    ACK = 5
    ERROR = 6
    BYE = 7


def record_name(rtype: int) -> str:
    try:
        return RecordType(rtype).name
    except ValueError:
        return f"UNKNOWN({rtype})"


class ProtocolError(Exception):
    """Malformed or unexpected protocol data."""


class ConnectionClosed(ProtocolError):
    """Peer closed the connection cleanly between frames."""


# --------------------------------------------------------------------------
# Framing
# --------------------------------------------------------------------------
def send_frame(sock: socket.socket, payload: bytes) -> None:
    if len(payload) > MAX_FRAME:
        raise ProtocolError("frame too large")
    sock.sendall(LENGTH.pack(len(payload)) + payload)


def _recv_exact(sock: socket.socket, n: int, at_boundary: bool) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            if at_boundary and not buf:
                raise ConnectionClosed("peer closed the connection")
            raise ProtocolError("connection closed in the middle of a frame")
        buf += chunk
    return bytes(buf)


def recv_frame(sock: socket.socket) -> bytes:
    (length,) = LENGTH.unpack(_recv_exact(sock, LENGTH.size, at_boundary=True))
    if length == 0 or length > MAX_FRAME:
        raise ProtocolError(f"invalid frame length {length}")
    return _recv_exact(sock, length, at_boundary=False)


# --------------------------------------------------------------------------
# Handshake
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class HandshakeInfo:
    client_eph_pub: bytes
    server_eph_pub: bytes
    client_random: bytes
    server_random: bytes
    signature: bytes
    transcript_hash: bytes
    server_fingerprint: str
    session_id: bytes
    c2s_kcv: str
    s2c_kcv: str


def _transcript_hash(client_hello: bytes, server_eph: bytes, server_random: bytes,
                     identity_pub: bytes) -> bytes:
    return hashlib.sha256(PROTOCOL_LABEL + client_hello + server_eph
                          + server_random + identity_pub).digest()


def _info(keys: SessionKeys, c_pub, s_pub, c_rand, s_rand, sig, identity_pub) -> HandshakeInfo:
    return HandshakeInfo(c_pub, s_pub, c_rand, s_rand, sig, keys.transcript_hash,
                         fingerprint(identity_pub), keys.session_id,
                         key_check_value(keys.c2s_key), key_check_value(keys.s2c_key))


def _exchange(priv: X25519PrivateKey, peer_raw: bytes) -> bytes:
    try:
        return priv.exchange(X25519PublicKey.from_public_bytes(peer_raw))
    except ValueError as exc:
        raise HandshakeError(f"invalid X25519 public key from peer: {exc}") from None


def client_handshake(sock: socket.socket, pinned: Ed25519PublicKey):
    """Run the client side. Returns (SessionKeys, HandshakeInfo)."""
    eph = X25519PrivateKey.generate()                 # fresh per session
    eph_pub = eph.public_key().public_bytes_raw()
    client_random = os.urandom(32)
    hello = MAGIC + eph_pub + client_random
    send_frame(sock, hello)

    resp = recv_frame(sock)
    if len(resp) != 128:
        raise HandshakeError("malformed ServerHello")
    s_eph, s_random, sig = resp[:32], resp[32:64], resp[64:]
    identity_pub = pinned.public_bytes_raw()
    th = _transcript_hash(hello, s_eph, s_random, identity_pub)
    try:
        pinned.verify(sig, SIG_CONTEXT + th)
    except InvalidSignature:
        raise HandshakeError(
            "server signature INVALID - the peer does not own the pinned server key "
            "(possible man-in-the-middle). Connection aborted.") from None

    keys = derive_session_keys(_exchange(eph, s_eph), client_random, s_random, th)
    return keys, _info(keys, eph_pub, s_eph, client_random, s_random, sig, identity_pub)


def server_handshake(sock: socket.socket, identity: Ed25519PrivateKey):
    """Run the server side. Returns (SessionKeys, HandshakeInfo)."""
    hello = recv_frame(sock)
    if len(hello) != 68 or not hello.startswith(MAGIC):
        raise HandshakeError("malformed ClientHello / unsupported protocol version")
    c_eph, client_random = hello[4:36], hello[36:68]

    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes_raw()
    server_random = os.urandom(32)
    identity_pub = identity.public_key().public_bytes_raw()
    th = _transcript_hash(hello, eph_pub, server_random, identity_pub)
    sig = identity.sign(SIG_CONTEXT + th)
    send_frame(sock, eph_pub + server_random + sig)

    keys = derive_session_keys(_exchange(eph, c_eph), client_random, server_random, th)
    return keys, _info(keys, c_eph, eph_pub, client_random, server_random, sig, identity_pub)


# --------------------------------------------------------------------------
# Encrypted channel
# --------------------------------------------------------------------------
class SecureChannel:
    """Bidirectional AES-256-GCM channel over a connected socket."""

    def __init__(self, sock: socket.socket, keys: SessionKeys, role: str):
        if role == "client":
            self._tx = RecordCipher(keys.c2s_key, NONCE_PREFIX_C2S)
            self._rx = RecordCipher(keys.s2c_key, NONCE_PREFIX_S2C)
        elif role == "server":
            self._tx = RecordCipher(keys.s2c_key, NONCE_PREFIX_S2C)
            self._rx = RecordCipher(keys.c2s_key, NONCE_PREFIX_C2S)
        else:
            raise ValueError("role must be 'client' or 'server'")
        self.sock = sock
        self.session_id = keys.session_id
        self._lock = threading.Lock()
        self.last_wire: bytes | None = None

    def seal(self, rtype: RecordType, plaintext: bytes) -> SealedRecord:
        with self._lock:
            return self._tx.seal(int(rtype), plaintext)

    def transmit(self, rec: SealedRecord, tamper: bool = False) -> bytes:
        """Send a sealed record. `tamper=True` flips one bit of the first
        ciphertext byte to simulate an attacker modifying data in transit."""
        wire = bytearray(rec.wire)
        if tamper:
            wire[HEADER.size] ^= 0x01
        send_frame(self.sock, bytes(wire))
        self.last_wire = bytes(wire)
        return self.last_wire

    def send(self, rtype: RecordType, plaintext: bytes, tamper: bool = False) -> SealedRecord:
        rec = self.seal(rtype, plaintext)
        self.transmit(rec, tamper)
        return rec

    def replay_last(self) -> None:
        """Re-send the previous frame byte-for-byte (simulated replay attack)."""
        if self.last_wire is None:
            raise ProtocolError("nothing to replay yet")
        send_frame(self.sock, self.last_wire)

    def recv(self) -> OpenedRecord:
        return self._rx.open(recv_frame(self.sock))
