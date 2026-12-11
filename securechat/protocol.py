"""
Wire protocol: framing, authenticated handshake and the SecureChannel.

Frame on the wire:   [4-byte big-endian length][payload]

Handshake v3 (unencrypted, but every value is bound into signed transcripts):
  ClientHello  = "STv3" | n | n suite ids | client X25519 pub (32) | client_random (32)
  ServerHello  = chosen suite (1) | server X25519 pub (32) | server_random (32) | Ed25519 sig (64)
  transcript   = SHA-256(label | ClientHello | chosen suite | server pub | server_random
                          | server identity pub)
  server sig   = Ed25519_sign(server identity, "...server handshake signature" | transcript)
  ClientAuth   = client identity pub (32) | Ed25519 sig (64) over "...client auth" | transcript
  keys         = HKDF(X25519 secret, salt = randoms,
                      info = label | SHA-256(transcript | client identity pub))
  Server: unknown or invalid client -> plaintext REJECT frame; accepted ->
          encrypted HANDSHAKE_OK record (also proves both sides derived the same keys)

  Because the client's offered suite list is inside the signed transcript, an
  attacker who edits the list (downgrade attack) breaks the server signature.
  A server that is busy or rate-limits the client answers with a REJECT frame.

Encrypted record payload:  header(type 1B, seq 8B) | AEAD ciphertext | 16B tag
Key update (S2): the sender seals KEY_UPDATE under the old key, then both sides
                 switch that direction to HKDF(old key) and restart seq at 0.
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
    DEFAULT_SUITES,
    HEADER,
    NONCE_PREFIX_C2S,
    NONCE_PREFIX_S2C,
    PROTOCOL_LABEL,
    SUITES,
    HandshakeError,
    OpenedRecord,
    RecordCipher,
    RekeyPolicy,
    SealedRecord,
    SessionKeys,
    derive_session_keys,
    fingerprint,
    key_check_value,
    suite_name,
)

MAGIC = b"STv3"          # v3 = negotiation + mutual auth + key update (v1/v2 peers are refused)
REJECT = b"REJECT"       # plaintext refusal frame (never a valid ServerHello or record)
LENGTH = struct.Struct(">I")
MAX_FRAME = 1024 * 1024          # hard cap per frame (DoS protection)
CHUNK_SIZE = 64 * 1024           # file chunk size (plaintext bytes per record)
SIG_CONTEXT = PROTOCOL_LABEL + b" server handshake signature"
CLIENT_SIG_CONTEXT = PROTOCOL_LABEL + b" client auth signature"


class RecordType(IntEnum):
    TEXT = 1
    FILE_START = 2
    FILE_CHUNK = 3
    FILE_END = 4
    ACK = 5
    ERROR = 6
    BYE = 7
    HANDSHAKE_OK = 8      # v3: server accepted the client (first encrypted record)
    KEY_UPDATE = 9        # v3: sender switches to the next key after this record


def record_name(rtype: int) -> str:
    try:
        return RecordType(rtype).name
    except ValueError:
        return f"UNKNOWN({rtype})"


class ProtocolError(Exception):
    """Malformed or unexpected protocol data."""


class ConnectionClosed(ProtocolError):
    """Peer closed the connection cleanly between frames."""


class Rejected(HandshakeError):
    """The server refused the connection (unknown client, busy, rate limit...)."""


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
    suite: int = 1
    offered: tuple[int, ...] = ()
    client_fingerprint: str = ""
    client_signature: bytes = b""
    client_name: str = ""

    @property
    def suite_name(self) -> str:
        return suite_name(self.suite)


def _transcript_hash(client_hello: bytes, suite: int, server_eph: bytes, server_random: bytes,
                     identity_pub: bytes) -> bytes:
    return hashlib.sha256(PROTOCOL_LABEL + client_hello + bytes([suite]) + server_eph
                          + server_random + identity_pub).digest()


def _final_hash(th: bytes, client_pub: bytes) -> bytes:
    return hashlib.sha256(th + client_pub).digest()


def _exchange(priv: X25519PrivateKey, peer_raw: bytes) -> bytes:
    try:
        return priv.exchange(X25519PublicKey.from_public_bytes(peer_raw))
    except ValueError as exc:
        raise HandshakeError(f"invalid X25519 public key from peer: {exc}") from None


def build_client_hello(suites: tuple[int, ...], eph_pub: bytes, client_random: bytes) -> bytes:
    if not 1 <= len(suites) <= 8:
        raise ValueError("offer 1..8 cipher suites")
    return MAGIC + bytes([len(suites), *suites]) + eph_pub + client_random


def parse_client_hello(hello: bytes) -> tuple[tuple[int, ...], bytes, bytes]:
    """-> (offered suites, client X25519 pub, client random)."""
    if len(hello) < 5 or not hello.startswith(MAGIC):
        raise HandshakeError("malformed ClientHello / unsupported protocol version")
    n = hello[4]
    if not 1 <= n <= 8 or len(hello) != 5 + n + 64:
        raise HandshakeError("malformed ClientHello")
    suites = tuple(hello[5:5 + n])
    return suites, hello[5 + n:37 + n], hello[37 + n:69 + n]


def send_reject(sock: socket.socket, reason: str) -> None:
    try:
        send_frame(sock, REJECT + b" " + reason.encode()[:200])
    except OSError:
        pass


def _check_reject(frame: bytes) -> None:
    if frame.startswith(REJECT):
        raise Rejected(f"server refused the connection: {frame[len(REJECT):].decode(errors='replace').strip()}")


def client_handshake(sock: socket.socket, pinned: Ed25519PublicKey, identity: Ed25519PrivateKey,
                     suites: tuple[int, ...] = DEFAULT_SUITES):
    """Run the client side. Returns (SessionKeys, HandshakeInfo).

    The caller must still read the server's verdict (HANDSHAKE_OK record or
    REJECT frame) - see SecureChannel.expect_handshake_ok()."""
    eph = X25519PrivateKey.generate()                 # fresh per session
    eph_pub = eph.public_key().public_bytes_raw()
    client_random = os.urandom(32)
    hello = build_client_hello(suites, eph_pub, client_random)
    send_frame(sock, hello)

    resp = recv_frame(sock)
    _check_reject(resp)
    if len(resp) != 129:
        raise HandshakeError("malformed ServerHello")
    suite, s_eph, s_random, sig = resp[0], resp[1:33], resp[33:65], resp[65:]
    if suite not in suites:
        raise HandshakeError(f"server chose cipher suite {suite}, which the client did not offer")
    identity_pub = pinned.public_bytes_raw()
    th = _transcript_hash(hello, suite, s_eph, s_random, identity_pub)
    try:
        pinned.verify(sig, SIG_CONTEXT + th)
    except InvalidSignature:
        raise HandshakeError(
            "server signature INVALID - the peer does not own the pinned server key, or the "
            "handshake was modified in transit (man-in-the-middle / downgrade). "
            "Connection aborted.") from None

    # ClientAuth: prove we own our identity key by signing the same transcript (S1)
    c_pub = identity.public_key().public_bytes_raw()
    c_sig = identity.sign(CLIENT_SIG_CONTEXT + th)
    send_frame(sock, c_pub + c_sig)

    final = _final_hash(th, c_pub)
    keys = derive_session_keys(_exchange(eph, s_eph), client_random, s_random, final)
    info = HandshakeInfo(eph_pub, s_eph, client_random, s_random, sig, final,
                         fingerprint(identity_pub), keys.session_id,
                         key_check_value(keys.c2s_key), key_check_value(keys.s2c_key),
                         suite, suites, fingerprint(c_pub), c_sig)
    return keys, info


def server_handshake(sock: socket.socket, identity: Ed25519PrivateKey,
                     authorized: dict[bytes, str],
                     supported: tuple[int, ...] = DEFAULT_SUITES):
    """Run the server side. Returns (SessionKeys, HandshakeInfo).

    Raises Rejected (after telling the client) for an unknown client key or
    when no common cipher suite exists."""
    hello = recv_frame(sock)
    offered, c_eph, client_random = parse_client_hello(hello)
    # client preference order, restricted to what this server allows
    suite = next((s for s in offered if s in supported and s in SUITES), None)
    if suite is None:
        send_reject(sock, "no common cipher suite")
        raise Rejected(f"no common cipher suite (client offered {list(offered)})")

    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes_raw()
    server_random = os.urandom(32)
    identity_pub = identity.public_key().public_bytes_raw()
    th = _transcript_hash(hello, suite, eph_pub, server_random, identity_pub)
    sig = identity.sign(SIG_CONTEXT + th)
    send_frame(sock, bytes([suite]) + eph_pub + server_random + sig)

    auth = recv_frame(sock)
    if len(auth) != 96:
        raise HandshakeError("malformed ClientAuth")
    c_pub, c_sig = auth[:32], auth[32:]
    try:
        Ed25519PublicKey.from_public_bytes(c_pub).verify(c_sig, CLIENT_SIG_CONTEXT + th)
    except (InvalidSignature, ValueError):
        send_reject(sock, "client signature invalid")
        raise Rejected("client signature INVALID - client does not own the key it presented") from None
    name = authorized.get(c_pub)
    if name is None:
        send_reject(sock, "client key not authorized")
        raise Rejected(f"client key {fingerprint(c_pub)} is NOT in authorized_clients.txt")

    final = _final_hash(th, c_pub)
    keys = derive_session_keys(_exchange(eph, c_eph), client_random, server_random, final)
    info = HandshakeInfo(c_eph, eph_pub, client_random, server_random, sig, final,
                         fingerprint(identity_pub), keys.session_id,
                         key_check_value(keys.c2s_key), key_check_value(keys.s2c_key),
                         suite, offered, fingerprint(c_pub), c_sig, name)
    return keys, info


# --------------------------------------------------------------------------
# Encrypted channel
# --------------------------------------------------------------------------
class SecureChannel:
    """Bidirectional AEAD channel over a connected socket (suite negotiated).

    Re-keying (S2) is automatic: before sealing a record, if this side's
    RekeyPolicy limit is reached, a KEY_UPDATE record is sealed under the old
    key and queued, and the new key is used from then on. On receive,
    KEY_UPDATE records are consumed here and switch the receive key.
    """

    def __init__(self, sock: socket.socket, keys: SessionKeys, role: str, suite: int = 1,
                 policy: RekeyPolicy | None = None, on_rekey=None):
        if role == "client":
            self._tx = RecordCipher(keys.c2s_key, NONCE_PREFIX_C2S, suite, policy)
            self._rx = RecordCipher(keys.s2c_key, NONCE_PREFIX_S2C, suite)
        elif role == "server":
            self._tx = RecordCipher(keys.s2c_key, NONCE_PREFIX_S2C, suite, policy)
            self._rx = RecordCipher(keys.c2s_key, NONCE_PREFIX_C2S, suite)
        else:
            raise ValueError("role must be 'client' or 'server'")
        self.sock = sock
        self.suite = suite
        self.session_id = keys.session_id
        self._lock = threading.Lock()
        self._pending: list[SealedRecord] = []
        self.on_rekey = on_rekey          # callback(direction 'send'|'receive', epoch, key check value)
        self.last_wire: bytes | None = None

    @property
    def tx_epoch(self) -> int:
        return self._tx.epoch

    @property
    def rx_epoch(self) -> int:
        return self._rx.epoch

    def seal(self, rtype: RecordType, plaintext: bytes) -> SealedRecord:
        with self._lock:
            if self._tx.needs_rekey():
                self._pending.append(self._tx.seal(int(RecordType.KEY_UPDATE), b""))
                self._tx.rekey()
                if self.on_rekey:
                    self.on_rekey("send", self._tx.epoch, self._tx.key_check)
            return self._tx.seal(int(rtype), plaintext)

    def transmit(self, rec: SealedRecord, tamper: bool = False) -> bytes:
        """Send a sealed record (after any queued KEY_UPDATE). `tamper=True`
        flips one bit of the first ciphertext byte to simulate an attacker
        modifying data in transit."""
        with self._lock:
            pending, self._pending = self._pending, []
        for ku in pending:
            send_frame(self.sock, ku.wire)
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

    def open_frame(self, frame: bytes) -> OpenedRecord | None:
        """Open one frame; returns None for a consumed KEY_UPDATE."""
        rec = self._rx.open(frame)
        if rec.rtype == RecordType.KEY_UPDATE:
            self._rx.rekey()
            if self.on_rekey:
                self.on_rekey("receive", self._rx.epoch, self._rx.key_check)
            return None
        return rec

    def recv(self) -> OpenedRecord:
        while True:
            rec = self.open_frame(recv_frame(self.sock))
            if rec is not None:
                return rec

    def expect_handshake_ok(self) -> OpenedRecord:
        """Client side: the server's verdict is either a REJECT frame or an
        encrypted HANDSHAKE_OK record (key confirmation)."""
        frame = recv_frame(self.sock)
        _check_reject(frame)
        rec = self.open_frame(frame)
        if rec is None or rec.rtype != RecordType.HANDSHAKE_OK:
            raise HandshakeError("expected HANDSHAKE_OK from server")
        return rec
