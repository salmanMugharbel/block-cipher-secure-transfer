"""
SecureClient - the client side logic shared by the CLI and the GUI.

It emits structured events (status / handshake / sent / reply / verified /
progress) so that both user interfaces can show *what happens to the data*:
plaintext -> nonce -> ciphertext + tag -> server reply.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import math
import os
import socket
from pathlib import Path
from typing import Callable

from .crypto_engine import (
    DEFAULT_SUITES,
    RekeyPolicy,
    load_or_create_identity,
    load_pinned_server_key,
    suite_name,
)
from .display import STYLE_MAP, Log, hexstr, preview_text
from .protocol import (
    CHUNK_SIZE,
    HandshakeInfo,
    RecordType,
    SecureChannel,
    client_handshake,
    record_name,
)

DEFAULT_CLIENT_KEYS = Path(__file__).resolve().parents[1] / "client_keys"
CLIENT_KEY_NAME = "client_identity"


def load_client_identity(key_dir: Path = DEFAULT_CLIENT_KEYS, passphrase: str | None = None):
    """The client's own Ed25519 identity (v3 mutual authentication).

    Created on first use in client_keys/. It is encrypted on disk when
    CLIENT_KEY_PASSPHRASE (or `passphrase`) is set; otherwise it is stored
    unencrypted, like an SSH key without a passphrase."""
    passphrase = passphrase or os.environ.get("CLIENT_KEY_PASSPHRASE") or None
    return load_or_create_identity(Path(key_dir), passphrase, allow_plaintext=True, name=CLIENT_KEY_NAME)


class SimulatedDrop(ConnectionError):
    """send_file(drop_after=...) cut the connection on purpose (resume demo)."""

EventHandler = Callable[[str, dict], None]


class ServerRejected(Exception):
    """The server answered with an ERROR record (and closed the session)."""

    def __init__(self, payload: dict):
        super().__init__(payload.get("reason", "server rejected the request"))
        self.payload = payload


class SecureClient:
    def __init__(self, host: str, port: int, server_key_path: Path,
                 on_event: EventHandler | None = None, timeout: float = 15.0,
                 client_key_dir: Path = DEFAULT_CLIENT_KEYS,
                 suites: tuple[int, ...] = DEFAULT_SUITES,
                 rekey: RekeyPolicy | None = None, client_passphrase: str | None = None):
        self.host = host
        self.port = port
        self.server_key_path = Path(server_key_path)
        self.on_event = on_event
        self.timeout = timeout
        self.client_key_dir = Path(client_key_dir)
        self.suites = suites
        self.rekey = rekey
        self.identity = load_client_identity(self.client_key_dir, client_passphrase)
        self.channel: SecureChannel | None = None
        self.sock: socket.socket | None = None
        self.info: HandshakeInfo | None = None

    # ------------------------------------------------------------------
    def _emit(self, kind: str, **data) -> None:
        if self.on_event:
            self.on_event(kind, data)

    @property
    def connected(self) -> bool:
        return self.channel is not None

    def connect(self) -> HandshakeInfo:
        pinned = load_pinned_server_key(self.server_key_path)
        self._emit("status", message=f"Connecting to {self.host}:{self.port} ...")
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        try:
            keys, info = client_handshake(sock, pinned, self.identity, self.suites)
            channel = SecureChannel(sock, keys, "client", info.suite, self.rekey,
                                    on_rekey=lambda d, e, k: self._emit("rekey", direction=d, epoch=e, kcv=k))
            ok = json.loads(channel.expect_handshake_ok().plaintext)
        except Exception:
            sock.close()
            raise
        info = dataclasses.replace(info, client_name=ok.get("client", ""))
        self.sock, self.channel, self.info = sock, channel, info
        self._emit("handshake", info=info)
        return info

    def _drop(self) -> None:
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = self.channel = None

    def close(self) -> None:
        if self.channel:
            try:
                self.channel.send(RecordType.BYE, b"")
            except OSError:
                pass
        self._drop()
        self._emit("status", message="Disconnected.")

    # ------------------------------------------------------------------
    def _require(self) -> SecureChannel:
        if not self.channel:
            raise ConnectionError("not connected")
        return self.channel

    def _send(self, rtype: RecordType, plaintext: bytes, tamper=False, show=True, label=None):
        ch = self._require()
        rec = ch.seal(rtype, plaintext)
        if show:
            self._emit("sent", record=rec, plaintext=plaintext, tampered=tamper, label=label,
                       suite=suite_name(ch.suite))
        ch.transmit(rec, tamper=tamper)
        return rec

    def _wait_reply(self) -> dict:
        ch = self._require()
        try:
            rec = ch.recv()
            payload = json.loads(rec.plaintext.decode("utf-8"))
        except Exception:
            self._drop()
            raise
        self._emit("reply", record=rec, payload=payload)
        if rec.rtype == RecordType.ERROR or payload.get("status") != "ok":
            self._drop()                        # server terminates the session
            raise ServerRejected(payload)
        return payload

    def _verify(self, local_sha: str, reply: dict) -> bool:
        ok = reply.get("sha256") == local_sha
        self._emit("verified", ok=ok, local_sha=local_sha, server_sha=reply.get("sha256"))
        return ok

    # ------------------------------------------------------------------
    def send_text(self, text: str, tamper: bool = False) -> dict:
        data = text.encode("utf-8")
        self._send(RecordType.TEXT, data, tamper=tamper)
        reply = self._wait_reply()
        self._verify(hashlib.sha256(data).hexdigest(), reply)
        return reply

    def replay_last(self) -> dict:
        ch = self._require()
        self._emit("status", message="ATTACK SIMULATION: re-sending the previous frame "
                                     "byte-for-byte (replay attack)")
        ch.replay_last()
        return self._wait_reply()

    def send_file(self, path: Path, drop_after: int | None = None) -> dict:
        """Encrypt and send a file. If the server already holds part of it
        from an earlier, interrupted session it answers FILE_START with an
        offset, and only the rest is sent (resumable transfer, P1).

        drop_after=N cuts the TCP connection after N more bytes, to
        demonstrate resuming (raises SimulatedDrop)."""
        path = Path(path)
        size = path.stat().st_size
        hasher = hashlib.sha256()
        with open(path, "rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                hasher.update(block)
        sha = hasher.hexdigest()
        n_chunks = max(1, math.ceil(size / CHUNK_SIZE))
        self._emit("status", message=f"Sending file '{path.name}' ({size} bytes, "
                                     f"{n_chunks} encrypted chunk record(s), SHA-256 {sha[:16]}...)")

        meta = {"name": path.name, "size": size, "sha256": sha}
        self._send(RecordType.FILE_START, json.dumps(meta).encode(), label="FILE_START")
        start = self._wait_reply()
        offset = int(start.get("offset", 0))
        if not 0 <= offset <= size:
            self._drop()
            raise ConnectionError(f"server sent an invalid resume offset {offset}")
        if offset:
            self._emit("resume", offset=offset, size=size)
        remaining = size - offset
        n_rest = max(1, math.ceil(remaining / CHUNK_SIZE)) if remaining else 0
        sent, idx = 0, 0
        step = max(1, n_rest // 10)
        try:
            with open(path, "rb") as fh:
                fh.seek(offset)
                for chunk in iter(lambda: fh.read(CHUNK_SIZE), b""):
                    if drop_after is not None and sent >= drop_after:
                        self._emit("status", message=f"!! SIMULATED NETWORK FAILURE after {offset + sent:,} "
                                                     f"of {size:,} bytes - connection cut")
                        self._drop()
                        raise SimulatedDrop(f"connection dropped after {offset + sent} bytes")
                    self._send(RecordType.FILE_CHUNK, chunk, show=(idx == 0),
                               label=f"FILE_CHUNK 1/{n_rest}")
                    idx += 1
                    sent += len(chunk)
                    if idx % step == 0 or sent == remaining:
                        self._emit("progress", sent=offset + sent, total=size, chunks=idx)
            self._send(RecordType.FILE_END, b"", label="FILE_END")
        except SimulatedDrop:
            raise
        except OSError:
            # the server may have rejected a record and closed: read its reason
            try:
                self._wait_reply()
            except ServerRejected:
                raise
            except Exception:
                pass
            self._drop()
            raise
        reply = self._wait_reply()
        self._verify(sha, reply)
        return reply


# ----------------------------------------------------------------------
# Presentation (shared by CLI + GUI)
# ----------------------------------------------------------------------
def format_event(kind: str, data: dict) -> list[tuple[str, str]]:
    """Turn an event into (text, style) lines. style in STYLE_MAP keys."""
    if kind == "status":
        return [(data["message"], "info")]

    if kind == "handshake":
        i: HandshakeInfo = data["info"]
        return [
            ("Handshake complete - server identity VERIFIED (Ed25519 signature valid)", "ok"),
            (f"  mutual auth        : server ACCEPTED this client as '{i.client_name}' "
             f"(client key {i.client_fingerprint[:19]}...)", "ok"),
            (f"  cipher suite       : {i.suite_name}  (negotiated; offered "
             f"{', '.join(suite_name(x) for x in i.offered)})", "ok"),
            (f"  server fingerprint : {i.server_fingerprint}", "info"),
            (f"  client X25519 pub  : {hexstr(i.client_eph_pub, 32)}", "info"),
            (f"  server X25519 pub  : {hexstr(i.server_eph_pub, 32)}", "info"),
            (f"  server signature   : {hexstr(i.signature, 16)}", "info"),
            (f"  session id         : {i.session_id.hex()}", "info"),
            (f"  HKDF-SHA256 -> 256-bit keys  c2s KCV={i.c2s_kcv}  s2c KCV={i.s2c_kcv}", "info"),
            ("  (keys never leave memory; KCV = one-way check value, safe to display)", "info"),
        ]

    if kind == "sent":
        rec = data["record"]
        label = data.get("label") or record_name(rec.rtype)
        head = f">>> {label} record #{rec.seq}: encrypted with {data.get('suite', 'AES-256-GCM')} and sent"
        lines = [(head, "head")]
        if data.get("tampered"):
            lines.append(("  !! ATTACK SIMULATION: 1 bit of the ciphertext is flipped in transit", "error"))
        lines += [
            (f"  plaintext  : {preview_text(data['plaintext'])}", "plain"),
            (f"  padding    : {rec.plaintext_len} plaintext bytes -> {len(rec.ciphertext)} encrypted "
             f"bytes (256-byte buckets hide the exact length)", "info"),
            (f"  nonce (IV) : {hexstr(rec.nonce)}   (direction prefix + seq {rec.seq})", "cipher"),
            (f"  AAD header : {rec.header.hex()}   (type={rec.rtype}, seq={rec.seq}, authenticated)", "cipher"),
            (f"  ciphertext : {hexstr(rec.ciphertext)}", "cipher"),
            (f"  auth tag   : {hexstr(rec.tag)}", "cipher"),
            (f"  on the wire: {4 + len(rec.wire)} bytes = 4 length + 9 header + "
             f"{len(rec.ciphertext)} ciphertext + 16 tag", "info"),
        ]
        return lines

    if kind == "rekey":
        return [(f"KEY UPDATE ({data['direction']}): now using key epoch {data['epoch']} "
                 f"= HKDF(previous key), KCV={data['kcv']}; counter restarted, old key dropped", "head")]

    if kind == "resume":
        pct = 100 * data["offset"] / data["size"] if data["size"] else 100
        return [(f"RESUME: server already has {data['offset']:,} of {data['size']:,} bytes ({pct:.0f}%) "
                 f"from the interrupted session - sending only the rest", "ok")]

    if kind == "progress":
        pct = 100 * data["sent"] / data["total"] if data["total"] else 100
        return [(f"  ... {data['sent']}/{data['total']} bytes encrypted & sent "
                 f"({data['chunks']} chunk records, {pct:.0f}%)", "info")]

    if kind == "reply":
        rec, payload = data["record"], data["payload"]
        is_err = rec.rtype == RecordType.ERROR
        return [
            (f"<<< Server {record_name(rec.rtype)} #{rec.seq} received and decrypted (s2c key)",
             "error" if is_err else "ok"),
            (f"  ciphertext : {hexstr(rec.ciphertext, 32)}", "cipher"),
            (f"  plaintext  : {json.dumps(payload)}", "error" if is_err else "plain"),
        ]

    if kind == "verified":
        if data["ok"]:
            return [(f"VERIFIED: server's SHA-256 of the decrypted data matches the original "
                     f"({data['local_sha'][:24]}...)", "ok")]
        return [(f"MISMATCH: local {data['local_sha']} vs server {data['server_sha']}", "error")]

    return [(f"{kind}: {data}", "info")]


def make_event_printer(log: Log) -> EventHandler:
    def handler(kind: str, data: dict) -> None:
        log.lines([(text, STYLE_MAP.get(style, ())) for text, style in format_event(kind, data)])
    return handler
