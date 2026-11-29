"""
SecureClient - the client side logic shared by the CLI and the GUI.

It emits structured events (status / handshake / sent / reply / verified /
progress) so that both user interfaces can show *what happens to the data*:
plaintext -> nonce -> ciphertext + tag -> server reply.
"""
from __future__ import annotations

import hashlib
import json
import math
import socket
from pathlib import Path
from typing import Callable

from .crypto_engine import load_pinned_server_key
from .display import STYLE_MAP, Log, hexstr, preview_text
from .protocol import (
    CHUNK_SIZE,
    HandshakeInfo,
    RecordType,
    SecureChannel,
    client_handshake,
    record_name,
)

EventHandler = Callable[[str, dict], None]


class ServerRejected(Exception):
    """The server answered with an ERROR record (and closed the session)."""

    def __init__(self, payload: dict):
        super().__init__(payload.get("reason", "server rejected the request"))
        self.payload = payload


class SecureClient:
    def __init__(self, host: str, port: int, server_key_path: Path,
                 on_event: EventHandler | None = None, timeout: float = 15.0):
        self.host = host
        self.port = port
        self.server_key_path = Path(server_key_path)
        self.on_event = on_event
        self.timeout = timeout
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
            keys, info = client_handshake(sock, pinned)
        except Exception:
            sock.close()
            raise
        self.sock, self.channel, self.info = sock, SecureChannel(sock, keys, "client"), info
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
            self._emit("sent", record=rec, plaintext=plaintext, tampered=tamper, label=label)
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

    def send_file(self, path: Path) -> dict:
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
        sent, idx = 0, 0
        step = max(1, n_chunks // 10)
        try:
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(CHUNK_SIZE), b""):
                    self._send(RecordType.FILE_CHUNK, chunk, show=(idx == 0),
                               label=f"FILE_CHUNK 1/{n_chunks}")
                    idx += 1
                    sent += len(chunk)
                    if idx % step == 0 or sent == size:
                        self._emit("progress", sent=sent, total=size, chunks=idx)
            self._send(RecordType.FILE_END, b"", label="FILE_END")
        except OSError:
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
            (f"  server fingerprint : {i.server_fingerprint}", "info"),
            (f"  client X25519 pub  : {hexstr(i.client_eph_pub, 32)}", "info"),
            (f"  server X25519 pub  : {hexstr(i.server_eph_pub, 32)}", "info"),
            (f"  server signature   : {hexstr(i.signature, 16)}", "info"),
            (f"  session id         : {i.session_id.hex()}", "info"),
            (f"  HKDF-SHA256 -> AES-256 keys  c2s KCV={i.c2s_kcv}  s2c KCV={i.s2c_kcv}", "info"),
            ("  (keys never leave memory; KCV = one-way check value, safe to display)", "info"),
        ]

    if kind == "sent":
        rec = data["record"]
        label = data.get("label") or record_name(rec.rtype)
        head = f">>> {label} record #{rec.seq}: encrypted with AES-256-GCM and sent"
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
