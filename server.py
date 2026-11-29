#!/usr/bin/env python3
"""
Secure Transfer SERVER
======================
Accepts TCP clients, performs an authenticated X25519 key exchange, then
receives AES-256-GCM encrypted records (text messages and files). For every
record it shows the ciphertext that crossed the network, verifies the GCM
authentication tag, decrypts it and prints the recovered PLAINTEXT.

    python server.py                    # listens on 127.0.0.1:5050
    python server.py --host 0.0.0.0     # accept clients from other machines
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import json
import os
import re
import socket
import sys
import threading
from pathlib import Path

from securechat.crypto_engine import (
    MIN_PASSPHRASE,
    CryptoError,
    HandshakeError,
    IntegrityError,
    ReplayError,
    fingerprint,
    key_file_is_encrypted,
    load_or_create_identity,
)
from securechat.display import Log, hexstr, preview_text
from securechat.protocol import (
    ConnectionClosed,
    ProtocolError,
    RecordType,
    SecureChannel,
    record_name,
    server_handshake,
)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_PORT = 5050
DEFAULT_MAX_FILE = 200 * 1024 * 1024    # 200 MiB
IDLE_TIMEOUT = 300                      # seconds

_UNSAFE = re.compile(r"[^A-Za-z0-9._\- ]")


def safe_filename(name: str) -> str:
    """Strip any directory components / odd characters (path traversal defence)."""
    name = name.replace("\\", "/").split("/")[-1]
    name = _UNSAFE.sub("_", name).strip(" .")
    return (name or "received_file")[:120]


def _open_unique(directory: Path, name: str):
    stem, suffix = Path(name).stem, Path(name).suffix
    for i in range(10000):
        candidate = directory / (name if i == 0 else f"{stem}_{i}{suffix}")
        part = candidate.with_name(candidate.name + ".part")
        if candidate.exists():
            continue
        try:
            fh = open(part, "xb")          # exclusive create: no overwrite races
        except FileExistsError:
            continue
        return candidate, part, fh
    raise ProtocolError("could not allocate an output file name")


class FileReceiver:
    """Streams decrypted chunks to disk and verifies size + SHA-256 at the end."""

    def __init__(self, out_dir: Path, meta: dict, max_size: int):
        try:
            size = int(meta["size"])
            expected = str(meta["sha256"]).lower()
            name = str(meta.get("name", "received_file"))
        except (KeyError, TypeError, ValueError) as exc:
            raise ProtocolError(f"bad FILE_START metadata: {exc}") from None
        if not 0 <= size <= max_size:
            raise ProtocolError(f"file size {size} outside allowed range (max {max_size})")
        if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
            raise ProtocolError("bad sha256 in FILE_START metadata")
        out_dir.mkdir(parents=True, exist_ok=True)
        self.name, self.size, self.expected = safe_filename(name), size, expected
        self.final_path, self.part_path, self._fh = _open_unique(out_dir, self.name)
        self._hasher = hashlib.sha256()
        self.received = 0
        self.chunks = 0
        self.done = False

    def write(self, data: bytes) -> None:
        if self.received + len(data) > self.size:
            raise ProtocolError("client sent more data than announced")
        self._fh.write(data)
        self._hasher.update(data)
        self.received += len(data)
        self.chunks += 1

    def finish(self) -> str:
        self._fh.close()
        digest = self._hasher.hexdigest()
        if self.received != self.size:
            self._discard()
            raise ProtocolError(f"size mismatch: announced {self.size}, got {self.received}")
        if not hmac.compare_digest(digest, self.expected):
            self._discard()
            raise ProtocolError("SHA-256 of the decrypted file does not match the announced hash")
        os.replace(self.part_path, self.final_path)
        self.done = True
        return digest

    def _discard(self) -> None:
        try:
            self._fh.close()
            self.part_path.unlink(missing_ok=True)
        except OSError:
            pass

    def abort(self) -> None:
        if not self.done:
            self._discard()


class SecureServer:
    def __init__(self, host: str = "127.0.0.1", port: int = DEFAULT_PORT,
                 key_dir: Path = BASE_DIR / "keys", out_dir: Path = BASE_DIR / "server_received",
                 log: Log | None = None, max_file_size: int = DEFAULT_MAX_FILE,
                 verbose: bool = False, passphrase: str | None = None,
                 allow_plaintext_key: bool = False):
        self.host, self.port = host, port
        self.passphrase = passphrase
        self.allow_plaintext_key = allow_plaintext_key
        self.key_dir, self.out_dir = Path(key_dir), Path(out_dir)
        self.log = log or Log("SERVER", "magenta")
        self.max_file_size = max_file_size
        self.verbose = verbose
        self.identity = None
        self._sock: socket.socket | None = None
        self._stop = threading.Event()

    # ------------------------------------------------------------------
    def start(self) -> None:
        self.identity = load_or_create_identity(self.key_dir, self.passphrase,
                                                self.allow_plaintext_key)
        key_state = ("ENCRYPTED at rest (passphrase-protected PKCS#8)"
                     if key_file_is_encrypted(self.key_dir)
                     else "UNENCRYPTED - development mode only (--insecure-dev)")
        pub = self.identity.public_key().public_bytes_raw()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if os.name != "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(16)
        sock.settimeout(0.5)       # lets Ctrl+C / shutdown() work on Windows
        self._sock = sock
        self.port = sock.getsockname()[1]
        log = self.log
        log.rule("SECURE TRANSFER SERVER (AES-256-GCM)")
        log.line(f"Listening on {self.host}:{self.port}")
        log.line(f"Identity key : Ed25519, public key in {self.key_dir / 'server_identity.pub'}")
        log.line(f"Fingerprint  : {fingerprint(pub)}")
        log.line(f"Private key  : {key_state}")
        log.line(f"Files saved to: {self.out_dir}")
        log.line("Waiting for clients...  (Ctrl+C to stop)")

    def serve_forever(self) -> None:
        while not self._stop.is_set():
            try:
                conn, addr = self._sock.accept()
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                if self._stop.is_set():
                    break
                raise
            threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()

    def shutdown(self) -> None:
        self._stop.set()
        if self._sock:
            self._sock.close()

    # ------------------------------------------------------------------
    def _log_handshake(self, peer: str, info) -> None:
        f = lambda label, value: (f"    {label:<11}: {value}", ())  # noqa: E731
        self.log.lines([
            (f"[{peer}] Handshake complete - session {info.session_id.hex()}", ("green", "bold")),
            f("client X25519", hexstr(info.client_eph_pub, 32)),
            f("server X25519", hexstr(info.server_eph_pub, 32)),
            f("signature", hexstr(info.signature, 16) + "  (Ed25519 over transcript)"),
            f("session keys", f"HKDF-SHA256 -> AES-256  c2s KCV={info.c2s_kcv}  s2c KCV={info.s2c_kcv}"),
        ])

    def _log_record(self, peer: str, rec) -> None:
        y, g = ("yellow",), ("green",)
        self.log.lines([
            (f"[{peer}] <<< Encrypted {record_name(rec.rtype)} record #{rec.seq} received "
             f"({rec.frame_size + 4} bytes on the wire)", ("yellow", "bold")),
            (f"    AAD header : {rec.header.hex()}  (type={rec.rtype}, seq={rec.seq})", y),
            (f"    nonce (IV) : {hexstr(rec.nonce)}", y),
            (f"    ciphertext : {hexstr(rec.ciphertext)}", y),
            (f"    auth tag   : {hexstr(rec.tag)}", y),
            (f"    AES-GCM    : tag VERIFIED -> {len(rec.plaintext)} plaintext bytes recovered", g),
            (f"    PLAINTEXT  : {preview_text(rec.plaintext)}", ("green", "bold")),
        ])

    def _reply(self, channel: SecureChannel, peer: str, rtype: RecordType, payload: dict) -> None:
        data = json.dumps(payload).encode()
        rec = channel.seal(rtype, data)
        self.log.lines([
            (f"[{peer}] >>> Sending encrypted {rtype.name} #{rec.seq}: {payload.get('status')}",
             ("red",) if rtype == RecordType.ERROR else ("cyan",)),
            (f"    ciphertext : {hexstr(rec.ciphertext, 32)}", ("dim",)),
        ])
        try:
            channel.transmit(rec)
        except OSError:
            pass

    def _handle(self, conn: socket.socket, addr) -> None:
        peer = f"{addr[0]}:{addr[1]}"
        log = self.log
        receiver: FileReceiver | None = None
        conn.settimeout(IDLE_TIMEOUT)
        try:
            with conn:
                log.line(f"[{peer}] TCP connection accepted - starting handshake", "cyan")
                keys, info = server_handshake(conn, self.identity)
                self._log_handshake(peer, info)
                channel = SecureChannel(conn, keys, role="server")
                while True:
                    try:
                        rec = channel.recv()
                    except ConnectionClosed:
                        log.line(f"[{peer}] connection closed by client", "dim")
                        break
                    except IntegrityError as exc:
                        log.line(f"[{peer}] !!! INTEGRITY FAILURE: {exc}", "red", "bold")
                        log.line(f"[{peer}]     AES-GCM released NO plaintext. Record rejected, "
                                 f"session terminated.", "red")
                        self._reply(channel, peer, RecordType.ERROR, {
                            "status": "error",
                            "reason": "integrity check failed (GCM tag mismatch) - record rejected"})
                        break
                    except ReplayError as exc:
                        log.line(f"[{peer}] !!! REPLAY / REORDER DETECTED: {exc}", "red", "bold")
                        log.line(f"[{peer}]     Record rejected before decryption, session terminated.",
                                 "red")
                        self._reply(channel, peer, RecordType.ERROR, {
                            "status": "error", "reason": f"replay detected - {exc}"})
                        break

                    quiet_chunk = (rec.rtype == RecordType.FILE_CHUNK and receiver is not None
                                   and receiver.chunks > 0 and not self.verbose)
                    if not quiet_chunk:
                        self._log_record(peer, rec)

                    try:
                        if rec.rtype == RecordType.TEXT:
                            self._reply(channel, peer, RecordType.ACK, {
                                "status": "ok", "kind": "text", "bytes": len(rec.plaintext),
                                "sha256": hashlib.sha256(rec.plaintext).hexdigest(),
                                "note": "message authenticated and decrypted by server"})
                        elif rec.rtype == RecordType.FILE_START:
                            if receiver is not None:
                                raise ProtocolError("FILE_START while another file is in progress")
                            receiver = FileReceiver(self.out_dir, json.loads(rec.plaintext),
                                                    self.max_file_size)
                            log.line(f"[{peer}]     receiving file '{receiver.name}' "
                                     f"({receiver.size} bytes)", "cyan")
                        elif rec.rtype == RecordType.FILE_CHUNK:
                            if receiver is None:
                                raise ProtocolError("FILE_CHUNK without FILE_START")
                            receiver.write(rec.plaintext)
                        elif rec.rtype == RecordType.FILE_END:
                            if receiver is None:
                                raise ProtocolError("FILE_END without FILE_START")
                            digest = receiver.finish()
                            log.line(f"[{peer}]     FILE RECOVERED: {receiver.final_path.name} - "
                                     f"{receiver.received} bytes in {receiver.chunks} chunk records, "
                                     f"SHA-256 {digest[:24]}... matches", "green", "bold")
                            self._reply(channel, peer, RecordType.ACK, {
                                "status": "ok", "kind": "file",
                                "saved_as": receiver.final_path.name, "size": receiver.received,
                                "chunks": receiver.chunks, "sha256": digest})
                            receiver = None
                        elif rec.rtype == RecordType.BYE:
                            log.line(f"[{peer}] client said goodbye - session closed", "dim")
                            break
                        else:
                            raise ProtocolError(f"unexpected record type {rec.rtype}")
                    except (ProtocolError, ValueError) as exc:
                        log.line(f"[{peer}] protocol error: {exc}", "red")
                        self._reply(channel, peer, RecordType.ERROR,
                                    {"status": "error", "reason": str(exc)})
                        break
        except HandshakeError as exc:
            log.line(f"[{peer}] handshake failed: {exc}", "red")
        except ConnectionClosed:
            log.line(f"[{peer}] closed before completing the handshake", "dim")
        except (ProtocolError, OSError) as exc:
            log.line(f"[{peer}] connection error: {exc}", "red")
        finally:
            if receiver is not None:
                receiver.abort()


def _interactive_console() -> bool:
    """True only for a real terminal. On Windows `isatty()` is also True for
    the NUL device (stdin redirected from nowhere), where a getpass() prompt
    would wait forever - so ask Windows whether stdin is an actual console."""
    if not sys.stdin.isatty():
        return False
    if sys.platform == "win32":
        import ctypes
        import msvcrt
        try:
            handle = msvcrt.get_osfhandle(sys.stdin.fileno())
            mode = ctypes.c_uint32()
            return bool(ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(mode)))
        except OSError:
            return False
    return True


def resolve_passphrase(key_dir: Path, insecure_dev: bool) -> str | None:
    """Passphrase for the server key: SERVER_KEY_PASSPHRASE, else an
    interactive prompt (asked twice when a new encryption is set up)."""
    env = os.environ.get("SERVER_KEY_PASSPHRASE")
    if env:
        return env
    if insecure_dev:
        return None
    if not _interactive_console():
        raise CryptoError("no passphrase: set SERVER_KEY_PASSPHRASE or run in a terminal "
                          "(or --insecure-dev for development)")
    state = key_file_is_encrypted(key_dir)
    if state:
        return getpass.getpass("Server key passphrase: ")
    print("The server's private key will be stored ENCRYPTED. "
          + ("Encrypting the existing key." if state is False else "Creating a new key."))
    while True:
        first = getpass.getpass(f"New passphrase (min {MIN_PASSPHRASE} chars): ")
        if len(first) < MIN_PASSPHRASE:
            print("Too short.")
        elif getpass.getpass("Repeat passphrase: ") != first:
            print("Passphrases do not match.")
        else:
            return first


def main() -> None:
    ap = argparse.ArgumentParser(description="AES-256-GCM secure transfer server")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--keys", type=Path, default=BASE_DIR / "keys", help="key directory")
    ap.add_argument("--out", type=Path, default=BASE_DIR / "server_received",
                    help="where received files are stored")
    ap.add_argument("--log-file", type=Path, help="also write the log to this file")
    ap.add_argument("--verbose", action="store_true", help="log every file chunk record")
    ap.add_argument("--insecure-dev", action="store_true",
                    help="allow an UNENCRYPTED server key (development/demo only)")
    args = ap.parse_args()

    try:
        passphrase = resolve_passphrase(args.keys, args.insecure_dev)
        server = SecureServer(args.host, args.port, args.keys, args.out,
                              Log("SERVER", "magenta", args.log_file), verbose=args.verbose,
                              passphrase=passphrase, allow_plaintext_key=args.insecure_dev)
        server.start()
    except CryptoError as exc:
        sys.exit(f"Cannot start server: {exc}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.log.line("Shutting down.")
    finally:
        server.shutdown()


if __name__ == "__main__":
    main()
