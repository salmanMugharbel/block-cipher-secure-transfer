#!/usr/bin/env python3
"""
Secure Transfer SERVER (protocol v3)
====================================
Accepts TCP clients, performs a MUTUALLY authenticated X25519 key exchange
(server and client both sign the transcript), negotiates the cipher suite
(AES-256-GCM or ChaCha20-Poly1305), then receives encrypted records (text
messages and files). For every record it shows the ciphertext that crossed the
network, verifies the authentication tag, decrypts it and prints the PLAINTEXT.

    python server.py                    # listens on 127.0.0.1:5050
    python server.py --host 0.0.0.0     # accept clients from other machines
    python server.py --authorize client_keys/client_identity.pub --name alice
                                        # allow a client key, then exit

Phase 2 protections: only clients in keys/authorized_clients.txt may connect,
a fixed worker pool with a session limit, a per-IP handshake rate limit, a
handshake timeout, automatic re-keying and resumable uploads.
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
import time
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from securechat.crypto_engine import (
    DEFAULT_SUITES,
    MIN_PASSPHRASE,
    CryptoError,
    HandshakeError,
    IntegrityError,
    RekeyPolicy,
    ReplayError,
    authorize_client,
    fingerprint,
    key_file_is_encrypted,
    load_authorized_clients,
    load_or_create_identity,
    parse_suites,
    read_public_key_file,
    suite_name,
)
from securechat.display import Log, hexstr, preview_text
from securechat.protocol import (
    ConnectionClosed,
    ProtocolError,
    RecordType,
    Rejected,
    SecureChannel,
    record_name,
    send_reject,
    server_handshake,
)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_PORT = 5050
DEFAULT_MAX_FILE = 200 * 1024 * 1024    # 200 MiB
IDLE_TIMEOUT = 300                      # seconds
HANDSHAKE_TIMEOUT = 10                  # seconds to finish the handshake (slow-loris defence)
DEFAULT_MAX_SESSIONS = 32               # worker pool size = concurrent sessions (P3)
DEFAULT_HANDSHAKES_PER_MINUTE = 30      # per client IP address (P3)

_UNSAFE = re.compile(r"[^A-Za-z0-9._\- ]")


def safe_filename(name: str) -> str:
    """Strip any directory components / odd characters (path traversal defence)."""
    name = name.replace("\\", "/").split("/")[-1]
    name = _UNSAFE.sub("_", name).strip(" .")
    return (name or "received_file")[:120]


def _final_name(directory: Path, name: str) -> Path:
    stem, suffix = Path(name).stem, Path(name).suffix
    for i in range(10000):
        candidate = directory / (name if i == 0 else f"{stem}_{i}{suffix}")
        if not candidate.exists():
            return candidate
    raise ProtocolError("could not allocate an output file name")


class FileReceiver:
    """Streams decrypted chunks to disk and verifies size + SHA-256 at the end.

    Resumable (P1): the partial file lives in <out>/.partial/, named after the
    client's identity and the file's SHA-256 + size. If the connection drops,
    the partial file is KEPT; when the same client announces the same file
    again, the server answers FILE_START with the offset to continue from.
    Every byte in a partial file was authenticated (AEAD) before being written.
    """

    _active: set[Path] = set()
    _active_lock = threading.Lock()

    def __init__(self, out_dir: Path, meta: dict, max_size: int, owner: str = ""):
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
        self.out_dir = out_dir
        self.name, self.size, self.expected = safe_filename(name), size, expected
        partial_dir = out_dir / ".partial"
        partial_dir.mkdir(parents=True, exist_ok=True)
        tag = hashlib.sha256(f"{owner}|{expected}|{size}".encode()).hexdigest()[:32]
        self.part_path = partial_dir / f"{tag}.part"
        with FileReceiver._active_lock:
            if self.part_path in FileReceiver._active:
                raise ProtocolError("this file is already being uploaded in another session")
            FileReceiver._active.add(self.part_path)
        self._hasher = hashlib.sha256()
        self.received = 0
        if self.part_path.exists():
            if self.part_path.stat().st_size > size:
                self.part_path.unlink()
            else:
                with open(self.part_path, "rb") as fh:         # re-hash what we already have
                    for block in iter(lambda: fh.read(1 << 20), b""):
                        self._hasher.update(block)
                        self.received += len(block)
        self.offset = self.received                            # where the client must continue
        self._fh = open(self.part_path, "ab")
        self.final_path = out_dir / self.name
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
            self._release(keep=True)
            raise ProtocolError(f"size mismatch: announced {self.size}, got {self.received}")
        if not hmac.compare_digest(digest, self.expected):
            self._release(keep=False)                          # corrupt: start over next time
            raise ProtocolError("SHA-256 of the decrypted file does not match the announced hash")
        self.final_path = _final_name(self.out_dir, self.name)
        os.replace(self.part_path, self.final_path)
        self.done = True
        self._release(keep=True)
        return digest

    def _release(self, keep: bool) -> None:
        try:
            self._fh.close()
            if not keep:
                self.part_path.unlink(missing_ok=True)
        except OSError:
            pass
        with FileReceiver._active_lock:
            FileReceiver._active.discard(self.part_path)

    def abort(self) -> None:
        """Connection lost or session ended: keep the partial file for resuming."""
        if not self.done:
            self._release(keep=True)


def _linger(conn: socket.socket, seconds: float = 2.0, limit: int = 8 << 20) -> None:
    """After sending an ERROR record: stop sending and discard what the client
    is still streaming for a moment, so it can read our ERROR record instead
    of getting a connection reset (Windows resets on close with unread data)."""
    try:
        conn.shutdown(socket.SHUT_WR)
        conn.settimeout(seconds)
        got = 0
        while got < limit:
            data = conn.recv(65536)
            if not data:
                break
            got += len(data)
    except OSError:
        pass


def _refuse(conn: socket.socket, reason: str) -> None:
    """Tell a refused client why, then close gracefully: read (and discard)
    what it already sent, otherwise Windows resets the connection and the
    client never sees the REJECT frame."""
    try:
        conn.settimeout(2)
        send_reject(conn, reason)
        conn.shutdown(socket.SHUT_WR)
        while conn.recv(4096):
            pass
    except OSError:
        pass
    finally:
        conn.close()


class SecureServer:
    def __init__(self, host: str = "127.0.0.1", port: int = DEFAULT_PORT,
                 key_dir: Path = BASE_DIR / "keys", out_dir: Path = BASE_DIR / "server_received",
                 log: Log | None = None, max_file_size: int = DEFAULT_MAX_FILE,
                 verbose: bool = False, passphrase: str | None = None,
                 allow_plaintext_key: bool = False,
                 suites: tuple[int, ...] = DEFAULT_SUITES,
                 rekey: RekeyPolicy | None = None,
                 max_sessions: int = DEFAULT_MAX_SESSIONS,
                 handshakes_per_minute: int = DEFAULT_HANDSHAKES_PER_MINUTE,
                 handshake_timeout: float = HANDSHAKE_TIMEOUT):
        self.host, self.port = host, port
        self.suites = suites
        self.rekey = rekey or RekeyPolicy()
        self.max_sessions = max_sessions
        self.handshakes_per_minute = handshakes_per_minute
        self.handshake_timeout = handshake_timeout
        self._active = 0
        self._active_lock = threading.Lock()
        self._recent: dict[str, deque] = defaultdict(deque)   # ip -> handshake times
        self._pool: ThreadPoolExecutor | None = None
        self._conns: set[socket.socket] = set()
        self.stats = {"accepted": 0, "busy": 0, "rate_limited": 0, "unauthorized": 0}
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
        sock.listen(64)
        sock.settimeout(0.5)       # lets Ctrl+C / shutdown() work on Windows
        self._sock = sock
        self.port = sock.getsockname()[1]
        log = self.log
        self._pool = ThreadPoolExecutor(max_workers=self.max_sessions, thread_name_prefix="session")
        n_clients = len(load_authorized_clients(self.key_dir))
        log.rule("SECURE TRANSFER SERVER (protocol v3)")
        log.line(f"Listening on {self.host}:{self.port}")
        log.line(f"Identity key : Ed25519, public key in {self.key_dir / 'server_identity.pub'}")
        log.line(f"Fingerprint  : {fingerprint(pub)}")
        log.line(f"Private key  : {key_state}")
        log.line(f"Cipher suites: {', '.join(suite_name(x) for x in self.suites)}")
        log.line(f"Clients      : mutual authentication, {n_clients} key(s) in "
                 f"{self.key_dir / 'authorized_clients.txt'}")
        log.line(f"Limits       : {self.max_sessions} concurrent sessions, {self.handshakes_per_minute} "
                 f"handshakes/min per IP, handshake timeout {self.handshake_timeout:g}s")
        r = self.rekey
        log.line(f"Re-keying    : every {r.max_bytes:,} bytes, {r.max_records:,} records or "
                 f"{r.max_seconds:g}s per direction")
        log.line(f"Files saved to: {self.out_dir}  (partial uploads kept in .partial/ for resuming)")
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
            self._admit(conn, addr)

    def _admit(self, conn: socket.socket, addr) -> None:
        """Connection limits (P3): per-IP handshake rate, then a fixed pool."""
        peer, ip = f"{addr[0]}:{addr[1]}", addr[0]
        now = time.monotonic()
        with self._active_lock:
            recent = self._recent[ip]
            while recent and now - recent[0] > 60:
                recent.popleft()
            if len(recent) >= self.handshakes_per_minute:
                self.stats["rate_limited"] += 1
                reason = f"rate limit: more than {self.handshakes_per_minute} handshakes per minute"
            elif self._active >= self.max_sessions:
                self.stats["busy"] += 1
                reason = f"server busy: {self.max_sessions} sessions already active"
            else:
                recent.append(now)
                self._active += 1
                self.stats["accepted"] += 1
                reason = ""
        if reason:
            self.log.line(f"[{peer}] REFUSED before handshake - {reason}", "red")
            threading.Thread(target=_refuse, args=(conn, reason), daemon=True).start()
            return
        assert self._pool is not None
        self._pool.submit(self._run_session, conn, addr)

    def _run_session(self, conn: socket.socket, addr) -> None:
        with self._active_lock:
            self._conns.add(conn)
        try:
            self._handle(conn, addr)
        finally:
            with self._active_lock:
                self._active -= 1
                self._conns.discard(conn)

    @property
    def active_sessions(self) -> int:
        with self._active_lock:
            return self._active

    def shutdown(self) -> None:
        self._stop.set()
        if self._sock:
            self._sock.close()
        with self._active_lock:
            conns = list(self._conns)
        for c in conns:                      # wake sessions blocked in recv()
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        if self._pool:
            self._pool.shutdown(wait=False, cancel_futures=True)

    # ------------------------------------------------------------------
    def _log_handshake(self, peer: str, info) -> None:
        f = lambda label, value: (f"    {label:<11}: {value}", ())  # noqa: E731
        self.log.lines([
            (f"[{peer}] Handshake complete - session {info.session_id.hex()}", ("green", "bold")),
            f("client", f"'{info.client_name}' AUTHENTICATED (Ed25519 key {info.client_fingerprint[:19]}..., "
                        f"signature valid)"),
            f("cipher suite", f"{info.suite_name}  (client offered: "
                              f"{', '.join(suite_name(x) for x in info.offered)})"),
            f("client X25519", hexstr(info.client_eph_pub, 32)),
            f("server X25519", hexstr(info.server_eph_pub, 32)),
            f("signature", hexstr(info.signature, 16) + "  (Ed25519 over transcript)"),
            f("session keys", f"HKDF-SHA256 -> 256-bit  c2s KCV={info.c2s_kcv}  s2c KCV={info.s2c_kcv}"),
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
            (f"    AEAD tag   : VERIFIED -> {len(rec.plaintext)} plaintext bytes recovered", g),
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
        conn.settimeout(self.handshake_timeout)
        try:
            with conn:
                log.line(f"[{peer}] TCP connection accepted - starting handshake", "cyan")
                keys, info = server_handshake(conn, self.identity, load_authorized_clients(self.key_dir),
                                              self.suites)
                conn.settimeout(IDLE_TIMEOUT)
                self._log_handshake(peer, info)

                def on_rekey(direction: str, epoch: int, kcv: str) -> None:
                    log.line(f"[{peer}] KEY UPDATE ({direction}): switched to key epoch {epoch} "
                             f"(HKDF of the old key, KCV={kcv}); old key discarded, counter reset",
                             "magenta", "bold")

                channel = SecureChannel(conn, keys, role="server", suite=info.suite,
                                        policy=self.rekey, on_rekey=on_rekey)
                channel.send(RecordType.HANDSHAKE_OK, json.dumps(
                    {"status": "ok", "client": info.client_name, "suite": info.suite_name}).encode())
                owner = info.client_fingerprint
                while True:
                    try:
                        rec = channel.recv()
                    except ConnectionClosed:
                        log.line(f"[{peer}] connection closed by client", "dim")
                        break
                    except IntegrityError as exc:
                        log.line(f"[{peer}] !!! INTEGRITY FAILURE: {exc}", "red", "bold")
                        log.line(f"[{peer}]     the AEAD cipher released NO plaintext. Record rejected, "
                                 f"session terminated.", "red")
                        self._reply(channel, peer, RecordType.ERROR, {
                            "status": "error",
                            "reason": "integrity check failed (AEAD tag mismatch) - record rejected"})
                        _linger(conn)
                        break
                    except ReplayError as exc:
                        log.line(f"[{peer}] !!! REPLAY / REORDER DETECTED: {exc}", "red", "bold")
                        log.line(f"[{peer}]     Record rejected before decryption, session terminated.",
                                 "red")
                        self._reply(channel, peer, RecordType.ERROR, {
                            "status": "error", "reason": f"replay detected - {exc}"})
                        _linger(conn)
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
                                                    self.max_file_size, owner)
                            if receiver.offset:
                                log.line(f"[{peer}]     RESUMING file '{receiver.name}': "
                                         f"{receiver.offset:,} of {receiver.size:,} bytes already "
                                         f"received in an earlier session", "magenta", "bold")
                            else:
                                log.line(f"[{peer}]     receiving file '{receiver.name}' "
                                         f"({receiver.size} bytes)", "cyan")
                            self._reply(channel, peer, RecordType.ACK, {
                                "status": "ok", "kind": "file_start", "offset": receiver.offset,
                                "resumed": receiver.offset > 0})
                        elif rec.rtype == RecordType.FILE_CHUNK:
                            if receiver is None:
                                raise ProtocolError("FILE_CHUNK without FILE_START")
                            receiver.write(rec.plaintext)
                        elif rec.rtype == RecordType.FILE_END:
                            if receiver is None:
                                raise ProtocolError("FILE_END without FILE_START")
                            digest = receiver.finish()
                            log.line(f"[{peer}]     FILE RECOVERED: {receiver.final_path.name} - "
                                     f"{receiver.received} bytes ({receiver.chunks} chunk records in this "
                                     f"session), SHA-256 {digest[:24]}... matches", "green", "bold")
                            self._reply(channel, peer, RecordType.ACK, {
                                "status": "ok", "kind": "file",
                                "saved_as": receiver.final_path.name, "size": receiver.received,
                                "chunks": receiver.chunks, "resumed_from": receiver.offset,
                                "sha256": digest})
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
                        _linger(conn)
                        break
        except Rejected as exc:
            self.stats["unauthorized"] += 1
            log.line(f"[{peer}] CLIENT REJECTED: {exc}", "red", "bold")
        except HandshakeError as exc:
            log.line(f"[{peer}] handshake failed: {exc}", "red")
        except (socket.timeout, TimeoutError):
            log.line(f"[{peer}] timed out (handshake must finish within "
                     f"{self.handshake_timeout:g}s, idle limit {IDLE_TIMEOUT}s)", "red")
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
    ap.add_argument("--authorize", type=Path, metavar="CLIENT.pub",
                    help="add this client public key to keys/authorized_clients.txt and exit")
    ap.add_argument("--name", default="client", help="name for --authorize")
    ap.add_argument("--ciphers", default="aes-256-gcm,chacha20-poly1305",
                    help="cipher suites this server accepts")
    ap.add_argument("--max-sessions", type=int, default=DEFAULT_MAX_SESSIONS)
    ap.add_argument("--rate-limit", type=int, default=DEFAULT_HANDSHAKES_PER_MINUTE,
                    help="max handshakes per minute per client IP")
    ap.add_argument("--rekey-bytes", type=int, default=RekeyPolicy.max_bytes)
    ap.add_argument("--rekey-records", type=int, default=RekeyPolicy.max_records)
    ap.add_argument("--rekey-seconds", type=float, default=RekeyPolicy.max_seconds)
    args = ap.parse_args()

    if args.authorize:
        try:
            raw = read_public_key_file(args.authorize)
        except (OSError, ValueError) as exc:
            sys.exit(f"Cannot read client key: {exc}")
        added = authorize_client(args.keys, raw, args.name)
        print(f"{'Authorized' if added else 'Already authorized'}: {args.name} "
              f"({fingerprint(raw)}) in {args.keys / 'authorized_clients.txt'}")
        return

    try:
        passphrase = resolve_passphrase(args.keys, args.insecure_dev)
        server = SecureServer(args.host, args.port, args.keys, args.out,
                              Log("SERVER", "magenta", args.log_file), verbose=args.verbose,
                              passphrase=passphrase, allow_plaintext_key=args.insecure_dev,
                              suites=parse_suites(args.ciphers),
                              rekey=RekeyPolicy(args.rekey_bytes, args.rekey_records, args.rekey_seconds),
                              max_sessions=args.max_sessions, handshakes_per_minute=args.rate_limit)
        server.start()
    except (CryptoError, ValueError) as exc:
        sys.exit(f"Cannot start server: {exc}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.log.line("Shutting down.")
    finally:
        server.shutdown()


if __name__ == "__main__":
    main()
