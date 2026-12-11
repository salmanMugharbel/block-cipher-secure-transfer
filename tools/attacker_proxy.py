#!/usr/bin/env python3
"""
Man-in-the-middle attacker proxy (improvement U2).

The proxy sits on the network path between a real client and the real server.
It has NO keys. It parses the length-prefixed frames, prints everything an
attacker can see, and can attack the traffic ON THE NETWORK (instead of the
client simulating the attack itself):

    python tools/attacker_proxy.py --listen 6060 --target 5050 --attack flip:0
    python client.py --port 6060 --message "Transfer $100 to Alice"

Attacks (client -> server direction, N = encrypted record number, 0 = first):
    flip:N        flip one ciphertext bit of record N          -> integrity check fails
    replay:N      deliver record N twice                       -> replay detected
    drop:N        silently drop record N                       -> sequence gap detected
    reorder:N     swap records N and N+1                       -> reorder detected
    downgrade     remove AES-256-GCM from the client's cipher  -> signed transcript breaks,
                  offer in the ClientHello                        client aborts the handshake
    none          only eavesdrop (default)
    --search TEXT reports whether TEXT ever appeared in clear on the wire
"""
from __future__ import annotations

import argparse
import socket
import struct
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from securechat.crypto_engine import HEADER, SUITE_AES_GCM, suite_name  # noqa: E402
from securechat.display import Log, hexstr  # noqa: E402
from securechat.protocol import MAGIC, REJECT, record_name  # noqa: E402

LENGTH = struct.Struct(">I")


def _recv_exact(sock: socket.socket, n: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < n:
        try:
            part = sock.recv(n - len(buf))
        except OSError:
            return None
        if not part:
            return None
        buf += part
    return bytes(buf)


def read_frame(sock: socket.socket) -> bytes | None:
    head = _recv_exact(sock, 4)
    if head is None:
        return None
    (n,) = LENGTH.unpack(head)
    return _recv_exact(sock, n) if n else b""


class AttackerProxy:
    def __init__(self, target_port: int, attack: str = "none", listen_port: int = 0,
                 target_host: str = "127.0.0.1", log: Log | None = None, search: str | None = None):
        self.target = (target_host, target_port)
        self.attack, _, arg = attack.partition(":")
        self.arg = int(arg) if arg else 0
        if self.attack not in ("none", "flip", "replay", "drop", "reorder", "downgrade"):
            raise ValueError(f"unknown attack {attack!r}")
        self.log = log or Log("ATTACKER", "red")
        self.search = search
        self.wire = bytearray()                     # everything seen, both directions
        self.attacks_done: list[str] = []
        self._lock = threading.Lock()
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", listen_port))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()

    # ------------------------------------------------------------------
    def start(self) -> AttackerProxy:
        threading.Thread(target=self.serve_forever, daemon=True).start()
        return self

    def serve_forever(self) -> None:
        self.sock.settimeout(0.5)
        while not self._stop.is_set():
            try:
                client, _ = self.sock.accept()
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                break
            threading.Thread(target=self._session, args=(client,), daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        self.sock.close()

    def plaintext_seen(self, text: str) -> int:
        with self._lock:
            return bytes(self.wire).count(text.encode())

    # ------------------------------------------------------------------
    def _session(self, client: socket.socket) -> None:
        try:
            server = socket.create_connection(self.target, timeout=30)
        except OSError as exc:
            self.log.line(f"cannot reach server {self.target}: {exc}", "red")
            client.close()
            return
        client.settimeout(30)
        self.log.line(f"intercepting a new connection -> forwarding to {self.target[0]}:{self.target[1]}",
                      "bold")
        t = threading.Thread(target=self._pump, args=(server, client, "s2c"), daemon=True)
        t.start()
        self._pump(client, server, "c2s")
        t.join(30)
        for s in (client, server):          # both directions finished: close (TCP half-close before)
            s.close()
        if self.search:
            hits = self.plaintext_seen(self.search)
            self.log.line(f"connection finished - plaintext {self.search!r} seen on the wire: {hits} time(s)"
                          f"{'  (encryption hid it)' if hits == 0 else '  LEAK!'}",
                          "green" if hits == 0 else "red", "bold")

    def _describe(self, direction: str, idx: int, frame: bytes) -> str:
        arrow = "CLIENT -> SERVER" if direction == "c2s" else "SERVER -> CLIENT"
        if frame.startswith(REJECT):
            what = f"REJECT frame (plaintext): {frame.decode(errors='replace')}"
        elif direction == "c2s" and idx == 0:
            n = frame[4] if len(frame) > 4 else 0
            offered = ", ".join(suite_name(x) for x in frame[5:5 + n])
            what = f"ClientHello '{frame[:4].decode(errors='replace')}', offers [{offered}] + X25519 key + random"
        elif direction == "c2s" and idx == 1:
            what = "ClientAuth: client identity key + Ed25519 signature"
        elif direction == "s2c" and idx == 0:
            what = f"ServerHello: chose {suite_name(frame[0])} + X25519 key + random + signature"
        elif len(frame) >= HEADER.size:
            rtype, seq = HEADER.unpack_from(frame)
            what = (f"encrypted record type={record_name(rtype)} seq={seq}, "
                    f"{len(frame) - HEADER.size - 16} ciphertext bytes: {hexstr(frame[HEADER.size:], 12)}")
        else:
            what = f"{hexstr(frame, 16)}"
        return f"[{arrow} #{idx}] {len(frame) + 4:>6} B  {what}"

    def _pump(self, src: socket.socket, dst: socket.socket, direction: str) -> None:
        """Forward frames src -> dst. Like a real TCP relay it half-closes:
        when src ends, only dst's sending side is shut down, so data still
        flowing the other way (e.g. the server's ERROR record) arrives."""
        idx = 0
        held: bytes | None = None             # for reorder
        dst_ok = True
        while True:
            frame = read_frame(src)
            if frame is None:
                break
            with self._lock:
                self.wire += frame
            self.log.line(self._describe(direction, idx, frame), "dim" if direction == "s2c" else ())
            out = [frame]
            if direction == "c2s":
                out = self._attack(idx, frame)
                if self.attack == "reorder" and idx - 2 == self.arg:
                    held, out = frame, []
                elif held is not None:
                    out = out + [held]
                    held = None
            if dst_ok:
                try:
                    for f in out:
                        dst.sendall(LENGTH.pack(len(f)) + f)
                except OSError:
                    dst_ok = False            # keep reading src so it is not reset
            idx += 1
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def _attack(self, idx: int, frame: bytes) -> list[bytes]:
        rec = idx - 2                          # frames 0 and 1 are the handshake
        a = self.attack
        if a == "downgrade" and idx == 0 and frame.startswith(MAGIC):
            n = frame[4]
            suites = [x for x in frame[5:5 + n] if x != SUITE_AES_GCM]
            if suites and len(suites) < n:
                new = MAGIC + bytes([len(suites), *suites]) + frame[5 + n:]
                self._did(f"DOWNGRADE: removed AES-256-GCM from the ClientHello offer "
                          f"(now [{', '.join(suite_name(x) for x in suites)}])")
                return [new]
        if rec == self.arg and rec >= 0:
            if a == "flip":
                tampered = bytearray(frame)
                tampered[HEADER.size] ^= 0x01
                self._did(f"FLIP: changed 1 bit of record {rec}'s ciphertext before forwarding")
                return [bytes(tampered)]
            if a == "replay":
                self._did(f"REPLAY: forwarded record {rec} TWICE")
                return [frame, frame]
            if a == "drop":
                self._did(f"DROP: record {rec} was silently removed")
                return []
            if a == "reorder":
                self._did(f"REORDER: holding record {rec} and sending it after record {rec + 1}")
        return [frame]

    def _did(self, text: str) -> None:
        self.attacks_done.append(text)
        self.log.line(f"!!! ATTACK - {text}", "red", "bold")


def main() -> None:
    ap = argparse.ArgumentParser(description="man-in-the-middle attacker proxy (no keys)")
    ap.add_argument("--listen", type=int, default=6060, help="port the client connects to")
    ap.add_argument("--target", type=int, default=5050, help="real server port")
    ap.add_argument("--target-host", default="127.0.0.1")
    ap.add_argument("--attack", default="none", help="none | flip:N | replay:N | drop:N | reorder:N | downgrade")
    ap.add_argument("--search", help="plaintext to look for on the wire")
    args = ap.parse_args()
    proxy = AttackerProxy(args.target, args.attack, args.listen, args.target_host, search=args.search)
    proxy.log.rule(f"ATTACKER PROXY  127.0.0.1:{proxy.port} -> {args.target_host}:{args.target}  "
                   f"attack={args.attack}")
    try:
        proxy.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if args.search:
            hits = proxy.plaintext_seen(args.search)
            proxy.log.line(f"plaintext {args.search!r} seen on the wire: {hits} time(s)",
                           "green" if hits == 0 else "red")
        proxy.stop()


if __name__ == "__main__":
    main()
