#!/usr/bin/env python3
"""
Wire capture evidence (improvement U1): prove that only ciphertext crosses the network.

    python tools/wire_capture.py

A transparent TCP "wire tap" is placed between a real client and a real
server. The tap has NO keys - it simply forwards and records every byte, like
an eavesdropper on the network. Afterwards the tool:

  1. writes evidence/wire_capture.pcap  - open it in Wireshark
     (Analyze > Follow > TCP Stream shows only random-looking bytes)
  2. searches every captured byte for the known plaintext   -> expected 0 hits
  3. checks the ciphertext the client logged appears on the wire byte-for-byte
  4. measures byte entropy (ciphertext ~ 8 bits/byte, English text ~ 4.5)
  5. writes evidence/wire_capture_report.txt (+ a PNG of it if Pillow is installed)

The pcap is reconstructed from the tapped byte stream (synthetic IPv4/TCP
headers with valid checksums, real ports and payloads) because capturing
loopback traffic on Windows needs Npcap/Wireshark; README explains how to do
the same capture live with Wireshark.
"""
from __future__ import annotations

import math
import random
import socket
import struct
import sys
import threading
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from securechat.client_core import SecureClient, load_client_identity  # noqa: E402
from securechat.crypto_engine import authorize_client  # noqa: E402
from securechat.display import Log, hexstr  # noqa: E402
from securechat.protocol import LENGTH, MAGIC  # noqa: E402
from server import SecureServer  # noqa: E402

EVID = ROOT / "evidence"
SECRET_MESSAGE = "TOP SECRET: launch code 4471-ZULU, meet at gate 7 at 23:00."
SAMPLE = ROOT / "samples" / "secret_report.txt"


# ---------------------------------------------------------------------------
# The tap: a man-in-the-middle that only listens
# ---------------------------------------------------------------------------
class WireTap:
    def __init__(self, target_port: int):
        self.target_port = target_port
        self.events: list[tuple[float, str, bytes]] = []     # (time, 'c2s'|'s2c', bytes)
        self.client_port = 0
        self._lock = threading.Lock()
        self._threads: list[threading.Thread] = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]

    def _pump(self, src: socket.socket, dst: socket.socket, direction: str) -> None:
        while True:
            try:
                data = src.recv(65536)
            except OSError:
                data = b""
            if not data:
                break
            with self._lock:
                self.events.append((time.time(), direction, data))
            dst.sendall(data)
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def accept_one(self) -> None:
        conn, addr = self.sock.accept()
        self.client_port = addr[1]
        upstream = socket.create_connection(("127.0.0.1", self.target_port))
        for args in ((conn, upstream, "c2s"), (upstream, conn, "s2c")):
            t = threading.Thread(target=self._pump, args=args, daemon=True)
            t.start()
            self._threads.append(t)

    def wait(self) -> None:
        for t in self._threads:
            t.join(10)

    def stream(self, direction: str) -> bytes:
        return b"".join(d for _, k, d in self.events if k == direction)


# ---------------------------------------------------------------------------
# pcap writer (LINKTYPE_RAW = IPv4 packets, valid IP + TCP checksums)
# ---------------------------------------------------------------------------
def _csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f">{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def _packet(src_port: int, dst_port: int, seq: int, ack: int, flags: int, payload: bytes,
            ident: int) -> bytes:
    ip = b"\x7f\x00\x00\x01"
    tcp = struct.pack(">HHIIBBHHH", src_port, dst_port, seq, ack, 5 << 4, flags, 65535, 0, 0)
    pseudo = ip + ip + struct.pack(">BBH", 0, 6, len(tcp) + len(payload))
    c = _csum(pseudo + tcp + payload)
    tcp = tcp[:16] + struct.pack(">H", c) + tcp[18:]
    total = 20 + len(tcp) + len(payload)
    iph = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, ident & 0xFFFF, 0x4000, 64, 6, 0, ip, ip)
    iph = iph[:10] + struct.pack(">H", _csum(iph)) + iph[12:]
    return iph + tcp + payload


def write_pcap(path: Path, tap: WireTap, server_port: int) -> int:
    SYN, ACK, PSH, FIN = 0x02, 0x10, 0x08, 0x01
    cport, sport = tap.client_port, server_port
    rnd = random.Random(7)
    seq = {"c2s": rnd.randrange(1 << 31), "s2c": rnd.randrange(1 << 31)}
    t0 = tap.events[0][0] - 0.001 if tap.events else time.time()
    pkts: list[tuple[float, bytes]] = []
    ident = [1]

    def add(ts, direction, flags, payload=b""):
        other = "s2c" if direction == "c2s" else "c2s"
        sp, dp = (cport, sport) if direction == "c2s" else (sport, cport)
        ack = seq[other] if flags & ACK else 0
        pkts.append((ts, _packet(sp, dp, seq[direction], ack, flags, payload, ident[0])))
        ident[0] += 1
        seq[direction] = (seq[direction] + len(payload) + (1 if flags & (SYN | FIN) else 0)) % (1 << 32)

    add(t0, "c2s", SYN)
    add(t0, "s2c", SYN | ACK)
    add(t0, "c2s", ACK)
    for ts, direction, data in tap.events:
        for i in range(0, len(data), 1400):                  # MSS-sized segments
            add(ts, direction, PSH | ACK, data[i:i + 1400])
    tend = (tap.events[-1][0] if tap.events else t0) + 0.001
    add(tend, "c2s", FIN | ACK)
    add(tend, "s2c", FIN | ACK)
    add(tend, "c2s", ACK)

    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        for ts, p in pkts:
            fh.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(p), len(p)) + p)
    return len(pkts)


# ---------------------------------------------------------------------------
def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def split_frames(stream: bytes) -> list[bytes]:
    frames, i = [], 0
    while i + 4 <= len(stream):
        (n,) = LENGTH.unpack_from(stream, i)
        frames.append(stream[i + 4:i + 4 + n])
        i += 4 + n
    return frames


def main() -> None:
    EVID.mkdir(exist_ok=True)
    quiet = Log("SERVER", quiet=True)
    server = SecureServer("127.0.0.1", 0, ROOT / "demo_keys", ROOT / "server_received", quiet,
                          allow_plaintext_key=True)
    server.start()
    threading.Thread(target=server.serve_forever, daemon=True).start()

    tap = WireTap(server.port)
    threading.Thread(target=tap.accept_one, daemon=True).start()

    logged = []                                   # records the client says it sent

    def on_event(kind, data):
        if kind == "sent":
            logged.append(data["record"])

    ckeys = ROOT / "demo_client_keys"
    ident = load_client_identity(ckeys)
    authorize_client(ROOT / "demo_keys", ident.public_key().public_bytes_raw(), "alice")
    client = SecureClient("127.0.0.1", tap.port, ROOT / "demo_keys" / "server_identity.pub", on_event,
                          client_key_dir=ckeys)
    client.connect()
    client.send_text(SECRET_MESSAGE)
    client.send_file(SAMPLE)
    client.close()
    tap.wait()
    server.shutdown()

    c2s, s2c = tap.stream("c2s"), tap.stream("s2c")
    everything = c2s + s2c
    pcap = EVID / "wire_capture.pcap"
    n_pkts = write_pcap(pcap, tap, server.port)

    sample_text = SAMPLE.read_text(encoding="utf-8")
    needles = {
        "the secret message": SECRET_MESSAGE,
        "'TOP SECRET'": "TOP SECRET",
        "'4471-ZULU'": "4471-ZULU",
        "file header 'CONFIDENTIAL'": "CONFIDENTIAL",
        "vault code '7341-ALPHA-9902'": "7341-ALPHA-9902",
        "file name 'secret_report.txt'": "secret_report.txt",
        "any 12-char run of the file": sample_text[200:212],
    }
    frames = split_frames(c2s)
    records = frames[2:]                           # frame 0 = ClientHello, 1 = ClientAuth
    found = sum(1 for r in logged if r.wire in records)

    lines = [
        "WIRE CAPTURE REPORT - what an eavesdropper on the network sees",
        "=" * 66,
        f"Tap position          : between client (port {tap.client_port}) and server (port {server.port})",
        f"Bytes captured        : {len(c2s)} client->server, {len(s2c)} server->client",
        f"Frames client->server : {len(frames)} (ClientHello + ClientAuth + {len(records)} encrypted records)",
        f"pcap written          : evidence/{pcap.name} ({n_pkts} TCP packets) - open in Wireshark",
        "",
        "1. Plaintext search over every captured byte (expected: 0 hits)",
    ]
    for label, needle in needles.items():
        hits = everything.count(needle.encode())
        lines.append(f"   {label:<34}: {hits} hit(s)  {'OK - not visible' if hits == 0 else 'LEAK!'}")
    lines += [
        "",
        "2. Ciphertext the client logged vs bytes on the wire",
        f"   {found} of {len(logged)} logged records found on the wire byte-for-byte",
        "",
        "3. Byte entropy (8.00 = perfectly random)",
        f"   encrypted records on the wire : {entropy(b''.join(records)):.2f} bits/byte",
        f"   original secret_report.txt    : {entropy(SAMPLE.read_bytes()):.2f} bits/byte",
        "",
        "4. The only unencrypted bytes are the public handshake values:",
        f"   ClientHello : {hexstr(frames[0], 20)}   ('{MAGIC.decode()}' + cipher suites + X25519 key + random)",
        f"   ClientAuth  : {hexstr(frames[1], 20)}   (client Ed25519 public key + signature)",
        "",
        "5. First record on the wire (TEXT message, as the eavesdropper sees it):",
        f"   {hexstr(records[0], 64)}",
    ]
    report = "\n".join(lines)
    (EVID / "wire_capture_report.txt").write_text(report + "\n", encoding="utf-8")
    print(report)

    try:
        sys.path.insert(0, str(ROOT / "tools"))
        from capture_evidence import render
        render(EVID / "wire_capture_report.txt", EVID / "04_wire_capture.png",
               "python tools/wire_capture.py   (eavesdropper's view of the connection)")
    except ImportError:
        print("(Pillow not installed - skipped the PNG)")


if __name__ == "__main__":
    main()
