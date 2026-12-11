#!/usr/bin/env python3
"""
Performance measurements (improvement E2).

    python benchmark.py            # record layer + 1, 10, 100 MB transfers
    python benchmark.py --quick    # skips the 100 MB transfer

Measures
  A. AES-256-GCM record layer: encrypt (seal) and decrypt+verify (open) speed
     and the size overhead of headers, tag and 256-byte length padding
  B. end-to-end encrypted file transfer over a real TCP socket on localhost
     (handshake excluded; includes hashing, encryption, network, decryption,
     verification and writing the file on the server)

Results are printed and saved to evidence/benchmark_results.md.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import platform
import tempfile
import threading
import time
from pathlib import Path

import cryptography

from securechat.client_core import SecureClient, load_client_identity
from securechat.crypto_engine import (
    HEADER,
    NONCE_PREFIX_C2S,
    SUITE_AES_GCM,
    SUITE_CHACHA20,
    TAG_SIZE,
    RecordCipher,
    authorize_client,
    suite_name,
)
from securechat.display import Log
from server import SecureServer

BASE = Path(__file__).resolve().parent
MB = 1024 * 1024


def record_layer(size: int, total: int, suite: int = SUITE_AES_GCM) -> tuple[float, float, float]:
    """Returns (seal MB/s, open MB/s, wire bytes per plaintext byte)."""
    key = os.urandom(32)
    tx, rx = RecordCipher(key, NONCE_PREFIX_C2S, suite), RecordCipher(key, NONCE_PREFIX_C2S, suite)
    msg = os.urandom(size)
    n = max(1, total // size)
    t = time.perf_counter()
    wires = [tx.seal(1, msg).wire for _ in range(n)]
    seal = n * size / MB / (time.perf_counter() - t)
    t = time.perf_counter()
    for w in wires:
        rx.open(w)
    opn = n * size / MB / (time.perf_counter() - t)
    return seal, opn, (len(wires[0]) + 4) / size


def transfer(size_mb: int, tmp: Path, port: int, pub: Path,
             suite: int = SUITE_AES_GCM) -> tuple[float, float, bool]:
    src = tmp / f"bench_{size_mb}MB.bin"
    with open(src, "wb") as fh:
        for _ in range(size_mb):
            fh.write(os.urandom(MB))
    client = SecureClient("127.0.0.1", port, pub, client_key_dir=tmp / "client", suites=(suite,))
    client.connect()
    t = time.perf_counter()
    reply = client.send_file(src)
    elapsed = time.perf_counter() - t
    client.close()
    ok = reply["sha256"] == hashlib.sha256(src.read_bytes()).hexdigest()
    src.unlink()
    return elapsed, size_mb / elapsed, ok


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--quick", action="store_true", help="skip the 100 MB transfer")
    args = ap.parse_args()

    out = [
        "# Benchmark results",
        "",
        f"- Machine: {platform.system()} {platform.release()}, {platform.machine()}, "
        f"{os.cpu_count()} logical CPUs ({platform.processor() or 'unknown CPU'})",
        f"- Python {platform.python_version()}, cryptography {cryptography.__version__} "
        f"(OpenSSL backend, AES-NI when the CPU supports it)",
        f"- Date: {time.strftime('%Y-%m-%d %H:%M')}",
        "",
        "## A. Record layer for both negotiable cipher suites "
        "(8 MB of data for 64 B records, 64 MB for the others)",
        "",
        "| Cipher suite | Record size | Encrypt (MB/s) | Decrypt + verify (MB/s) | Wire bytes per plaintext byte |",
        "| --- | --- | --- | --- | --- |",
    ]
    for suite in (SUITE_AES_GCM, SUITE_CHACHA20):
        for size in (64, 1024, 16 * 1024, 64 * 1024):
            seal, opn, ratio = record_layer(size, 64 * MB if size >= 1024 else 8 * MB, suite)
            label = f"{size} B" if size < 1024 else f"{size // 1024} KiB"
            out.append(f"| {suite_name(suite)} | {label} | {seal:,.0f} | {opn:,.0f} | {ratio:.3f} |")
    out += [
        "",
        f"Overhead per record: 4-byte length frame + {HEADER.size}-byte header + {TAG_SIZE}-byte tag "
        "+ padding to the next 256-byte bucket. It dominates tiny messages and is under 0.5% for "
        "64 KiB file chunks.",
        "",
        "## B. End-to-end encrypted file transfer over TCP (localhost)",
        "",
        "| Cipher suite | File size | Time (s) | Throughput (MB/s) | SHA-256 verified by server |",
        "| --- | --- | --- | --- | --- |",
    ]
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        server = SecureServer("127.0.0.1", 0, tmp / "keys", tmp / "out", Log("S", quiet=True),
                              allow_plaintext_key=True)
        server.start()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        ident = load_client_identity(tmp / "client")
        authorize_client(tmp / "keys", ident.public_key().public_bytes_raw(), "bench")
        for suite in (SUITE_AES_GCM, SUITE_CHACHA20):
            for mb in (1, 10) if args.quick else (1, 10, 100):
                elapsed, rate, ok = transfer(mb, tmp, server.port, tmp / "keys" / "server_identity.pub", suite)
                out.append(f"| {suite_name(suite)} | {mb} MB | {elapsed:.2f} | {rate:,.1f} | "
                           f"{'yes' if ok else 'NO'} |")
        server.shutdown()
    out += ["", "Localhost removes real network delay, so part B measures the cost of the "
            "software itself: hashing, encryption, framing, decryption and disk writes."]

    text = "\n".join(out) + "\n"
    (BASE / "evidence").mkdir(exist_ok=True)
    (BASE / "evidence" / "benchmark_results.md").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
