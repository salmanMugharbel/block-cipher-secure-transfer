#!/usr/bin/env python3
"""
Block cipher vs stream cipher - comparison on the CLIENT side
==============================================================

    python comparison/compare_ciphers.py            # full run (about 1 minute)
    python comparison/compare_ciphers.py --quick    # smaller data sizes

The previous project encrypted client data with the AES block cipher. This
program compares it with a stream cipher (ChaCha20) on the three things the
task asks for:

  1. SPEED       - encryption / decryption throughput for small and large data,
                   plus a real client -> server file transfer over TCP
  2. MEMORY      - ciphertext size (padding, IV, tag), RAM used by the client,
                   and how much data must be buffered before output appears
  3. RELIABILITY - what happens to the data when bits are flipped, bytes are
                   lost, an attacker edits the message, or a nonce is reused

Ciphers compared (all with 256-bit keys, from the `cryptography` package):

  block  : AES-256-CBC         (classic block-cipher mode, PKCS#7 padding)
  block  : AES-256-GCM         (the mode used in the previous project, AEAD)
  stream : ChaCha20            (pure stream cipher)
  stream : ChaCha20-Poly1305   (stream cipher + MAC, AEAD - used in TLS 1.3)

Results are printed and saved to comparison/results/ (JSON + text log); the
charts are drawn by make_charts.py.
"""
from __future__ import annotations

import argparse
import gc
import hashlib
import json
import os
import platform
import socket
import struct
import sys
import threading
import time
import tracemalloc
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import cryptography
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
KiB, MiB = 1024, 1024 * 1024


# ==========================================================================
# The four ciphers behind one common interface
# ==========================================================================
@dataclass
class CipherSpec:
    name: str
    family: str            # "block" or "stream"
    authenticated: bool
    unit: int              # smallest piece of data the cipher works on (bytes)
    nonce_len: int
    tag_len: int
    encrypt: Callable[[bytes, bytes, bytes], bytes]   # (key, nonce, plaintext) -> ciphertext
    decrypt: Callable[[bytes, bytes, bytes], bytes]   # (key, nonce, ciphertext) -> plaintext
    encryptor: Callable[[bytes, bytes], object] | None = None   # incremental API

    def wire(self, key: bytes, nonce: bytes, pt: bytes) -> bytes:
        """What the client really sends: nonce/IV || ciphertext (|| tag)."""
        return nonce + self.encrypt(key, nonce, pt)


def _cbc_enc(key: bytes, iv: bytes, pt: bytes) -> bytes:
    p = padding.PKCS7(128).padder()
    data = p.update(pt) + p.finalize()
    e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return e.update(data) + e.finalize()


def _cbc_dec(key: bytes, iv: bytes, ct: bytes) -> bytes:
    d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    data = d.update(ct) + d.finalize()          # ValueError if len % 16 != 0
    u = padding.PKCS7(128).unpadder()
    return u.update(data) + u.finalize()        # ValueError on bad padding


def _cbc_raw_dec(key: bytes, iv: bytes, ct: bytes) -> bytes:
    """CBC decryption WITHOUT removing padding (to look at damaged data)."""
    d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return d.update(ct) + d.finalize()


def _chacha_enc(key: bytes, nonce: bytes, data: bytes) -> bytes:
    e = Cipher(algorithms.ChaCha20(key, nonce), mode=None).encryptor()
    return e.update(data) + e.finalize()


def _gcm_enc(key: bytes, n: bytes, pt: bytes) -> bytes:
    return AESGCM(key).encrypt(n, pt, None)


def _gcm_dec(key: bytes, n: bytes, ct: bytes) -> bytes:
    return AESGCM(key).decrypt(n, ct, None)


def _cp_enc(key: bytes, n: bytes, pt: bytes) -> bytes:
    return ChaCha20Poly1305(key).encrypt(n, pt, None)


def _cp_dec(key: bytes, n: bytes, ct: bytes) -> bytes:
    return ChaCha20Poly1305(key).decrypt(n, ct, None)


CIPHERS: list[CipherSpec] = [
    CipherSpec("AES-256-CBC", "block", False, 16, 16, 0, _cbc_enc, _cbc_dec,
               lambda k, n: Cipher(algorithms.AES(k), modes.CBC(n)).encryptor()),
    CipherSpec("ChaCha20", "stream", False, 1, 16, 0, _chacha_enc, _chacha_enc,
               lambda k, n: Cipher(algorithms.ChaCha20(k, n), mode=None).encryptor()),
    CipherSpec("AES-256-GCM", "block", True, 16, 12, 16, _gcm_enc, _gcm_dec,
               lambda k, n: Cipher(algorithms.AES(k), modes.GCM(n)).encryptor()),
    CipherSpec("ChaCha20-Poly1305", "stream", True, 1, 12, 16, _cp_enc, _cp_dec, None),
]
BY_NAME = {c.name: c for c in CIPHERS}


# ==========================================================================
# Console output (also copied into a log file for the screenshots)
# ==========================================================================
class Out:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def __call__(self, text: str = "") -> None:
        print(text)
        sys.stdout.flush()
        self.lines.append(text)

    def rule(self, title: str) -> None:
        self("")
        self("=" * 92)
        self(f"  {title}")
        self("=" * 92)

    def table(self, header: list[str], rows: list[list[str]]) -> None:
        widths = [max(len(str(r[i])) for r in [header, *rows]) for i in range(len(header))]
        fmt = "  " + " | ".join(f"{{:<{w}}}" for w in widths)
        self(fmt.format(*header))
        self("  " + "-+-".join("-" * w for w in widths))
        for r in rows:
            self(fmt.format(*[str(x) for x in r]))


out = Out()


def fresh(spec: CipherSpec) -> tuple[bytes, bytes]:
    return os.urandom(32), os.urandom(spec.nonce_len)


def size_label(n: int) -> str:
    if n >= MiB:
        return f"{n // MiB} MiB"
    if n >= KiB:
        return f"{n // KiB} KiB"
    return f"{n} B"


# ==========================================================================
# 1. SPEED
# ==========================================================================
def bench(fn: Callable[[], object], data_bytes: int, min_time: float) -> float:
    """Best-of-3 throughput in MB/s; each round repeats fn for >= min_time s."""
    best = 0.0
    for _ in range(3):
        n, t0 = 0, time.perf_counter()
        while True:
            fn()
            n += 1
            dt = time.perf_counter() - t0
            if dt >= min_time:
                break
        best = max(best, n * data_bytes / MiB / dt)
    return best


def test_speed(sizes: list[int], min_time: float) -> dict:
    out.rule("TEST 1 - SPEED: encryption and decryption throughput on the client (MB/s, higher = better)")
    res: dict = {}
    rows = []
    for size in sizes:
        msg = os.urandom(size)
        row = [size_label(size)]
        for c in CIPHERS:
            key, nonce = fresh(c)
            ct = c.encrypt(key, nonce, msg)
            enc = bench(lambda: c.encrypt(key, nonce, msg), size, min_time)
            dec = bench(lambda: c.decrypt(key, nonce, ct), size, min_time)
            res.setdefault(c.name, {})[size] = {"encrypt": enc, "decrypt": dec}
            row.append(f"{enc:8,.0f} / {dec:8,.0f}")
        rows.append(row)
    out.table(["Data size"] + [f"{c.name} enc/dec" for c in CIPHERS], rows)

    # small-message rate (chat messages typed on the client)
    out("")
    out("  Small messages (64 B chat message): encryptions per second")
    msg = os.urandom(64)
    ops = {}
    for c in CIPHERS:
        key, nonce = fresh(c)
        n, t0 = 0, time.perf_counter()
        while time.perf_counter() - t0 < min_time * 2:
            c.encrypt(key, nonce, msg)
            n += 1
        ops[c.name] = n / (time.perf_counter() - t0)
        out(f"    {c.name:<18} {ops[c.name]:>12,.0f} messages/s   "
            f"({1e6 / ops[c.name]:.2f} microseconds each)")
    out("")
    out("  NOTE: this CPU has AES hardware instructions (AES-NI), so AES runs in silicon.")
    out("  ChaCha20 is pure software (SIMD) and is the faster choice on CPUs WITHOUT AES-NI")
    out("  (phones, routers, IoT clients) - see the software-only check below.")
    return {"throughput": res, "small_msg_ops": ops}


def test_software_only() -> dict:
    """Pure-Python implementations: no hardware help for either cipher.

    This shows the *algorithmic* cost on a client CPU that has no AES-NI.
    Both are textbook implementations of the real algorithms.
    """
    out.rule("TEST 1b - SPEED without hardware acceleration (pure-Python AES vs ChaCha20, same 64 KiB)")
    sys.path.insert(0, str(HERE.parent))
    import aes_explained as ax  # the from-scratch AES of the previous project

    def chacha_block(key: bytes, counter: int, nonce: bytes) -> bytes:
        def rotl(v: int, c: int) -> int:
            return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))

        def qr(s: list[int], a: int, b: int, c: int, d: int) -> None:
            s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ^ s[a], 16)  # noqa: E702
            s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ^ s[c], 12)  # noqa: E702
            s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ^ s[a], 8)   # noqa: E702
            s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ^ s[c], 7)   # noqa: E702

        init = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574,
                *struct.unpack("<8I", key), counter, *struct.unpack("<3I", nonce)]
        s = init[:]
        for _ in range(10):
            qr(s, 0, 4, 8, 12); qr(s, 1, 5, 9, 13); qr(s, 2, 6, 10, 14); qr(s, 3, 7, 11, 15)  # noqa: E702
            qr(s, 0, 5, 10, 15); qr(s, 1, 6, 11, 12); qr(s, 2, 7, 8, 13); qr(s, 3, 4, 9, 14)  # noqa: E702
        return struct.pack("<16I", *[(x + y) & 0xFFFFFFFF for x, y in zip(s, init)])

    # self-check against RFC 8439 section 2.3.2 test vector
    k = bytes(range(32))
    n = bytes.fromhex("000000090000004a00000000")
    assert chacha_block(k, 1, n).hex().startswith("10f1e7e4d13b5915500fdd1fa32071c4"), "ChaCha20 KAT failed"
    # and against the library: keystream of the pure-Python version == library ChaCha20
    lib = _chacha_enc(k, struct.pack("<I", 1) + n, bytes(64))
    assert lib == chacha_block(k, 1, n), "pure-Python ChaCha20 differs from library"

    size = 64 * KiB
    data = os.urandom(size)
    key = os.urandom(32)
    rks = ax.expand_key(key)                          # key schedule done ONCE (fair comparison)

    def aes_block(block: bytes) -> bytes:             # same steps as ax.encrypt_block
        s = ax.add_round_key(list(block), rks[0])
        for rnd in range(1, 14):
            s = ax.add_round_key(ax.mix_columns(ax.shift_rows(ax.sub_bytes(s))), rks[rnd])
        return bytes(ax.add_round_key(ax.shift_rows(ax.sub_bytes(s)), rks[14]))

    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    assert aes_block(data[:16]) == e.update(data[:16]), "pure-Python AES differs from library"

    t0 = time.perf_counter()
    for i in range(0, size, 16):                      # AES: one 16-byte block at a time
        aes_block(data[i:i + 16])
    t_aes = time.perf_counter() - t0

    t0 = time.perf_counter()
    nonce = os.urandom(12)
    for i in range(0, size, 64):                      # ChaCha20: one 64-byte keystream block
        ks = chacha_block(key, i // 64, nonce)
        bytes(a ^ b for a, b in zip(data[i:i + 64], ks))
    t_cc = time.perf_counter() - t0

    res = {"AES-256 (pure Python)": size / KiB / t_aes, "ChaCha20 (pure Python)": size / KiB / t_cc}
    out.table(["Implementation", "Time for 64 KiB (s)", "Speed (KiB/s)"],
              [["AES-256, from scratch (aes_explained.py)", f"{t_aes:.2f}", f"{res['AES-256 (pure Python)']:.1f}"],
               ["ChaCha20, from scratch (RFC 8439, verified)", f"{t_cc:.2f}", f"{res['ChaCha20 (pure Python)']:.1f}"]])
    ratio = t_aes / t_cc
    out("")
    out(f"  Without hardware help ChaCha20 is {ratio:.1f}x FASTER than AES: it only uses add, rotate and XOR,")
    out("  while AES needs S-box look-ups and GF(2^8) multiplications in every one of its 14 rounds.")
    res["ratio_chacha_over_aes"] = ratio
    return res


# ==========================================================================
# 2. MEMORY
# ==========================================================================
def test_memory(file_mb: int) -> dict:
    out.rule("TEST 2 - MEMORY: ciphertext size, client RAM and buffering")
    res: dict = {}

    # 2a. Size on the wire
    out("  2a. Bytes sent on the network for one message (nonce/IV + ciphertext + tag)")
    sizes = [1, 15, 16, 17, 100, 1000, 64 * KiB]
    rows, wire = [], {}
    for n in sizes:
        row = [size_label(n)]
        for c in CIPHERS:
            key, nonce = fresh(c)
            w = len(c.wire(key, nonce, os.urandom(n)))
            wire.setdefault(c.name, {})[n] = w
            row.append(f"{w:>6} (+{w - n})")
        rows.append(row)
    out.table(["Plaintext"] + [c.name for c in CIPHERS], rows)
    out("")
    out("  Block cipher (CBC) must PAD the last block to 16 bytes: 1 B -> 16 B, 16 B -> 32 B (a full")
    out("  extra block). The stream cipher ciphertext is always EXACTLY as long as the plaintext.")
    res["wire_bytes"] = wire

    # 2b. Buffering: how much input before any ciphertext comes out?
    out("")
    out("  2b. Buffering - client types 'HELLO' one key press at a time (incremental encryptor):")
    buf = {}
    for c in CIPHERS:
        if c.encryptor is None:
            out(f"    {c.name:<18} one-shot API only (encrypts a complete message)")
            continue
        key, nonce = fresh(c)
        e = c.encryptor(key, nonce)
        produced = [len(e.update(ch.encode())) for ch in "HELLO"]
        buf[c.name] = produced
        out(f"    {c.name:<18} bytes of ciphertext after each key press: {produced}"
            f"  -> {'sent instantly' if all(produced) else 'held back until 16 bytes are collected'}")
    out("  A stream cipher can send every byte immediately; a CBC block cipher must buffer a whole")
    out("  16-byte block (or pad it), which adds latency and wire bytes for interactive data.")
    out("  (AES-GCM also outputs byte-by-byte, because GCM runs AES in COUNTER mode = as a stream.)")
    res["buffering"] = buf

    # 2c. Client RAM to encrypt a file: whole file in memory vs 64 KiB chunks
    out("")
    out(f"  2c. Peak client RAM (Python heap, tracemalloc) to encrypt a {file_mb} MiB file")
    data = os.urandom(file_mb * MiB)
    rows, ram = [], {}
    for c in CIPHERS:
        key, nonce = fresh(c)
        gc.collect()
        tracemalloc.start()
        ct = c.encrypt(key, nonce, data)             # whole file at once
        whole = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        del ct
        gc.collect()
        tracemalloc.start()
        for i in range(0, len(data), 64 * KiB):      # record by record, like the project protocol
            c.encrypt(key, os.urandom(c.nonce_len), data[i:i + 64 * KiB])
        chunked = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        ram[c.name] = {"whole": whole, "chunked": chunked}
        rows.append([c.name, f"{whole / MiB:7.2f} MiB", f"{chunked / KiB:7.1f} KiB"])
    out.table(["Cipher", "Whole file at once", "64 KiB records"], rows)
    out("  Encrypting the whole file needs a full-size output buffer (plus a padded copy for CBC).")
    out("  Encrypting in records keeps client memory tiny for every cipher.")
    res["ram"] = ram

    # 2d. State / key material held in memory by each cipher
    out("")
    out("  2d. Internal state of the algorithm (from the specifications)")
    state = [
        ["AES-256 (block)", "32 B key -> 15 round keys = 240 B", "16 B block state",
         "+ 256 B S-box (+4 KiB T-tables in fast software)"],
        ["ChaCha20 (stream)", "32 B key used directly", "64 B state (16 words)", "no tables"],
    ]
    out.table(["Algorithm", "Key schedule", "Working state", "Look-up tables"], state)
    res["state"] = state
    return res


# ==========================================================================
# 3. RELIABILITY
# ==========================================================================
def diff_bytes(a: bytes, b: bytes) -> int:
    return sum(x != y for x, y in zip(a, b)) + abs(len(a) - len(b))


def test_reliability(trials: int) -> dict:
    out.rule("TEST 3 - RELIABILITY: what happens to the data when something goes wrong")
    res: dict = {}
    msg = bytes((i * 7 + 13) % 251 for i in range(4096))     # 4 KiB known message
    POS = 1000                                               # damaged position

    # 3a. One bit flipped in transit (noise on the line)
    out(f"  3a. ONE BIT flipped in ciphertext byte {POS} of a 4 KiB message (transmission noise)")
    rows, flip = [], {}
    for c in CIPHERS:
        key, nonce = fresh(c)
        ct = bytearray(c.encrypt(key, nonce, msg))
        ct[POS] ^= 0x01
        if c.authenticated:
            try:
                c.decrypt(key, nonce, bytes(ct))
                verdict, bad = "ACCEPTED (bad!)", -1
            except InvalidTag:
                verdict, bad = "REJECTED - tag check failed, error detected", 0
        else:
            pt = _cbc_raw_dec(key, nonce, bytes(ct))[:len(msg)] if c.name == "AES-256-CBC" \
                else c.decrypt(key, nonce, bytes(ct))
            bad = diff_bytes(pt, msg)
            verdict = "accepted silently - corrupted data delivered"
        flip[c.name] = {"bad_bytes": bad, "verdict": verdict}
        rows.append([c.name, "-" if bad <= 0 and c.authenticated else f"{bad} byte(s)", verdict])
    out.table(["Cipher", "Plaintext bytes damaged", "Result"], rows)
    out("  Block cipher CBC: 1 flipped bit destroys the WHOLE 16-byte block + 1 bit in the next one")
    out("  (error propagation). Stream cipher: exactly 1 bit wrong (no error propagation).")

    # 3b. One byte lost (synchronisation)
    out("")
    out(f"  3b. A byte is LOST in transit (byte {POS} deleted) - can the receiver resynchronise?")
    rows, loss = [], {}
    for c in CIPHERS:
        key, nonce = fresh(c)
        ct = c.encrypt(key, nonce, msg)
        total = len(msg) - 1
        if c.authenticated:
            damaged = ct[:POS] + ct[POS + 1:]
            try:
                c.decrypt(key, nonce, damaged)
                good, note = -1, "ACCEPTED (bad!)"
            except InvalidTag:
                good, note = 0, "REJECTED - loss detected, ask client to resend"
        elif c.name == "AES-256-CBC":
            damaged = ct[:POS] + ct[POS + 1:]
            try:
                _cbc_raw_dec(key, nonce, damaged)
                note = "?"
            except ValueError:
                note = "length no longer a multiple of 16 -> cannot decrypt"
            # if a whole 16-byte BLOCK is lost CBC resynchronises by itself:
            blk = POS // 16 * 16
            pt = _cbc_raw_dec(key, nonce, ct[:blk] + ct[blk + 16:])
            expected = msg[:blk] + msg[blk + 16:]
            ok = sum(x == y for x, y in zip(pt, expected))
            good, total = ok, len(expected)
            note += f"; if a whole 16 B block is lost: self-sync, only {total - ok} B bad"
        else:
            damaged = ct[:POS] + ct[POS + 1:]
            pt = c.decrypt(key, nonce, damaged)
            expected = msg[:POS] + msg[POS + 1:]
            good = sum(x == y for x, y in zip(pt, expected))
            note = f"every byte after the loss is garbage ({len(expected) - good} B)"
        loss[c.name] = {"correct_bytes": good, "note": note}
        rows.append([c.name, "-" if good <= 0 and c.authenticated else f"{good}/{total}", note])
    out.table(["Cipher", "Correct bytes", "Result"], rows)
    out("  A synchronous stream cipher loses sync forever after a lost byte; CBC recovers after")
    out("  one damaged block. In practice TCP prevents loss and AEAD detects it.")

    # 3c. Random tampering - how often is it detected?
    out("")
    out(f"  3c. {trials} random single-bit modifications per cipher - how many are DETECTED?")
    rows, det = [], {}
    for c in CIPHERS:
        key, nonce = fresh(c)
        ct = c.encrypt(key, nonce, msg)
        found = 0
        for _ in range(trials):
            m = bytearray(ct)
            i = int.from_bytes(os.urandom(4), "big") % len(m)
            m[i] ^= 1 << (os.urandom(1)[0] % 8)
            try:
                pt = c.decrypt(key, nonce, bytes(m))
                if pt != msg and c.name == "AES-256-CBC":
                    pass                              # padding happened to be valid: undetected
            except (InvalidTag, ValueError):
                found += 1
        det[c.name] = found
        rows.append([c.name, f"{found}/{trials}", f"{100 * found / trials:6.2f} %"])
    out.table(["Cipher", "Detected", "Detection rate"], rows)
    out("  Without authentication the receiver cannot tell that data was changed (CBC only notices")
    out("  when the padding in the last block happens to break). AEAD modes detect 100 %.")

    # 3d. Targeted bit-flipping attack
    out("")
    out("  3d. Targeted attack: attacker knows the text 'PAY 0100 USD TO BOB' and wants 'PAY 9999 ...'")
    pay = b"PAY 0100 USD TO BOB"
    want = b"PAY 9999 USD TO BOB"
    delta = bytes(a ^ b for a, b in zip(pay, want))
    rows, atk = [], {}
    for c in CIPHERS:
        key, nonce = fresh(c)
        if c.name == "AES-256-CBC":
            # flip the IV -> changes block 1 of the plaintext (the attacker does NOT need the key)
            ct = c.encrypt(key, nonce, pay)
            iv = bytes(a ^ b for a, b in zip(nonce, delta[:16]))
            try:
                got = c.decrypt(key, iv, ct)
            except ValueError:
                got = b"<padding error>"
        else:
            ct = bytearray(c.encrypt(key, nonce, pay))
            for i, d in enumerate(delta):
                ct[i] ^= d
            try:
                got = c.decrypt(key, nonce, bytes(ct))
            except InvalidTag:
                got = b"<REJECTED: tag mismatch>"
        atk[c.name] = got.decode(errors="replace")
        rows.append([c.name, atk[c.name], "ATTACK WORKED" if got == want else "attack blocked"])
    out.table(["Cipher", "Server decrypts", "Outcome"], rows)
    out("  Both unauthenticated modes are MALLEABLE: ChaCha20 for any byte, CBC through the IV.")
    out("  Authentication (GCM / Poly1305) is what makes either family reliable against attackers.")

    # 3e. Nonce / IV reuse by a buggy client
    out("")
    out("  3e. Client bug: the SAME key and nonce/IV are used for two messages")
    p1 = b"Meeting at 10:00 in room 214, password is TULIP-77 "
    p2 = b"Meeting at 10:00 in room 214, budget is 5000 dollar"
    rows, reuse = [], {}
    for c in CIPHERS:
        key, nonce = fresh(c)
        c1, c2 = c.encrypt(key, nonce, p1), c.encrypt(key, nonce, p2)
        if c.name == "AES-256-CBC":
            same = 0
            while c1[same * 16:(same + 1) * 16] == c2[same * 16:(same + 1) * 16]:
                same += 1
            leak = f"only shows the first {same} blocks ({same * 16} B) are equal; rest stays secret"
            recovered = None
        else:
            # attacker knows p1 -> p2 = c1 XOR c2 XOR p1 (keystream reuse)
            recovered = bytes(a ^ b ^ k for a, b, k in zip(c1, c2, p1))[:len(p2)]
            leak = f"attacker recovers p2 completely: '{recovered.decode(errors='replace')}'"
        reuse[c.name] = leak
        rows.append([c.name, c.family, leak])
    out.table(["Cipher", "Family", "What the attacker learns (knowing message 1)"], rows)
    out("  Keystream reuse is catastrophic for stream ciphers (and for AES-GCM, which runs AES as a")
    out("  stream in counter mode). The previous project avoids it with a never-repeating counter nonce.")

    res.update(bit_flip=flip, byte_loss=loss, detection=det, trials=trials, attack=atk, nonce_reuse=reuse)
    return res


# ==========================================================================
# 4. Real client -> server transfer over TCP (the "client side" example)
# ==========================================================================
def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        part = sock.recv(n - len(buf))
        if not part:
            raise ConnectionError("closed")
        buf += part
    return bytes(buf)


def _server(listener: socket.socket, c: CipherSpec, key: bytes, result: dict) -> None:
    conn, _ = listener.accept()
    h = hashlib.sha256()
    total = 0
    with conn:
        while True:
            (n,) = struct.unpack(">I", _recv_exact(conn, 4))
            if n == 0:
                break
            rec = _recv_exact(conn, n)
            total += 4 + n
            nonce, body = rec[:c.nonce_len], rec[c.nonce_len:]
            h.update(c.decrypt(key, nonce, body))
        conn.sendall(h.digest())
    result["wire"] = total + 4


def test_transfer(file_mb: int) -> dict:
    out.rule(f"TEST 4 - CLIENT EXAMPLE: client encrypts a {file_mb} MiB file and sends it to a TCP server")
    data = os.urandom(file_mb * MiB)
    digest = hashlib.sha256(data).digest()
    rows, res = [], {}
    for c in CIPHERS:
        key = os.urandom(32)                       # pre-shared for this test
        listener = socket.create_server(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        result: dict = {}
        th = threading.Thread(target=_server, args=(listener, c, key, result))
        th.start()
        gc.collect()
        tracemalloc.start()
        t0 = time.perf_counter()
        with socket.create_connection(("127.0.0.1", port)) as s:
            counter = 0
            for i in range(0, len(data), 64 * KiB):
                nonce = counter.to_bytes(c.nonce_len, "big")   # never repeats
                counter += 1
                rec = c.wire(key, nonce, data[i:i + 64 * KiB])
                s.sendall(struct.pack(">I", len(rec)) + rec)
            s.sendall(struct.pack(">I", 0))
            ok = _recv_exact(s, 32) == digest
        elapsed = time.perf_counter() - t0
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        th.join()
        listener.close()
        over = result["wire"] - len(data)
        res[c.name] = {"seconds": elapsed, "mbps": file_mb / elapsed, "ok": ok,
                       "wire": result["wire"], "overhead": over, "client_peak": peak}
        rows.append([c.name, c.family, f"{elapsed:.3f}", f"{file_mb / elapsed:,.0f}",
                     f"{over:,} B ({100 * over / len(data):.2f} %)", f"{peak / KiB:,.0f} KiB",
                     "yes" if ok else "NO"])
    out.table(["Cipher", "Family", "Time (s)", "MB/s", "Extra bytes on wire",
               "Client peak RAM", "SHA-256 OK"], rows)
    out("  (both processes on one PC: this measures the software cost - encryption, framing,")
    out("   socket copies and server-side decryption + hashing)")
    return res


# ==========================================================================
def main() -> None:
    ap = argparse.ArgumentParser(description="Block cipher vs stream cipher comparison")
    ap.add_argument("--quick", action="store_true", help="smaller data sizes, faster run")
    args = ap.parse_args()

    out("Block cipher (AES) vs stream cipher (ChaCha20) - client-side comparison")
    out(f"Machine : {platform.system()} {platform.release()} {platform.machine()}, "
        f"{os.cpu_count()} logical CPUs - {platform.processor()}")
    out(f"Python  : {platform.python_version()}, cryptography {cryptography.__version__} "
        f"({default_backend().openssl_version_text()})")
    out(f"Date    : {time.strftime('%Y-%m-%d %H:%M')}")
    out("")
    out("  Cipher              Family   Unit      Nonce/IV  Tag   Authenticated")
    for c in CIPHERS:
        out(f"  {c.name:<19} {c.family:<8} {str(c.unit) + ' B':<9} {str(c.nonce_len) + ' B':<9} "
            f"{str(c.tag_len) + ' B':<5} {'yes' if c.authenticated else 'no'}")

    sizes = [64, KiB, 64 * KiB, MiB] + ([] if args.quick else [16 * MiB])
    results = {
        "speed": test_speed(sizes, 0.15 if args.quick else 0.3),
        "software": test_software_only(),
        "memory": test_memory(16 if args.quick else 64),
        "reliability": test_reliability(500 if args.quick else 2000),
        "transfer": test_transfer(16 if args.quick else 100),
    }

    out.rule("SUMMARY")
    sp = results["speed"]["throughput"]
    big = sizes[-1]
    tr = results["transfer"]
    out.table(
        ["Criterion", "Block cipher (AES)", "Stream cipher (ChaCha20)", "Winner"],
        [
            ["Speed, AES-NI CPU (large data)",
             f"GCM {sp['AES-256-GCM'][big]['encrypt']:,.0f} MB/s, CBC {sp['AES-256-CBC'][big]['encrypt']:,.0f}",
             f"Poly1305 {sp['ChaCha20-Poly1305'][big]['encrypt']:,.0f} MB/s, raw {sp['ChaCha20'][big]['encrypt']:,.0f}",
             "AES-GCM" if sp['AES-256-GCM'][big]['encrypt'] > sp['ChaCha20-Poly1305'][big]['encrypt']
             else "ChaCha20-Poly1305"],
            ["Speed, no hardware support",
             f"{results['software']['AES-256 (pure Python)']:.0f} KiB/s",
             f"{results['software']['ChaCha20 (pure Python)']:.0f} KiB/s", "ChaCha20"],
            ["Client file transfer",
             f"GCM {tr['AES-256-GCM']['mbps']:,.0f} MB/s", f"Poly1305 {tr['ChaCha20-Poly1305']['mbps']:,.0f} MB/s",
             "AES-GCM" if tr['AES-256-GCM']['mbps'] > tr['ChaCha20-Poly1305']['mbps'] else "ChaCha20-Poly1305"],
            ["Ciphertext size", "padded to 16 B (CBC) + IV", "= plaintext + nonce", "Stream"],
            ["Buffering / latency", "waits for a 16 B block (CBC)", "byte by byte", "Stream"],
            ["Algorithm memory", "240 B round keys + S-box/tables", "64 B state, no tables", "Stream"],
            ["Bit error in transit", "16 B block + 1 bit damaged", "1 bit damaged", "Stream"],
            ["Lost data (sync)", "recovers after 1 block", "lost for the rest", "Block"],
            ["Nonce/IV reuse", "leaks only equal blocks", "whole message exposed", "Block"],
            ["Tamper detection", "only with GCM (100 %)", "only with Poly1305 (100 %)", "Equal (AEAD)"],
        ])

    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "results.json").write_text(json.dumps(results, indent=2, default=str), encoding="utf-8")
    (RESULTS / "console_output.txt").write_text("\n".join(out.lines) + "\n", encoding="utf-8")
    out("")
    out(f"Saved: {RESULTS / 'results.json'} and console_output.txt")


if __name__ == "__main__":
    main()
