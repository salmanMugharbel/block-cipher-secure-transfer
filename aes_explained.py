#!/usr/bin/env python3
"""
AES and GCM explained - a from-scratch, step-by-step implementation.

    python aes_explained.py          # rounds 0, 1 and the last round in detail
    python aes_explained.py --full   # every round

PURPOSE: teaching only. It shows exactly how the AES block cipher (FIPS-197)
transforms one 128-bit block, and how GCM mode (NIST SP 800-38D) turns that
block cipher into authenticated encryption for messages of any length.
Every result is checked against the audited `cryptography` library, which is
what the real client/server uses. Pure-Python AES is slow and not
constant-time, so it is NEVER used for real traffic.
"""
from __future__ import annotations

import argparse
import hmac
import os
import struct
from itertools import chain

# ---------------------------------------------------------------------------
# GF(2^8) arithmetic - AES works on bytes as elements of the field GF(2^8)
# with the irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11B).
# ---------------------------------------------------------------------------

def xtime(a: int) -> int:
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def gmul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = xtime(a)
        b >>= 1
    return r


def _rotl8(x: int, n: int) -> int:
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _build_sbox():
    """S-box = multiplicative inverse in GF(2^8) followed by an affine map."""
    sbox, inv = [0] * 256, [0] * 256
    for x in range(256):
        p, base, e = 1, x, 254          # x^254 = x^-1 in GF(2^8) (0 maps to 0)
        while e:
            if e & 1:
                p = gmul(p, base)
            base = gmul(base, base)
            e >>= 1
        s = p ^ _rotl8(p, 1) ^ _rotl8(p, 2) ^ _rotl8(p, 3) ^ _rotl8(p, 4) ^ 0x63
        sbox[x], inv[s] = s, x
    return sbox, inv


SBOX, INV_SBOX = _build_sbox()
assert SBOX[0x00] == 0x63 and SBOX[0x53] == 0xED   # FIPS-197 sanity checks

# ---------------------------------------------------------------------------
# AES block cipher.  State = 16 bytes, column-major: index = row + 4*column.
# ---------------------------------------------------------------------------

def expand_key(key: bytes) -> list[bytes]:
    """Key schedule: 128/192/256-bit key -> (Nr+1) 128-bit round keys."""
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24 or 32 bytes")
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = w[i - 1][:]
        if i % nk == 0:
            t = t[1:] + t[:1]                      # RotWord
            t = [SBOX[b] for b in t]               # SubWord
            t[0] ^= rcon
            rcon = xtime(rcon)
        elif nk > 6 and i % nk == 4:
            t = [SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return [bytes(sum(w[4 * r:4 * r + 4], [])) for r in range(nr + 1)]


def sub_bytes(s):      return [SBOX[b] for b in s]
def inv_sub_bytes(s):  return [INV_SBOX[b] for b in s]
def shift_rows(s):     return [s[r + 4 * ((c + r) % 4)] for c in range(4) for r in range(4)]
def inv_shift_rows(s): return [s[r + 4 * ((c - r) % 4)] for c in range(4) for r in range(4)]
def add_round_key(s, k): return [a ^ b for a, b in zip(s, k)]


def _mix(s, m):
    out = []
    for c in range(4):
        col = s[4 * c:4 * c + 4]
        for r in range(4):
            v = 0
            for k in range(4):
                v ^= gmul(m[r][k], col[k])
            out.append(v)
    return out


MIX = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
INV_MIX = [[14, 11, 13, 9], [9, 14, 11, 13], [13, 9, 14, 11], [11, 13, 9, 14]]
def mix_columns(s):     return _mix(s, MIX)
def inv_mix_columns(s): return _mix(s, INV_MIX)


def encrypt_block(key: bytes, block: bytes, trace=None) -> bytes:
    """Encrypt exactly ONE 16-byte block - the defining operation of a block cipher."""
    if len(block) != 16:
        raise ValueError("AES block size is exactly 16 bytes (128 bits)")
    rks = expand_key(key)
    nr = len(rks) - 1
    t = trace or (lambda *a: None)
    s = list(block)
    t(0, "input", s)
    s = add_round_key(s, rks[0]); t(0, "AddRoundKey", s)
    for rnd in range(1, nr):
        s = sub_bytes(s);             t(rnd, "SubBytes", s)
        s = shift_rows(s);            t(rnd, "ShiftRows", s)
        s = mix_columns(s);           t(rnd, "MixColumns", s)
        s = add_round_key(s, rks[rnd]); t(rnd, "AddRoundKey", s)
    s = sub_bytes(s);                 t(nr, "SubBytes", s)
    s = shift_rows(s);                t(nr, "ShiftRows", s)
    s = add_round_key(s, rks[nr]);    t(nr, "AddRoundKey", s)   # no MixColumns in last round
    return bytes(s)


def decrypt_block(key: bytes, block: bytes) -> bytes:
    """Inverse cipher: the same key undoes the permutation."""
    rks = expand_key(key)
    nr = len(rks) - 1
    s = add_round_key(list(block), rks[nr])
    for rnd in range(nr - 1, 0, -1):
        s = inv_shift_rows(s)
        s = inv_sub_bytes(s)
        s = add_round_key(s, rks[rnd])
        s = inv_mix_columns(s)
    s = inv_shift_rows(s)
    s = inv_sub_bytes(s)
    return bytes(add_round_key(s, rks[0]))


# ---------------------------------------------------------------------------
# GCM mode = CTR-mode encryption + GHASH authentication (NIST SP 800-38D)
# ---------------------------------------------------------------------------

_R = 0xE1 << 120


def gf128_mul(x: int, y: int) -> int:
    """Multiplication in GF(2^128) with GCM's bit ordering."""
    z, v = 0, x
    for i in range(127, -1, -1):
        if (y >> i) & 1:
            z ^= v
        v = (v >> 1) ^ _R if v & 1 else v >> 1
    return z


def _pad_blocks(data: bytes):
    for i in range(0, len(data), 16):
        yield data[i:i + 16].ljust(16, b"\0")


def ghash(h: int, aad: bytes, ct: bytes) -> int:
    y = 0
    for blk in chain(_pad_blocks(aad), _pad_blocks(ct)):
        y = gf128_mul(y ^ int.from_bytes(blk, "big"), h)
    lengths = struct.pack(">QQ", len(aad) * 8, len(ct) * 8)
    return gf128_mul(y ^ int.from_bytes(lengths, "big"), h)


def _inc32(block: bytes) -> bytes:
    ctr = (int.from_bytes(block[12:], "big") + 1) & 0xFFFFFFFF
    return block[:12] + ctr.to_bytes(4, "big")


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b""):
    """Returns (ciphertext, tag, details-for-display)."""
    if len(nonce) != 12:
        raise ValueError("this demo uses the standard 96-bit nonce")
    h_block = encrypt_block(key, bytes(16))              # H = E_K(0^128)
    h = int.from_bytes(h_block, "big")
    j0 = nonce + b"\x00\x00\x00\x01"                     # pre-counter block
    ctr = j0
    ct, steps = b"", []
    for i in range(0, len(plaintext), 16):
        ctr = _inc32(ctr)
        ks = encrypt_block(key, ctr)                     # keystream = AES(counter)
        p = plaintext[i:i + 16]
        c = _xor(p, ks)
        steps.append((ctr, ks, p, c))
        ct += c
    s = ghash(h, aad, ct)
    ek_j0 = encrypt_block(key, j0)
    tag = _xor(ek_j0, s.to_bytes(16, "big"))
    return ct, tag, {"H": h_block, "J0": j0, "steps": steps,
                     "GHASH": s.to_bytes(16, "big"), "E_K(J0)": ek_j0}


def gcm_decrypt(key: bytes, nonce: bytes, ct: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    """Verify the tag FIRST (constant-time compare); release plaintext only if valid."""
    h = int.from_bytes(encrypt_block(key, bytes(16)), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    expected = _xor(encrypt_block(key, j0), ghash(h, aad, ct).to_bytes(16, "big"))
    if not hmac.compare_digest(expected, tag):
        raise ValueError("authentication tag mismatch - data rejected")
    out, ctr = b"", j0
    for i in range(0, len(ct), 16):
        ctr = _inc32(ctr)
        out += _xor(ct[i:i + 16], encrypt_block(key, ctr))
    return out


# ---------------------------------------------------------------------------
# Presentation
# ---------------------------------------------------------------------------

def words(b) -> str:
    h = bytes(b).hex()
    return " ".join(h[i:i + 8] for i in range(0, len(h), 8))


def matrix(b) -> list[str]:
    b = bytes(b)
    return ["    | " + " ".join(f"{b[r + 4 * c]:02x}" for c in range(4)) + " |" for r in range(4)]


def banner(t: str) -> None:
    print("\n" + "=" * 78 + f"\n {t}\n" + "=" * 78)


def lib_aes_block(key: bytes, block: bytes) -> bytes:
    """Single raw AES block from OpenSSL, for verification only (ECB of ONE
    block == the raw block cipher; ECB is never used for real data)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(block) + enc.finalize()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--full", action="store_true", help="trace every round")
    args = ap.parse_args()

    # ---------------- PART 1 ----------------
    banner("PART 1 - AES-128 encrypting ONE 128-bit block (FIPS-197 Appendix C.1)")
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    expected = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    print(f"key       : {words(key)}")
    print(f"plaintext : {words(pt)}   (exactly 16 bytes = one block)")
    print("plaintext as the 4x4 AES state (bytes fill column by column):")
    print("\n".join(matrix(pt)))

    rks = expand_key(key)
    print(f"\nKey schedule: 1 cipher key -> {len(rks)} round keys")
    for i, rk in enumerate(rks):
        print(f"  round key {i:2d}: {words(rk)}")

    nr = len(rks) - 1
    print(f"\n{nr} rounds. Each round = SubBytes (non-linear S-box, confusion) ->"
          "\nShiftRows + MixColumns (diffusion) -> AddRoundKey (mix in key material).")

    def tracer(rnd, step, state):
        if args.full or rnd in (0, 1, nr):
            print(f"  round {rnd:2d}  {step:<12}: {words(state)}")
        elif step == "AddRoundKey":
            print(f"  round {rnd:2d}  (all 4 steps) : {words(state)}")

    ct = encrypt_block(key, pt, tracer)
    lib = lib_aes_block(key, pt)
    print(f"\nciphertext            : {words(ct)}")
    print(f"FIPS-197 expected     : {words(expected)}  -> {'MATCH' if ct == expected else 'FAIL'}")
    print(f"cryptography/OpenSSL  : {words(lib)}  -> {'MATCH' if ct == lib else 'FAIL'}")
    back = decrypt_block(key, ct)
    print(f"inverse cipher (decr.): {words(back)}  -> {'original plaintext recovered' if back == pt else 'FAIL'}")

    # ---------------- PART 2 ----------------
    banner("PART 2 - Why a block cipher needs a MODE of operation")
    flipped = bytes([pt[0] ^ 0x01]) + pt[1:]
    ct2 = encrypt_block(key, flipped)
    diff = sum(bin(a ^ b).count("1") for a, b in zip(ct, ct2))
    print("Avalanche effect: flip 1 plaintext bit ->", diff, "of 128 ciphertext bits change (~64 ideal)")
    msg = b"ATTACK AT DAWN!!ATTACK AT DAWN!!"
    ecb = [encrypt_block(key, msg[i:i + 16]) for i in (0, 16)]
    print(f"\nNaive 'ECB' use, two identical 16-byte blocks of '{msg.decode()}':")
    print(f"  block 1 -> {words(ecb[0])}\n  block 2 -> {words(ecb[1])}")
    print("  identical ciphertext blocks LEAK patterns -> ECB is insecure and is NOT used.")
    print("GCM fixes this: every block is XORed with AES(unique counter), and a tag adds integrity.")

    # ---------------- PART 3 ----------------
    banner("PART 3 - AES-256-GCM by hand, with the protocol's nonce and header\n"
           " (the real protocol first pads the plaintext to a 256-byte bucket; skipped here\n"
           "  so the three blocks stay readable)")
    key = os.urandom(32)
    nonce = b"C2S\x00" + struct.pack(">Q", 0)        # same nonce layout as the real protocol
    aad = struct.pack(">BQ", 1, 0)                   # record header: type=TEXT, seq=0
    message = "Hello server! Secret meeting at 10:00 in room 4.".encode()
    print(f"key (random, 256 bit) : {words(key)}")
    print(f"nonce (96 bit)        : {words(nonce)}   = 'C2S\\0' prefix + 64-bit sequence 0")
    print(f"AAD (record header)   : {aad.hex()}   (authenticated, not encrypted)")
    print(f"plaintext             : {message.decode()!r} ({len(message)} bytes -> "
          f"{-(-len(message) // 16)} blocks)")

    ct, tag, d = gcm_encrypt(key, nonce, message, aad)
    print(f"\nH = AES_K(0^128)      : {words(d['H'])}   (GHASH hash key)")
    print(f"J0 = nonce || 1       : {words(d['J0'])}")
    for i, (ctr, ks, p, c) in enumerate(d["steps"], 1):
        print(f"  block {i}: counter {words(ctr)}")
        print(f"           keystream = AES_K(counter) = {words(ks)}")
        print(f"           plaintext {p!r:<22} XOR keystream -> ciphertext {words(c)}")
    print(f"GHASH_H(AAD, C)       : {words(d['GHASH'])}")
    print(f"tag = AES_K(J0) ^ GHASH: {words(tag)}")

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    lib_out = AESGCM(key).encrypt(nonce, message, aad)
    print(f"\nmanual  ciphertext||tag: {(ct + tag).hex()}")
    print(f"library ciphertext||tag: {lib_out.hex()}")
    print("-> identical:", ct + tag == lib_out)

    print(f"\nDecryption (verify tag, then CTR again): {gcm_decrypt(key, nonce, ct, tag, aad).decode()!r}")
    bad = bytes([ct[0] ^ 0x01]) + ct[1:]
    try:
        gcm_decrypt(key, nonce, bad, tag, aad)
    except ValueError as exc:
        print(f"Tampered ciphertext (1 bit flipped): {exc}")
    try:
        gcm_decrypt(key, nonce, ct, tag, struct.pack(">BQ", 1, 1))
    except ValueError as exc:
        print(f"Tampered header (seq 0 -> 1)       : {exc}")


if __name__ == "__main__":
    main()
