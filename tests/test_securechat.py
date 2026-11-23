"""Unit + integration tests.   Run:  python -m unittest discover -s tests -v"""
from __future__ import annotations

import hashlib
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

import aes_explained as ax  # noqa: E402
from securechat import crypto_engine as ce  # noqa: E402
from securechat.client_core import SecureClient, ServerRejected  # noqa: E402
from securechat.display import Log  # noqa: E402
from server import SecureServer, safe_filename  # noqa: E402


class TestEducationalAES(unittest.TestCase):
    def test_fips197_aes128(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        ct = ax.encrypt_block(key, pt)
        self.assertEqual(ct.hex(), "69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(ax.decrypt_block(key, ct), pt)

    def test_fips197_aes256(self):
        key = bytes(range(32))
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        ct = ax.encrypt_block(key, pt)
        self.assertEqual(ct.hex(), "8ea2b7ca516745bfeafc49904b496089")
        self.assertEqual(ax.decrypt_block(key, ct), pt)

    def test_manual_gcm_matches_library(self):
        for n in (0, 1, 15, 16, 17, 100):
            key, nonce = os.urandom(32), os.urandom(12)
            pt, aad = os.urandom(n), os.urandom(n % 7)
            ct, tag, _ = ax.gcm_encrypt(key, nonce, pt, aad)
            self.assertEqual(ct + tag, AESGCM(key).encrypt(nonce, pt, aad), f"len {n}")
            self.assertEqual(ax.gcm_decrypt(key, nonce, ct, tag, aad), pt)

    def test_manual_gcm_rejects_tamper(self):
        key, nonce = os.urandom(32), os.urandom(12)
        ct, tag, _ = ax.gcm_encrypt(key, nonce, b"secret data!", b"hdr")
        with self.assertRaises(ValueError):
            ax.gcm_decrypt(key, nonce, bytes([ct[0] ^ 1]) + ct[1:], tag, b"hdr")


class TestRecordLayer(unittest.TestCase):
    def setUp(self):
        self.key = AESGCM.generate_key(bit_length=256)
        self.tx = ce.RecordCipher(self.key, ce.NONCE_PREFIX_C2S)
        self.rx = ce.RecordCipher(self.key, ce.NONCE_PREFIX_C2S)

    def test_roundtrip(self):
        rec = self.tx.seal(1, b"hello")
        self.assertNotIn(b"hello", rec.wire)
        self.assertEqual(self.rx.open(rec.wire).plaintext, b"hello")

    def test_nonces_unique(self):
        nonces = {self.tx.seal(1, b"x").nonce for _ in range(2000)}
        self.assertEqual(len(nonces), 2000)

    def test_tampered_ciphertext(self):
        wire = bytearray(self.tx.seal(1, b"hello").wire)
        wire[ce.HEADER.size] ^= 1
        with self.assertRaises(ce.IntegrityError):
            self.rx.open(bytes(wire))

    def test_tampered_header(self):
        wire = bytearray(self.tx.seal(1, b"hello").wire)
        wire[0] = 3          # change the record type in the (unencrypted) header
        with self.assertRaises(ce.IntegrityError):
            self.rx.open(bytes(wire))

    def test_replay(self):
        rec = self.tx.seal(1, b"once")
        self.rx.open(rec.wire)
        with self.assertRaises(ce.ReplayError):
            self.rx.open(rec.wire)

    def test_wrong_direction_rejected(self):
        rx_other = ce.RecordCipher(self.key, ce.NONCE_PREFIX_S2C)
        with self.assertRaises(ce.IntegrityError):
            rx_other.open(self.tx.seal(1, b"reflect me").wire)

    def test_safe_filename(self):
        self.assertEqual(safe_filename("..\\..\\windows\\evil.exe"), "evil.exe")
        self.assertEqual(safe_filename("../../etc/passwd"), "passwd")
        self.assertEqual(safe_filename(".."), "received_file")


class TestEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.out = base / "out"
        cls.server = SecureServer("127.0.0.1", 0, base / "keys", cls.out, Log("S", quiet=True))
        cls.server.start()
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.pub = base / "keys" / "server_identity.pub"
        cls.base = base

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.tmp.cleanup()

    def client(self, pub=None):
        c = SecureClient("127.0.0.1", self.server.port, pub or self.pub)
        c.connect()
        return c

    def test_text_message(self):
        c = self.client()
        msg = "Hello server - ünïcødé ✓"
        reply = c.send_text(msg)
        self.assertEqual(reply["sha256"], hashlib.sha256(msg.encode()).hexdigest())
        c.close()

    def test_file_transfer_multi_chunk(self):
        src = self.base / "blob.bin"
        src.write_bytes(os.urandom(300_000))           # 5 chunk records
        c = self.client()
        reply = c.send_file(src)
        c.close()
        self.assertEqual(reply["chunks"], 5)
        self.assertEqual((self.out / reply["saved_as"]).read_bytes(), src.read_bytes())

    def test_tamper_rejected(self):
        c = self.client()
        with self.assertRaises(ServerRejected):
            c.send_text("pay 100", tamper=True)
        self.assertFalse(c.connected)

    def test_replay_rejected(self):
        c = self.client()
        c.send_text("pay once")
        with self.assertRaises(ServerRejected):
            c.replay_last()

    def test_mitm_wrong_pinned_key(self):
        other = ce.load_or_create_identity(self.base / "attacker")
        self.assertIsNotNone(other)
        with self.assertRaises(ce.HandshakeError):
            self.client(self.base / "attacker" / "server_identity.pub")


if __name__ == "__main__":
    unittest.main()
