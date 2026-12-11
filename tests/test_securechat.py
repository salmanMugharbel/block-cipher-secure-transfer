"""Unit + integration tests.   Run:  python -m unittest discover -s tests -v"""
from __future__ import annotations

import hashlib
import os
import socket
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
from securechat.client_core import SecureClient, ServerRejected, load_client_identity  # noqa: E402
from securechat.display import Log  # noqa: E402
from securechat.protocol import ConnectionClosed, recv_frame, send_frame  # noqa: E402
from securechat.protocol import Rejected  # noqa: E402
from server import SecureServer, safe_filename  # noqa: E402

sys.path.insert(0, str(ROOT / "tools"))
from attacker_proxy import AttackerProxy  # noqa: E402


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
        cls.server = SecureServer("127.0.0.1", 0, base / "keys", cls.out, Log("S", quiet=True),
                                  allow_plaintext_key=True)
        cls.server.start()
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.pub = base / "keys" / "server_identity.pub"
        cls.base = base
        cls.ckeys = base / "client_keys"
        ident = load_client_identity(cls.ckeys)
        ce.authorize_client(base / "keys", ident.public_key().public_bytes_raw(), "tester")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.tmp.cleanup()

    def client(self, pub=None):
        c = SecureClient("127.0.0.1", self.server.port, pub or self.pub, client_key_dir=self.ckeys)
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
        other = ce.load_or_create_identity(self.base / "attacker", allow_plaintext=True)
        self.assertIsNotNone(other)
        with self.assertRaises(ce.HandshakeError):
            self.client(self.base / "attacker" / "server_identity.pub")

    def test_old_version_client_refused(self):
        sock = socket.create_connection(("127.0.0.1", self.server.port), timeout=5)
        with sock:
            send_frame(sock, b"STv2" + os.urandom(64))      # old protocol version (v2)
            with self.assertRaises(ConnectionClosed):
                recv_frame(sock)


class TestLengthPadding(unittest.TestCase):
    """Improvement S4: ciphertext length reveals only a 256-byte bucket."""

    def test_short_messages_look_identical_in_size(self):
        tx = ce.RecordCipher(os.urandom(32), ce.NONCE_PREFIX_C2S)
        sizes = {len(tx.seal(1, b"x" * n).wire) for n in (0, 1, 50, 200, 252)}
        self.assertEqual(sizes, {ce.HEADER.size + 256 + ce.TAG_SIZE})

    def test_bucket_boundary(self):
        self.assertEqual(len(ce.pad(b"a" * 252)), 256)    # 4-byte length + 252 = 256
        self.assertEqual(len(ce.pad(b"a" * 253)), 512)

    def test_roundtrip_all_lengths(self):
        for n in (0, 1, 251, 252, 253, 1000, 65536):
            data = os.urandom(n)
            self.assertEqual(ce.unpad(ce.pad(data)), data)

    def test_malformed_padding_rejected(self):
        good = ce.pad(b"hello")
        with self.assertRaises(ce.IntegrityError):
            ce.unpad(good[:-1])                               # not a whole bucket
        with self.assertRaises(ce.IntegrityError):
            ce.unpad(good[:-1] + b"\x01")                     # non-zero padding
        with self.assertRaises(ce.IntegrityError):
            ce.unpad(b"\xff\xff\xff\xff" + good[4:])          # length beyond the data


class TestKeyAtRest(unittest.TestCase):
    """Improvement S3: the server key is encrypted on disk by default."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_new_key_without_passphrase_refused(self):
        with self.assertRaises(ce.CryptoError):
            ce.load_or_create_identity(self.dir)
        self.assertFalse((self.dir / "server_identity.pem").exists())

    def test_new_key_is_encrypted(self):
        ce.load_or_create_identity(self.dir, "correct horse battery")
        pem = (self.dir / "server_identity.pem").read_bytes()
        self.assertTrue(pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))
        self.assertTrue(ce.key_file_is_encrypted(self.dir))

    def test_wrong_or_missing_passphrase(self):
        ce.load_or_create_identity(self.dir, "correct horse battery")
        with self.assertRaises(ce.CryptoError):
            ce.load_or_create_identity(self.dir, "wrong passphrase!")
        with self.assertRaises(ce.CryptoError):
            ce.load_or_create_identity(self.dir)

    def test_same_key_after_reload(self):
        a = ce.load_or_create_identity(self.dir, "correct horse battery")
        b = ce.load_or_create_identity(self.dir, "correct horse battery")
        self.assertEqual(a.public_key().public_bytes_raw(), b.public_key().public_bytes_raw())

    def test_plaintext_key_is_migrated(self):
        old = ce.load_or_create_identity(self.dir, allow_plaintext=True)
        self.assertFalse(ce.key_file_is_encrypted(self.dir))
        with self.assertRaises(ce.CryptoError):                 # refused without a passphrase
            ce.load_or_create_identity(self.dir)
        new = ce.load_or_create_identity(self.dir, "correct horse battery")
        self.assertTrue(ce.key_file_is_encrypted(self.dir))
        self.assertEqual(old.public_key().public_bytes_raw(), new.public_key().public_bytes_raw())

    def test_short_passphrase_refused(self):
        with self.assertRaises(ce.CryptoError):
            ce.load_or_create_identity(self.dir, "short")

    def test_server_runs_with_encrypted_key(self):
        server = SecureServer("127.0.0.1", 0, self.dir / "keys", self.dir / "out",
                              Log("S", quiet=True), passphrase="correct horse battery")
        server.start()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        ident = load_client_identity(self.dir / "ck")
        ce.authorize_client(self.dir / "keys", ident.public_key().public_bytes_raw(), "t")
        try:
            c = SecureClient("127.0.0.1", server.port, self.dir / "keys" / "server_identity.pub",
                             client_key_dir=self.dir / "ck")
            c.connect()
            self.assertEqual(c.send_text("hi")["status"], "ok")
            c.close()
        finally:
            server.shutdown()


class TestPhase2(unittest.TestCase):
    """Phase 2: S1 mutual auth, S2 re-keying, P1 resume, P3 limits, P4 suites, U2 proxy."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.base = base = Path(cls.tmp.name)
        cls.out = base / "out"
        cls.server = SecureServer("127.0.0.1", 0, base / "keys", cls.out, Log("S", quiet=True),
                                  allow_plaintext_key=True, handshakes_per_minute=1000)
        cls.server.start()
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.pub = base / "keys" / "server_identity.pub"
        cls.ckeys = base / "alice"
        alice = load_client_identity(cls.ckeys)
        ce.authorize_client(base / "keys", alice.public_key().public_bytes_raw(), "alice")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.tmp.cleanup()

    def client(self, port=None, keys=None, **kw):
        return SecureClient("127.0.0.1", port or self.server.port, self.pub,
                            client_key_dir=keys or self.ckeys, **kw)

    # S1 -----------------------------------------------------------------
    def test_authorized_client_is_named(self):
        c = self.client()
        info = c.connect()
        self.assertEqual(info.client_name, "alice")
        c.close()

    def test_unknown_client_rejected(self):
        c = self.client(keys=self.base / "mallory")          # valid key, but not authorized
        with self.assertRaises(Rejected) as cm:
            c.connect()
        self.assertIn("not authorized", str(cm.exception))

    def test_authorized_list_reloaded_without_restart(self):
        bob = self.base / "bob"
        c = self.client(keys=bob)
        with self.assertRaises(Rejected):
            c.connect()
        ce.authorize_client(self.base / "keys", c.identity.public_key().public_bytes_raw(), "bob")
        self.assertEqual(c.connect().client_name, "bob")
        c.close()

    # P4 -----------------------------------------------------------------
    def test_chacha20_suite_negotiated(self):
        c = self.client(suites=(ce.SUITE_CHACHA20,))
        info = c.connect()
        self.assertEqual(info.suite_name, "ChaCha20-Poly1305")
        self.assertEqual(c.send_text("via chacha")["status"], "ok")
        c.close()

    def test_client_preference_order(self):
        c = self.client(suites=(ce.SUITE_CHACHA20, ce.SUITE_AES_GCM))
        self.assertEqual(c.connect().suite, ce.SUITE_CHACHA20)
        c.close()

    def test_no_common_suite_rejected(self):
        server = SecureServer("127.0.0.1", 0, self.base / "keys", self.out, Log("S", quiet=True),
                              allow_plaintext_key=True, suites=(ce.SUITE_AES_GCM,))
        server.start()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with self.assertRaises(Rejected):
                self.client(port=server.port, suites=(ce.SUITE_CHACHA20,)).connect()
        finally:
            server.shutdown()

    def test_parse_suites(self):
        self.assertEqual(ce.parse_suites("chacha, aes-256-gcm"), (2, 1))
        with self.assertRaises(ValueError):
            ce.parse_suites("rc4")

    # S2 -----------------------------------------------------------------
    def test_record_cipher_rekey(self):
        key = os.urandom(32)
        pol = ce.RekeyPolicy(max_records=3)
        tx = ce.RecordCipher(key, ce.NONCE_PREFIX_C2S, policy=pol)
        rx = ce.RecordCipher(key, ce.NONCE_PREFIX_C2S)
        for _ in range(3):
            rx.open(tx.seal(1, b"x").wire)
        self.assertTrue(tx.needs_rekey())
        old_kcv = tx.key_check
        tx.rekey()
        rx.rekey()
        self.assertNotEqual(tx.key_check, old_kcv)
        self.assertEqual(tx.next_seq, 0)
        self.assertEqual(rx.open(tx.seal(1, b"after").wire).plaintext, b"after")

    def test_old_key_rejected_after_rekey(self):
        key = os.urandom(32)
        tx, rx = ce.RecordCipher(key, ce.NONCE_PREFIX_C2S), ce.RecordCipher(key, ce.NONCE_PREFIX_C2S)
        old_wire = tx.seal(1, b"old").wire
        rx.rekey()
        with self.assertRaises(ce.IntegrityError):
            rx.open(old_wire)

    def test_rekey_during_file_transfer(self):
        events = []
        src = self.base / "rekey.bin"
        src.write_bytes(os.urandom(400_000))                  # 7 chunk records
        c = self.client(rekey=ce.RekeyPolicy(max_bytes=100_000),
                        on_event=lambda k, d: events.append((k, d)))
        c.connect()
        reply = c.send_file(src)
        c.close()
        rekeys = [d for k, d in events if k == "rekey" and d["direction"] == "send"]
        self.assertGreaterEqual(len(rekeys), 3)
        self.assertEqual((self.out / reply["saved_as"]).read_bytes(), src.read_bytes())

    # P1 -----------------------------------------------------------------
    def test_resume_after_dropped_connection(self):
        src = self.base / "resume.bin"
        src.write_bytes(os.urandom(500_000))                  # 8 chunk records
        c = self.client()
        c.connect()
        from securechat.client_core import SimulatedDrop
        with self.assertRaises(SimulatedDrop):
            c.send_file(src, drop_after=3 * 65536)
        events = []
        c2 = self.client(on_event=lambda k, d: events.append((k, d)))
        c2.connect()
        reply = c2.send_file(src)
        c2.close()
        resumed = [d for k, d in events if k == "resume"]
        self.assertTrue(resumed and resumed[0]["offset"] >= 3 * 65536)
        self.assertEqual(reply["resumed_from"], resumed[0]["offset"])
        self.assertLess(reply["chunks"], 8)
        self.assertEqual((self.out / reply["saved_as"]).read_bytes(), src.read_bytes())

    def test_other_client_cannot_resume_your_upload(self):
        src = self.base / "private.bin"
        src.write_bytes(os.urandom(300_000))
        c = self.client()
        c.connect()
        from securechat.client_core import SimulatedDrop
        with self.assertRaises(SimulatedDrop):
            c.send_file(src, drop_after=65536)
        carol = self.base / "carol"
        other = self.client(keys=carol)
        ce.authorize_client(self.base / "keys", other.identity.public_key().public_bytes_raw(), "carol")
        other.connect()
        reply = other.send_file(src)
        other.close()
        self.assertEqual(reply["resumed_from"], 0)             # partial files are per client

    # P3 -----------------------------------------------------------------
    def test_session_limit(self):
        server = SecureServer("127.0.0.1", 0, self.base / "keys", self.out, Log("S", quiet=True),
                              allow_plaintext_key=True, max_sessions=2)
        server.start()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            a, b = self.client(port=server.port), self.client(port=server.port)
            a.connect()
            b.connect()
            with self.assertRaises(Rejected) as cm:
                self.client(port=server.port).connect()
            self.assertIn("busy", str(cm.exception))
            a.close()
            for _ in range(50):
                if server.active_sessions < 2:
                    break
                threading.Event().wait(0.05)
            c = self.client(port=server.port)
            c.connect()                                        # a slot is free again
            c.close()
            b.close()
        finally:
            server.shutdown()

    def test_rate_limit(self):
        server = SecureServer("127.0.0.1", 0, self.base / "keys", self.out, Log("S", quiet=True),
                              allow_plaintext_key=True, handshakes_per_minute=3)
        server.start()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            for _ in range(3):
                c = self.client(port=server.port)
                c.connect()
                c.close()
            with self.assertRaises(Rejected) as cm:
                self.client(port=server.port).connect()
            self.assertIn("rate limit", str(cm.exception))
        finally:
            server.shutdown()

    def test_handshake_timeout(self):
        server = SecureServer("127.0.0.1", 0, self.base / "keys", self.out, Log("S", quiet=True),
                              allow_plaintext_key=True, handshake_timeout=0.3)
        server.start()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with socket.create_connection(("127.0.0.1", server.port), timeout=5) as idle:
                with self.assertRaises(ConnectionClosed):      # server hangs up on a silent client
                    recv_frame(idle)
        finally:
            server.shutdown()

    # U2 -----------------------------------------------------------------
    def _via_proxy(self, attack):
        proxy = AttackerProxy(self.server.port, attack, log=Log("A", quiet=True)).start()
        self.addCleanup(proxy.stop)
        return proxy, self.client(port=proxy.port)

    def test_proxy_eavesdrop_sees_no_plaintext(self):
        proxy, c = self._via_proxy("none")
        c.connect()
        c.send_text("Top secret proxy message")
        c.close()
        self.assertEqual(proxy.plaintext_seen("Top secret"), 0)

    def test_proxy_flip_rejected(self):
        proxy, c = self._via_proxy("flip:0")
        c.connect()
        with self.assertRaises(ServerRejected):
            c.send_text("pay 100")
        self.assertTrue(proxy.attacks_done)

    def test_proxy_replay_rejected(self):
        src = self.base / "replay.bin"
        src.write_bytes(os.urandom(200_000))
        proxy, c = self._via_proxy("replay:1")                 # record 1 = first FILE_CHUNK
        c.connect()
        with self.assertRaises(ServerRejected) as cm:
            c.send_file(src)
        self.assertIn("replay", str(cm.exception))

    def test_proxy_drop_and_reorder_rejected(self):
        src = self.base / "order.bin"
        src.write_bytes(os.urandom(300_000))
        for attack in ("drop:2", "reorder:1"):
            proxy, c = self._via_proxy(attack)
            c.connect()
            with self.assertRaises(ServerRejected):
                c.send_file(src)

    def test_proxy_downgrade_detected(self):
        proxy, c = self._via_proxy("downgrade")
        with self.assertRaises(ce.HandshakeError) as cm:
            c.connect()
        self.assertIn("signature INVALID", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
