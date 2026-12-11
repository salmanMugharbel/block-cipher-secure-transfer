#!/usr/bin/env python3
"""
One-command end-to-end demonstration (protocol v3).

    python demo.py

Starts the real server (in a background thread, on a real TCP socket) and real
clients, then shows - for each step - the plaintext before encryption, the
ciphertext that crosses the network and the plaintext the server recovers.
A plain-text transcript is written to evidence/demo_transcript.txt.

Phase 1 steps: handshake -> text message -> text file -> 300 KB binary file
Phase 2 steps: ChaCha20-Poly1305 negotiation, automatic re-keying, resumable
upload, unauthorized client, attacks ON THE NETWORK through a man-in-the-middle
proxy (bit flip, replay, downgrade), wrong server key, connection limits.
"""
from __future__ import annotations

import os
import sys
import threading
from pathlib import Path

from securechat.client_core import SecureClient, ServerRejected, SimulatedDrop, make_event_printer
from securechat.crypto_engine import (
    SUITE_CHACHA20,
    HandshakeError,
    RekeyPolicy,
    authorize_client,
    load_or_create_identity,
)
from securechat.display import Log
from securechat.protocol import Rejected
from server import SecureServer

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE / "tools"))
from attacker_proxy import AttackerProxy  # noqa: E402


def main() -> None:
    evidence = BASE / "evidence"
    evidence.mkdir(exist_ok=True)
    transcript = evidence / "demo_transcript.txt"
    transcript.unlink(missing_ok=True)
    slog = Log("SERVER", "magenta", transcript)
    clog = Log("CLIENT", "cyan", transcript)
    dlog = Log("DEMO  ", "blue", transcript)
    alog = Log("ATTACK", "red", transcript)
    out_dir = BASE / "server_received"

    # The demo is self-contained, so it uses throw-away DEVELOPMENT keys in
    # demo_keys/ and demo_client_keys/ (unencrypted, git-ignored). Real
    # deployments run server.py, which keeps the server key encrypted.
    keys = BASE / "demo_keys"
    client_keys = BASE / "demo_client_keys"
    alice = load_or_create_identity(client_keys, allow_plaintext=True, name="client_identity")
    authorize_client(keys, alice.public_key().public_bytes_raw(), "alice")

    server = SecureServer("127.0.0.1", 0, keys, out_dir, slog, allow_plaintext_key=True,
                          handshakes_per_minute=1000)
    server.start()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    pub = keys / "server_identity.pub"

    def new_client(key=pub, port=None, ckeys=client_keys, **kw):
        return SecureClient("127.0.0.1", port or server.port, key, make_event_printer(clog),
                            client_key_dir=ckeys, **kw)

    results = {}

    # ------------------------------------------------------------ phase 1
    dlog.rule("STEP 1: connect - mutual authentication + cipher negotiation + key exchange")
    client = new_client()
    info = client.connect()
    results["mutual authentication (server + client verified)"] = info.client_name == "alice"

    dlog.rule("STEP 2: encrypted text message")
    msg = "Hello Server! Meet at 10:00. Account no. 12345 (confidential)."
    dlog.line(f"Plaintext BEFORE encryption (client side): {msg!r}", "bold")
    reply = client.send_text(msg)
    results["text message recovered exactly"] = reply["status"] == "ok"

    dlog.rule("STEP 3: encrypted text file")
    src = BASE / "samples" / "secret_report.txt"
    reply = client.send_file(src)
    same = (out_dir / reply["saved_as"]).read_bytes() == src.read_bytes()
    dlog.line(f"Byte-for-byte comparison {src.name} vs server_received/{reply['saved_as']}: "
              f"{'IDENTICAL' if same else 'DIFFERENT'}", "green" if same else "red")
    results["text file identical on server"] = same

    dlog.rule("STEP 4: 300 KB binary file (5 encrypted chunk records)")
    blob = BASE / "samples" / "random_300KB.bin"
    if not blob.exists():
        blob.write_bytes(os.urandom(300_000))
    reply = client.send_file(blob)
    same = (out_dir / reply["saved_as"]).read_bytes() == blob.read_bytes()
    dlog.line(f"Byte-for-byte comparison: {'IDENTICAL' if same else 'DIFFERENT'}",
              "green" if same else "red")
    results["binary file identical on server"] = same
    client.close()

    # ------------------------------------------------------------ phase 2
    dlog.rule("STEP 5 (P4): negotiate the ChaCha20-Poly1305 stream cipher instead of AES-GCM")
    c = new_client(suites=(SUITE_CHACHA20,))
    info = c.connect()
    reply = c.send_text("This message travels under ChaCha20-Poly1305.")
    results["ChaCha20-Poly1305 negotiated and used"] = (info.suite_name == "ChaCha20-Poly1305"
                                                        and reply["status"] == "ok")
    c.close()

    dlog.rule("STEP 6 (S2): automatic re-keying - limit lowered to 100 KB for the demo "
              "(default 1 GiB / 1M records / 1 h)")
    rekeys = []
    c = new_client(rekey=RekeyPolicy(max_bytes=100_000))
    printer = make_event_printer(clog)
    c.on_event = lambda k, d: (rekeys.append(d) if k == "rekey" else None, printer(k, d))
    c.connect()
    reply = c.send_file(blob)
    same = (out_dir / reply["saved_as"]).read_bytes() == blob.read_bytes()
    dlog.line(f"{len(rekeys)} key updates during one 300 KB upload; file "
              f"{'IDENTICAL' if same else 'DIFFERENT'} on the server", "green" if same else "red")
    results["re-keying during transfer, file intact"] = len(rekeys) >= 2 and same
    c.close()

    dlog.rule("STEP 7 (P1): resumable upload - the connection drops at 40%, the client reconnects")
    big = BASE / "samples" / "random_1MB.bin"
    if not big.exists():
        big.write_bytes(os.urandom(1_000_000))
    c = new_client()
    c.connect()
    try:
        c.send_file(big, drop_after=6 * 65536)
    except SimulatedDrop as exc:
        dlog.line(f"Upload interrupted: {exc}", "red")
    c = new_client()
    c.connect()
    reply = c.send_file(big)
    same = (out_dir / reply["saved_as"]).read_bytes() == big.read_bytes()
    dlog.line(f"Resumed from byte {reply['resumed_from']:,}: only {reply['chunks']} of 16 chunks were "
              f"sent again; file {'IDENTICAL' if same else 'DIFFERENT'}", "green" if same else "red")
    results["interrupted upload resumed, file intact"] = reply["resumed_from"] > 0 and same
    c.close()

    dlog.rule("STEP 8 (S1): a client whose key is NOT authorized tries to connect")
    c = new_client(ckeys=evidence / "unauthorized_client")
    try:
        c.connect()
        results["unauthorized client rejected"] = False
    except Rejected as exc:
        dlog.line(f"Client refused: {exc}", "green")
        results["unauthorized client rejected"] = True

    dlog.rule("STEP 9 (U2): ATTACK ON THE NETWORK - proxy flips one ciphertext bit in transit")
    proxy = AttackerProxy(server.port, "flip:0", log=alog).start()
    c = new_client(port=proxy.port)
    c.connect()
    try:
        c.send_text("Transfer $100 to Alice")
        results["network bit-flip detected"] = False
    except ServerRejected:
        dlog.line("Server rejected the record the proxy modified -> integrity protection works", "green")
        results["network bit-flip detected"] = True
    proxy.stop()

    dlog.rule("STEP 10 (U2): ATTACK ON THE NETWORK - proxy replays a captured file chunk")
    proxy = AttackerProxy(server.port, "replay:1", log=alog).start()
    c = new_client(port=proxy.port)
    c.connect()
    try:
        c.send_file(blob)
        results["network replay detected"] = False
    except ServerRejected:
        dlog.line("Server rejected the duplicated record -> replay protection works", "green")
        results["network replay detected"] = True
    proxy.stop()

    dlog.rule("STEP 11 (U2 + P4): ATTACK ON THE NETWORK - proxy removes AES-256-GCM from the offer")
    proxy = AttackerProxy(server.port, "downgrade", log=alog).start()
    c = new_client(port=proxy.port)
    try:
        c.connect()
        results["downgrade attack detected"] = False
    except HandshakeError as exc:
        dlog.line(f"Client aborted: {exc}", "green")
        results["downgrade attack detected"] = True
    proxy.stop()

    dlog.rule("STEP 12: ATTACK - man-in-the-middle with a different server key")
    load_or_create_identity(evidence / "fake_server_key", allow_plaintext=True)
    c = new_client(evidence / "fake_server_key" / "server_identity.pub")
    try:
        c.connect()
        results["MITM detected"] = False
    except HandshakeError as exc:
        dlog.line(f"Client aborted: {exc}", "green")
        results["MITM detected"] = True

    dlog.rule("STEP 13 (P3): connection limits - a server with 2 session slots and 5 handshakes/min")
    small = SecureServer("127.0.0.1", 0, keys, out_dir, slog, allow_plaintext_key=True,
                         max_sessions=2, handshakes_per_minute=5)
    small.start()
    threading.Thread(target=small.serve_forever, daemon=True).start()
    held = [new_client(port=small.port), new_client(port=small.port)]
    for h in held:
        h.connect()
    try:
        new_client(port=small.port).connect()
        busy = False
    except Rejected as exc:
        dlog.line(f"3rd client refused: {exc}", "green")
        busy = True
    for h in held:
        h.close()
    limited = False
    for i in range(4):
        try:
            c = new_client(port=small.port)
            c.connect()
            c.close()
        except Rejected as exc:
            dlog.line(f"handshake {i + 3} in the same minute refused: {exc}", "green")
            limited = True
            break
    small.shutdown()
    results["session limit enforced"] = busy
    results["per-IP rate limit enforced"] = limited

    dlog.rule("SUMMARY")
    for k, v in results.items():
        dlog.line(f"  [{'PASS' if v else 'FAIL'}] {k}", "green" if v else "red")
    dlog.line(f"Transcript saved to {transcript}")
    server.shutdown()
    if not all(results.values()):
        sys.exit(1)


if __name__ == "__main__":
    main()
