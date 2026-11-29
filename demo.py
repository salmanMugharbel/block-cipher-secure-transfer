#!/usr/bin/env python3
"""
One-command end-to-end demonstration.

    python demo.py

Starts the real server (in a background thread, on a real TCP socket) and a
real client, then shows - for each step - the plaintext before encryption,
the ciphertext that crosses the network and the plaintext the server
recovers. A plain-text transcript is written to evidence/demo_transcript.txt.

Steps: handshake -> text message -> text file -> 300 KB binary file (multi
chunk) -> tamper attack -> replay attack -> MITM (wrong server key).
"""
from __future__ import annotations

import os
import threading
from pathlib import Path

from securechat.client_core import SecureClient, ServerRejected, make_event_printer
from securechat.crypto_engine import HandshakeError, load_or_create_identity
from securechat.display import Log
from server import SecureServer

BASE = Path(__file__).resolve().parent


def main() -> None:
    evidence = BASE / "evidence"
    evidence.mkdir(exist_ok=True)
    transcript = evidence / "demo_transcript.txt"
    transcript.unlink(missing_ok=True)
    slog = Log("SERVER", "magenta", transcript)
    clog = Log("CLIENT", "cyan", transcript)
    dlog = Log("DEMO  ", "blue", transcript)
    out_dir = BASE / "server_received"

    # The demo is self-contained, so it uses a throw-away DEVELOPMENT key in
    # demo_keys/ (unencrypted, git-ignored). Real deployments run server.py,
    # which keeps keys/server_identity.pem encrypted with a passphrase.
    server = SecureServer("127.0.0.1", 0, BASE / "demo_keys", out_dir, slog,
                          allow_plaintext_key=True)
    server.start()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    pub = BASE / "demo_keys" / "server_identity.pub"

    def new_client(key=pub):
        return SecureClient("127.0.0.1", server.port, key, make_event_printer(clog))

    results = {}

    dlog.rule("STEP 1: connect + authenticated key exchange")
    client = new_client()
    client.connect()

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

    dlog.rule("STEP 5: ATTACK - attacker flips one ciphertext bit in transit")
    c = new_client()
    c.connect()
    try:
        c.send_text("Transfer $100 to Alice", tamper=True)
        results["tampering detected"] = False
    except ServerRejected:
        dlog.line("Server rejected the modified record -> integrity protection works", "green")
        results["tampering detected"] = True

    dlog.rule("STEP 6: ATTACK - attacker replays a captured record")
    c = new_client()
    c.connect()
    c.send_text("Pay invoice #42 once")
    try:
        c.replay_last()
        results["replay detected"] = False
    except ServerRejected:
        dlog.line("Server rejected the replayed record -> replay protection works", "green")
        results["replay detected"] = True

    dlog.rule("STEP 7: ATTACK - man-in-the-middle with a different server key")
    load_or_create_identity(BASE / "evidence" / "fake_server_key", allow_plaintext=True)
    c = new_client(BASE / "evidence" / "fake_server_key" / "server_identity.pub")
    try:
        c.connect()
        results["MITM detected"] = False
    except HandshakeError as exc:
        dlog.line(f"Client aborted: {exc}", "green")
        results["MITM detected"] = True

    dlog.rule("SUMMARY")
    for k, v in results.items():
        dlog.line(f"  [{'PASS' if v else 'FAIL'}] {k}", "green" if v else "red")
    dlog.line(f"Transcript saved to {transcript}")
    server.shutdown()


if __name__ == "__main__":
    main()
