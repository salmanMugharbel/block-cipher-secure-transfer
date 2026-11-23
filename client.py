#!/usr/bin/env python3
"""
Secure Transfer CLIENT (command line)
=====================================
Encrypts messages / files with AES-256-GCM on the client side and sends the
ciphertext to the server.

Interactive:   python client.py
One-shot:      python client.py --message "hello" --file samples/secret_report.txt
Attack demos:  python client.py --tamper-test --replay-test

Interactive commands:
  <text>            send an encrypted text message
  /file <path>      send a file
  /tamper <text>    send a message but flip one ciphertext bit in transit
  /replay           re-send the previous frame (replay attack)
  /quit             disconnect
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from securechat.client_core import SecureClient, ServerRejected, make_event_printer
from securechat.crypto_engine import CryptoError
from securechat.display import Log
from securechat.protocol import ProtocolError

BASE_DIR = Path(__file__).resolve().parent


def build_client(args, log: Log) -> SecureClient:
    return SecureClient(args.host, args.port, args.server_key, make_event_printer(log))


def tamper_test(args, log: Log) -> None:
    log.rule("ATTACK 1: ciphertext modified in transit")
    c = build_client(args, log)
    c.connect()
    try:
        c.send_text("Transfer $100 to Alice", tamper=True)
        log.line("UNEXPECTED: tampered record was accepted", "red", "bold")
    except ServerRejected as exc:
        log.line(f"As expected the server REJECTED the tampered record: {exc}", "green", "bold")


def replay_test(args, log: Log) -> None:
    log.rule("ATTACK 2: replay of a captured record")
    c = build_client(args, log)
    c.connect()
    c.send_text("Pay invoice #42 once")
    try:
        c.replay_last()
        log.line("UNEXPECTED: replayed record was accepted", "red", "bold")
    except ServerRejected as exc:
        log.line(f"As expected the server REJECTED the replayed record: {exc}", "green", "bold")


def interactive(args, log: Log) -> None:
    client = build_client(args, log)
    client.connect()
    log.line("Type a message and press Enter. Commands: /file <path>  /tamper <text>  "
             "/replay  /quit", "bold")
    while True:
        try:
            line = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if not line:
            continue
        if line in ("/quit", "/exit"):
            break
        try:
            if not client.connected:
                log.line("Reconnecting (new session, new keys)...")
                client.connect()
            if line.startswith("/file "):
                client.send_file(Path(line[6:].strip().strip('"')))
            elif line.startswith("/tamper "):
                client.send_text(line[8:], tamper=True)
            elif line == "/replay":
                client.replay_last()
            elif line.startswith("/"):
                log.line("Unknown command", "red")
            else:
                client.send_text(line)
        except ServerRejected as exc:
            log.line(f"Server rejected the record and closed the session: {exc}", "red", "bold")
        except (OSError, CryptoError, ProtocolError) as exc:
            log.line(f"Error: {exc}", "red")
    if client.connected:
        client.close()


def main() -> None:
    ap = argparse.ArgumentParser(description="AES-256-GCM secure transfer client")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5050)
    ap.add_argument("--server-key", type=Path, default=BASE_DIR / "keys" / "server_identity.pub",
                    help="pinned server public key (hex)")
    ap.add_argument("--message", action="append", default=[], help="send this text (repeatable)")
    ap.add_argument("--file", action="append", default=[], type=Path, help="send this file (repeatable)")
    ap.add_argument("--tamper-test", action="store_true", help="demonstrate integrity protection")
    ap.add_argument("--replay-test", action="store_true", help="demonstrate replay protection")
    args = ap.parse_args()
    log = Log("CLIENT", "cyan")

    try:
        if not (args.message or args.file or args.tamper_test or args.replay_test):
            interactive(args, log)
            return
        if args.message or args.file:
            client = build_client(args, log)
            client.connect()
            for m in args.message:
                client.send_text(m)
            for f in args.file:
                client.send_file(f)
            client.close()
        if args.tamper_test:
            tamper_test(args, log)
        if args.replay_test:
            replay_test(args, log)
    except (OSError, CryptoError, ProtocolError, ServerRejected) as exc:
        log.line(f"Error: {exc}", "red", "bold")
        sys.exit(1)


if __name__ == "__main__":
    main()
