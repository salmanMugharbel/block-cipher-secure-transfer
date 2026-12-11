#!/usr/bin/env python3
"""
Produce screenshot evidence automatically (requires Pillow):

    python tools/capture_evidence.py

1. starts server.py as a separate process (logging to evidence/server_log.txt)
2. runs gui_client.py --auto and screenshots the real GUI window
3. runs client.py (CLI) with a message, a file and both attack tests
4. renders the server console log and CLI output to PNG images
"""
from __future__ import annotations

import socket
import subprocess
import sys
import time
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
EVID = ROOT / "evidence"
PORT = 5099
PY = sys.executable


def wait_port(port: int, timeout: float = 10) -> None:
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError("server did not start")


def colour_for(line: str):
    low = line.lower()
    if any(w in low for w in ("!!!", "rejected", "failure", "error", "invalid", "mismatch", "leak")):
        return (255, 107, 107)
    if any(w in low for w in ("plaintext", "verified", "recovered", "identical", "handshake complete",
                              "not visible", "byte-for-byte")):
        return (126, 231, 135)
    if any(w in low for w in ("ciphertext", "nonce", "auth tag", "aad header", "<<<", ">>>")):
        return (240, 163, 58)
    if "=====" in line:
        return (121, 192, 255)
    return (201, 209, 217)


def render(text_file: Path, png: Path, title: str, max_lines: int = 140) -> None:
    lines = text_file.read_text(encoding="utf-8").splitlines()[:max_lines]
    font = ImageFont.truetype("C:/Windows/Fonts/consola.ttf", 15) if Path(
        "C:/Windows/Fonts/consola.ttf").exists() else ImageFont.load_default()
    lh, pad = 19, 14
    width = max(900, min(1900, int(max((font.getlength(ln) for ln in lines), default=600)) + 2 * pad))
    img = Image.new("RGB", (width, pad * 2 + lh * (len(lines) + 2)), (13, 17, 23))
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, width, lh + pad], fill=(36, 41, 47))
    d.text((pad, 6), title, font=font, fill=(255, 255, 255))
    for i, line in enumerate(lines):
        d.text((pad, pad + lh * (i + 2)), line, font=font, fill=colour_for(line))
    img.save(png)
    print("rendered", png)


def main() -> None:
    EVID.mkdir(exist_ok=True)
    log = EVID / "server_log.txt"
    log.unlink(missing_ok=True)
    keys = ROOT / "demo_keys"                       # throw-away development key
    pub = str(keys / "server_identity.pub")
    ckeys = str(ROOT / "demo_client_keys")          # v3: the client needs an authorized key
    subprocess.run([PY, str(ROOT / "client.py"), "--client-keys", ckeys, "--show-key"], cwd=ROOT,
                   check=True, capture_output=True)
    subprocess.run([PY, str(ROOT / "server.py"), "--keys", str(keys), "--authorize",
                    str(ROOT / "demo_client_keys" / "client_identity.pub"), "--name", "alice"],
                   cwd=ROOT, check=True)
    server = subprocess.Popen([PY, str(ROOT / "server.py"), "--port", str(PORT), "--log-file", str(log),
                               "--keys", str(keys), "--insecure-dev"],
                              cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    try:
        wait_port(PORT)
        subprocess.run([PY, str(ROOT / "gui_client.py"), "--port", str(PORT), "--server-key", pub,
                        "--client-keys", ckeys, "--auto", "--screenshot", str(EVID / "01_gui_client.png")], cwd=ROOT,
                       check=True, timeout=60)
        cli = subprocess.run([PY, str(ROOT / "client.py"), "--port", str(PORT), "--server-key", pub,
                              "--client-keys", ckeys,
                              "--message", "Hello from the command-line client!",
                              "--file", str(ROOT / "samples" / "secret_report.txt"),
                              "--tamper-test", "--replay-test"],
                             cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=60)
        (EVID / "cli_client_output.txt").write_text(cli.stdout + cli.stderr, encoding="utf-8")
        time.sleep(0.5)
    finally:
        server.terminate()
        server.wait(5)
    render(log, EVID / "02_server_console.png", "python server.py   (server side: ciphertext received -> plaintext recovered)")
    render(EVID / "cli_client_output.txt", EVID / "03_cli_client.png",
           "python client.py --message ... --file ... --tamper-test --replay-test")


if __name__ == "__main__":
    main()
