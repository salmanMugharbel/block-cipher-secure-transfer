#!/usr/bin/env python3
"""
Screenshot evidence for the Phase 2 improvements (requires Pillow).

    python demo.py                       # first: writes evidence/demo_transcript.txt
    python tools/phase2_evidence.py

1. runs server.py, tools/attacker_proxy.py and client.py as THREE SEPARATE
   PROCESSES on real TCP ports: an unauthorized client, an authorized one
   through an eavesdropping proxy, then the proxy flipping a bit
2. renders each of these consoles, the Phase 2 demo steps and the test run
   to PNG images in evidence/phase2/
"""
from __future__ import annotations

import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import capture_evidence  # noqa: E402
from capture_evidence import render, wait_port  # noqa: E402

_base_colour = capture_evidence.colour_for


def _colour(line: str):
    if line.rstrip().endswith("... ok") or line.strip() == "OK":
        return (126, 231, 135)                   # a passing test is green even if named "..._rejected"
    return _base_colour(line)


capture_evidence.colour_for = _colour

OUT = ROOT / "evidence" / "phase2"
PY = sys.executable
SERVER_PORT, PROXY_PORT = 5097, 6097


def clean(text: str) -> str:
    """Drop timestamps and shorten absolute paths so lines fit the image."""
    text = re.sub(r"^\[\d\d:\d\d:\d\d\] ", "", text, flags=re.M)
    return text.replace(str(ROOT) + "\\", "").replace(str(ROOT), ".")


def write(name: str, text: str) -> Path:
    p = OUT / f"{name}.txt"
    p.write_text(clean(text), encoding="utf-8")
    return p


def run(args: list[str]) -> str:
    r = subprocess.run([PY, *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                       timeout=60, env={**__import__("os").environ, "NO_COLOR": "1"})
    return r.stdout + r.stderr


def three_processes() -> None:
    keys, ck = ROOT / "demo_keys", ROOT / "demo_client_keys"
    pub = str(keys / "server_identity.pub")
    slog, plog = OUT / "server_console.log", OUT / "proxy_console.log"
    slog.unlink(missing_ok=True)
    server = subprocess.Popen([PY, "server.py", "--port", str(SERVER_PORT), "--keys", str(keys),
                               "--insecure-dev", "--log-file", str(slog)],
                              cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    procs = [server]
    try:
        wait_port(SERVER_PORT)
        cli: list[str] = []
        cli.append("PS> python client.py --client-keys evidence\\unauthorized_client --message \"hi\"")
        cli.append(run(["client.py", "--port", str(SERVER_PORT), "--server-key", pub,
                        "--client-keys", str(ROOT / "evidence" / "unauthorized_client"), "--message", "hi"]))
        cli.append("PS> python client.py --show-key --client-keys demo_client_keys")
        cli.append(run(["client.py", "--client-keys", str(ck), "--show-key"]))
        cli.append("PS> python server.py --keys demo_keys --authorize demo_client_keys\\client_identity.pub "
                   "--name alice")
        cli.append(run(["server.py", "--keys", str(keys), "--authorize", str(ck / "client_identity.pub"),
                        "--name", "alice"]))
        write("cli_authorize", "\n".join(cli))

        with open(plog, "w", encoding="utf-8") as fh:
            proxy = subprocess.Popen([PY, "tools/attacker_proxy.py", "--listen", str(PROXY_PORT),
                                      "--target", str(SERVER_PORT), "--attack", "flip:1",
                                      "--search", "Transfer $100"],
                                     cwd=ROOT, stdout=fh, stderr=subprocess.STDOUT,
                                     env={**__import__("os").environ, "NO_COLOR": "1",
                                          "PYTHONUNBUFFERED": "1"})
            procs.append(proxy)
            wait_port(PROXY_PORT)
            out = ["PS> python client.py --port 6097 --cipher chacha20-poly1305 "
                   "--message \"Meeting at 10:00\" --message \"Transfer $100 to Alice\"   (through the proxy)"]
            out.append(run(["client.py", "--port", str(PROXY_PORT), "--server-key", pub, "--client-keys",
                            str(ck), "--cipher", "chacha20-poly1305", "--message", "Meeting at 10:00",
                            "--message", "Transfer $100 to Alice"]))
            write("cli_through_proxy", "\n".join(out))
            time.sleep(1)
    finally:
        for p in reversed(procs):
            p.terminate()
            p.wait(5)
    write("server_console", slog.read_text(encoding="utf-8"))
    write("proxy_console", plog.read_text(encoding="utf-8"))


def demo_sections() -> None:
    text = (ROOT / "evidence" / "demo_transcript.txt").read_text(encoding="utf-8")
    parts = re.split(r"(?=^\[\d\d:\d\d:\d\d\] \[DEMO  \] =+ STEP)", text, flags=re.M)
    wanted = {"STEP 1:": "demo_01_mutual_auth", "STEP 5 ": "demo_05_chacha20",
              "STEP 6 ": "demo_06_rekey", "STEP 7 ": "demo_07_resume", "STEP 8 ": "demo_08_unauthorized",
              "STEP 9 ": "demo_09_proxy_flip", "STEP 10 ": "demo_10_proxy_replay",
              "STEP 11 ": "demo_11_downgrade", "STEP 13 ": "demo_13_limits"}
    for part in parts:
        for key, name in wanted.items():
            if key in part.splitlines()[0]:
                body = part.split("[DEMO  ] ======== SUMMARY")[0]
                lines = [ln for ln in body.splitlines()
                         if "ciphertext :" not in ln and "auth tag" not in ln and "AAD header" not in ln
                         and "nonce (IV)" not in ln and "X25519" not in ln and "signature   " not in ln]
                write(name, "\n".join(lines))
    summary = text[text.index("======== SUMMARY"):]
    write("demo_summary", "[DEMO  ] " + summary)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    three_processes()
    demo_sections()
    tests = run(["-m", "unittest", "discover", "-s", "tests", "-v"])
    write("tests", "PS> python -m unittest discover -s tests -v\n" + tests)
    titles = {
        "cli_authorize": "client.py / server.py  -  enrolling a client key (mutual authentication)",
        "cli_through_proxy": "client.py  -  connecting THROUGH the attacker proxy",
        "proxy_console": "python tools/attacker_proxy.py --attack flip:1 --search \"Transfer $100\"",
        "server_console": "python server.py  (separate process, real TCP port)",
        "tests": "python -m unittest discover -s tests -v",
    }
    for txt in sorted(OUT.glob("*.txt")):
        render(txt, txt.with_suffix(".png"), titles.get(txt.stem, f"python demo.py  -  {txt.stem}"),
               max_lines=200)


if __name__ == "__main__":
    main()
