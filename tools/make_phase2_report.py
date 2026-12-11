#!/usr/bin/env python3
"""Build the Phase 2 improvement report (Word) from the evidence files.

    python demo.py && python benchmark.py && python tools/phase2_evidence.py
    python tools/make_phase2_report.py
"""
from __future__ import annotations

import re
import time
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
EV = ROOT / "evidence"
P2 = EV / "phase2"
OUT = ROOT / "Phase 2 Improvements - Report.docx"

doc = Document()
for sec in doc.sections:
    sec.left_margin = sec.right_margin = Cm(2.2)
    sec.top_margin = sec.bottom_margin = Cm(2)
doc.styles["Normal"].font.name = "Calibri"
doc.styles["Normal"].font.size = Pt(11)
fig_no = [0]


def p(text: str = "", lead: str | None = None):
    para = doc.add_paragraph()
    if lead:
        para.add_run(lead).bold = True
    para.add_run(text)
    return para


def bullet(text: str, lead: str | None = None, style: str = "List Bullet"):
    para = doc.add_paragraph(style=style)
    if lead:
        para.add_run(lead).bold = True
    para.add_run(text)


def code(text: str) -> None:
    para = doc.add_paragraph()
    r = para.add_run(text)
    r.font.name = "Consolas"
    r.font.size = Pt(9)


def shade(cell, fill: str) -> None:
    tc = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    tc.append(shd)


def table(header: list[str], rows: list[list[str]], widths: list[float]) -> None:
    t = doc.add_table(rows=1, cols=len(header))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, h in enumerate(header):
        c = t.rows[0].cells[i]
        c.text = ""
        r = c.paragraphs[0].add_run(h)
        r.bold = True
        r.font.size = Pt(9.5)
        shade(c, "DCE8F7")
    for row in rows:
        cells = t.add_row().cells
        for i, v in enumerate(row):
            cells[i].text = ""
            cells[i].paragraphs[0].add_run(str(v)).font.size = Pt(9.5)
    for row in t.rows:
        for i, w in enumerate(widths):
            row.cells[i].width = Cm(w)
    doc.add_paragraph()


def figure(path: Path, caption: str, width_cm: float = 16.5, max_h_cm: float = 21) -> None:
    w, h = Image.open(path).size
    width_cm = min(width_cm, max_h_cm * w / h)
    fig_no[0] += 1
    doc.add_picture(str(path), width=Cm(width_cm))
    doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    c = doc.add_paragraph()
    c.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = c.add_run(f"Figure {fig_no[0]}. {caption}")
    r.italic = True
    r.font.size = Pt(9.5)
    r.font.color.rgb = RGBColor(0x55, 0x55, 0x55)


bench = (EV / "benchmark_results.md").read_text(encoding="utf-8")
brows = [[c.strip() for c in ln.strip("|").split("|")] for ln in bench.splitlines()
         if ln.startswith("| AES") or ln.startswith("| ChaCha")]
rec_rows = [r for r in brows if len(r) == 5 and ("KiB" in r[1] or " B" in r[1]) and "MB" not in r[1]]
xfer_rows = [r for r in brows if "MB" in r[1]]
tests_txt = (P2 / "tests.txt").read_text(encoding="utf-8")
n_tests = int(re.search(r"Ran (\d+) tests", tests_txt).group(1))
summary = (P2 / "demo_summary.txt").read_text(encoding="utf-8")
n_pass = summary.count("[PASS]")
n_checks = n_pass + summary.count("[FAIL]")

# ==========================================================================
doc.add_heading("Improving the AES-256-GCM Secure Transfer Project — Phase 2", level=1)
p(time.strftime("%b %d, %Y") + " · Salman Mugharbel · protocol version 3")

doc.add_heading("1. Introduction", level=2)
p("The teacher asked for the block cipher project to be improved. The project already met the "
  "original assignment: a client encrypts messages and files with AES-256-GCM, only ciphertext "
  "crosses the network, and the server decrypts, verifies and recovers the exact plaintext.")
p("The improvement proposal for the project lists 18 suggestions in three phases. Phase 1, the quick "
  "wins, was already done in version 2: length padding, an encrypted server key, a wire capture, "
  "benchmarks and continuous integration. This report covers Phase 2, the core security and "
  "robustness upgrades. All six Phase 2 items are now implemented, tested and demonstrated:")
table(["ID", "Improvement", "Gap it closes"], [
    ["S1", "Mutual authentication", "the server accepted any client; only the server proved its identity"],
    ["S2", "Automatic re-keying", "one key per direction for the whole session, no matter how long"],
    ["P1", "Resumable file transfers", "a dropped connection deleted the partial file and restarted from zero"],
    ["P3", "Worker pool and connection limits", "one thread per connection, no limit, no handshake timeout"],
    ["P4", "Version and cipher-suite negotiation", "fixed protocol magic, only AES-256-GCM possible"],
    ["U2", "Man-in-the-middle attacker proxy", "attacks were only simulated inside the client"],
], [1.2, 5.5, 9.8])
p(f"All {n_tests} automated tests pass: the 28 earlier tests plus {n_tests - 28} new ones. The "
  f"end-to-end demonstration passes {n_pass} of {n_checks} checks. The code passes ruff (lint) and "
  f"mypy (type checks).", "Result. ")

# --------------------------------------------------------------------------
doc.add_heading("2. The new handshake (protocol v3)", level=2)
p("S1 and P4 both change the handshake, so it was redesigned once for both. The protocol "
  "identifier changed from STv2 to STv3, and older clients are refused. Each message is "
  "length-prefixed on the TCP connection:")
table(["#", "Message", "Direction", "Contents"], [
    ["1", "ClientHello", "client → server", "'STv3' | number of suites | suite ids | client X25519 public key | 32-byte random"],
    ["2", "ServerHello", "server → client", "chosen suite | server X25519 public key | 32-byte random | Ed25519 signature of the transcript"],
    ["3", "ClientAuth (new)", "client → server", "client Ed25519 public key | Ed25519 signature of the same transcript"],
    ["4", "HANDSHAKE_OK (new)", "server → client", "first encrypted record: proves both sides derived the same keys"],
    ["–", "REJECT (new)", "server → client", "plaintext refusal: unknown client, no common suite, server busy, rate limit"],
], [0.7, 3.3, 2.7, 9.8])
code("transcript = SHA-256(label | ClientHello | chosen suite | server X25519 | server random | server Ed25519 key)\n"
     "keys       = HKDF-SHA256(X25519 shared secret, salt = both randoms,\n"
     "                         info = label | SHA-256(transcript | client Ed25519 key))")
p("The client's list of offered suites is inside the transcript that the server signs. If an "
  "attacker removes a suite from the ClientHello to force a different choice (a downgrade attack), "
  "the client checks the signature against its original message, the check fails and the client "
  "aborts. Section 7 shows this attack carried out by the proxy.", "Downgrade protection. ")

# --------------------------------------------------------------------------
doc.add_heading("3. S1 — Mutual authentication", level=2)
p("Before this change only the server proved its identity, so anyone who could reach the port could "
  "upload files. Now every client has its own Ed25519 key pair in client_keys/, created on first "
  "use. During the handshake the client signs the same transcript the server signed. The server "
  "verifies the signature and then looks the key up in keys/authorized_clients.txt. A client with "
  "an invalid signature or an unknown key receives a REJECT frame and no session keys are derived.")
p("Enrolling a client is a two-step process, similar to adding an SSH key:")
code("python client.py --show-key        (on the client: prints its public key)\n"
     "python server.py --authorize client_keys/client_identity.pub --name alice\n"
     "                                  (on the server: allows that key)")
p("The server reads the list on every handshake, so a client can be added or removed without "
  "restarting the server. Partial uploads are stored per client identity, so one client cannot "
  "resume, or see the existence of, another client's upload.")
figure(P2 / "cli_authorize.png", "Separate processes: an unknown client is refused, then its key is "
       "enrolled with --show-key and --authorize.", 14)
figure(P2 / "demo_08_unauthorized.png", "Demo step 8: the server rejects a valid but unauthorized key.", 15)
figure(P2 / "demo_01_mutual_auth.png", "Demo step 1: both sides report the authenticated client "
       "'alice' and the negotiated suite.", 14)

# --------------------------------------------------------------------------
doc.add_heading("4. P4 — Cipher-suite negotiation (AES-256-GCM or ChaCha20-Poly1305)", level=2)
p("The client offers up to eight suites in order of preference. The server chooses the first one "
  "that it also allows (server option --ciphers) and announces the choice in the signed "
  "ServerHello. Two suites are implemented. Both are AEAD ciphers with a 256-bit key, a 96-bit "
  "nonce and a 128-bit tag, so the record format, nonce counter and padding stay the same:")
bullet("AES-256-GCM, the block cipher and the default. It is fastest on CPUs with AES-NI.", "Suite 1: ")
bullet("ChaCha20-Poly1305, a stream cipher with a MAC. It is fastest on CPUs without AES hardware, "
       "such as many phones and IoT devices.", "Suite 2: ")
p("This follows the block vs stream cipher comparison: AES-GCM was faster on this laptop, while "
  "ChaCha20 was about 32 times faster when neither had hardware support. Clients can choose "
  "with --cipher.")
table(["Cipher suite", "Record size", "Encrypt (MB/s)", "Decrypt + verify (MB/s)", "Wire bytes / plaintext byte"],
      rec_rows, [3.6, 2.4, 3, 3.8, 3.7])
figure(P2 / "demo_05_chacha20.png", "Demo step 5: a client that offers only ChaCha20-Poly1305 gets it; "
       "every record is encrypted with the stream cipher.")

# --------------------------------------------------------------------------
doc.add_heading("5. S2 — Automatic re-keying", level=2)
p("Before this change a long session encrypted unlimited data under one key. Now each direction "
  "counts the bytes, records and time since its last key change. When a limit is reached, the "
  "default being 1 GiB, 1 million records or 1 hour, the sender does three things. It seals a "
  "KEY_UPDATE record under the old key. It derives the next key. It restarts the nonce counter at 0:")
code("K(i+1) = HKDF-SHA256(K(i), info = label | \"key update\" | i+1)")
p("The receiver opens the KEY_UPDATE record, which is authenticated like any other, and switches to "
  "the same next key. HKDF is one-way, so a leaked key exposes only its own window of traffic: "
  "earlier keys cannot be computed from it. The old key object is dropped. Restarting the "
  "counter is safe because the key changes at the same moment, so no (key, nonce) pair repeats. A "
  "record replayed from an earlier key period fails the tag check. The limits can be changed with "
  "--rekey-bytes, --rekey-records and --rekey-seconds.")
figure(P2 / "demo_06_rekey.png", "Demo step 6: with the limit lowered to 100 KB, one 300 KB upload "
       "changes keys twice. Client and server show the same new key check values, and the file "
       "arrives intact.")

# --------------------------------------------------------------------------
doc.add_heading("6. P1 — Resumable file transfers", level=2)
p("Before this change any error deleted the partial file, so a dropped connection restarted a large "
  "upload from zero. Now the server keeps the partial file in server_received/.partial/. Its name "
  "is derived from the client's identity, the file's SHA-256 and the file size. FILE_START is now "
  "always answered with the offset to continue from. When the same client announces the same file "
  "again, the server re-hashes the bytes it already has and replies with their count, and the "
  "client seeks to that offset and sends only the rest. The final SHA-256 check covers the whole "
  "file, so a resumed file is verified exactly like one sent in a single session.")
p("Only authenticated, decrypted bytes are ever written to a partial file. A file whose final hash "
  "does not match is deleted, and two sessions cannot write to the same partial file at the same "
  "time.", "Safety. ")
figure(P2 / "demo_07_resume.png", "Demo step 7: the connection is cut at 39%. After reconnecting, the "
       "server reports 393,216 bytes already received, only 10 of 16 chunks are sent, and the "
       "SHA-256 matches.")

# --------------------------------------------------------------------------
doc.add_heading("7. U2 — Man-in-the-middle attacker proxy", level=2)
p("In version 2 the tamper and replay attacks were simulated by the client itself. "
  "tools/attacker_proxy.py is a separate program on the network path between client and server. "
  "It has no keys. It parses every frame, prints what an attacker can see and can attack the traffic:")
table(["Attack", "What the proxy does", "Result"], [
    ["flip:N", "changes 1 bit of encrypted record N", "AEAD tag check fails, server rejects the record"],
    ["replay:N", "delivers record N twice", "sequence check fails: replay detected"],
    ["drop:N", "removes record N", "sequence gap detected"],
    ["reorder:N", "swaps records N and N+1", "reorder detected"],
    ["downgrade", "removes AES-256-GCM from the ClientHello", "server signature invalid, client aborts"],
    ["--search TEXT", "looks for plaintext on the wire", "0 hits: only ciphertext is visible"],
], [2.6, 6.4, 7.5])
p("For the screenshots below the server, the proxy and the client ran as three separate processes on "
  "real TCP ports (5097 and 6097). The client sent two messages through the proxy with ChaCha20-Poly1305. "
  "The proxy forwarded the first unchanged and flipped one bit in the second.")
figure(P2 / "proxy_console.png", "Attacker's view: handshake values, record types and sequence "
       "numbers are visible, the content is not; 'Transfer $100' was never seen in clear.")
figure(P2 / "server_console.png", "Server (separate process): the first message decrypts, the "
       "modified one fails the authentication tag and the session is terminated.")
figure(P2 / "demo_10_proxy_replay.png", "Demo step 10: the proxy delivers a file chunk twice; the "
       "server detects the replay.")
figure(P2 / "demo_11_downgrade.png", "Demo step 11: the proxy edits the cipher offer; the signed "
       "transcript no longer matches and the client aborts.", 16.5)

# --------------------------------------------------------------------------
doc.add_heading("8. P3 — Worker pool and connection limits", level=2)
p("Before this change the server started a new thread for every connection with no upper limit, and "
  "a client could hold a connection open without finishing the handshake. Now:")
bullet("Sessions run in a fixed ThreadPoolExecutor (--max-sessions, default 32). When all slots are "
       "busy, a new client gets REJECT 'server busy' immediately instead of a hidden queue.", "Worker pool: ")
bullet("Each client IP address may start at most 30 handshakes per minute (--rate-limit), counted "
       "in a sliding 60-second window.", "Rate limit: ")
bullet("The handshake must finish within 10 seconds, which stops slow-loris connections. "
       "After that the normal 300-second idle limit applies.", "Handshake timeout: ")
p("While testing on Windows, a refused client sometimes received a connection reset instead of "
  "the REJECT reason. Windows sends a reset when a socket is closed with unread data. The server "
  "now reads and discards what the client has already sent before it closes. It does the same "
  "after sending an ERROR record, so clients always see the reason.", "Finding. ")
figure(P2 / "demo_13_limits.png", "Demo step 13: a server with 2 slots and 5 handshakes/min refuses "
       "the 3rd simultaneous client, then the 6th handshake within a minute.")

# --------------------------------------------------------------------------
doc.add_heading("9. Testing and quality", level=2)
table(["Area", "New tests"], [
    ["S1 mutual authentication", "authorized client is named; unknown key rejected; list reloaded without restart"],
    ["P4 negotiation", "ChaCha20 negotiated and used; client preference order; no common suite rejected; suite parsing"],
    ["S2 re-keying", "key change resets the counter; old-key record rejected after re-key; 3+ key updates during a file transfer"],
    ["P1 resume", "resume after a dropped connection; another client cannot resume your upload"],
    ["P3 limits", "session limit and free slot; per-IP rate limit; silent client dropped after the handshake timeout"],
    ["U2 proxy", "eavesdropper sees no plaintext; bit flip, replay, drop, reorder and downgrade all detected"],
], [4.5, 12])
p(f"Results: {n_tests} tests pass in about 1.5 s, repeated several times to check that the "
  "network tests are stable. Line coverage of securechat/ and server.py is 78%. The "
  "uncovered lines are mainly the interactive command-line paths. ruff and mypy report no issues. "
  "The existing CI workflow runs the same tests, the demo and the wire capture on Windows and "
  "Linux. This version has not been pushed yet, so CI has not run on GitHub.")
figure(P2 / "tests.png", "All tests passing.", 14)
figure(EV / "04_wire_capture.png", "Wire capture repeated with protocol v3: the new ClientAuth frame "
       "is visible, and no plaintext appears anywhere on the wire.")
figure(P2 / "demo_summary.png", "demo.py summary: all checks pass.", 12)

doc.add_heading("Performance after the changes", level=3)
table(["Cipher suite", "File size", "Time (s)", "Throughput (MB/s)", "SHA-256 verified"], xfer_rows,
      [3.6, 2.4, 2.4, 3.6, 3.4])
p("A complete transfer over TCP on localhost runs at about 130 MB/s with either suite. The "
  "new features add almost no cost: a key update happens once per GiB, and the handshake adds "
  "one signature on each side.")

# --------------------------------------------------------------------------
doc.add_heading("10. Limitations and next steps", level=2)
bullet("The client key is stored unencrypted unless CLIENT_KEY_PASSPHRASE is set, like an SSH key "
       "without a passphrase. The server key stays encrypted by default.")
bullet("Partial uploads that are never resumed stay in .partial/. A clean-up of old partials "
       "would be a small addition.")
bullet("The client's public key is sent in clear in ClientAuth, so an eavesdropper can tell which "
       "client is connecting. TLS 1.3 avoids this by encrypting the client certificate.")
bullet("The GUI client works with the new options, but its screenshot was not retaken for this "
       "report.")
bullet("Phase 3 of the proposal remains optional: encrypted downloads (P2), a server dashboard (U3), "
       "one-click packaging (U5), fuzz testing (E4) and a multi-client chat room (P5).")

doc.add_heading("Files changed", level=3)
table(["File", "Change"], [
    ["securechat/crypto_engine.py", "cipher suites, RekeyPolicy and key update, client keys, authorized_clients.txt"],
    ["securechat/protocol.py", "v3 handshake (negotiation, ClientAuth, REJECT, HANDSHAKE_OK), KEY_UPDATE handling"],
    ["securechat/client_core.py", "client identity, suite choice, re-key events, resumable send_file"],
    ["server.py", "worker pool, limits, timeout, client authorization, resumable FileReceiver, new options"],
    ["client.py, gui_client.py", "--show-key, --client-keys, --cipher"],
    ["tools/attacker_proxy.py", "new: man-in-the-middle proxy"],
    ["tools/phase2_evidence.py, make_phase2_report.py", "new: screenshots and this report"],
    ["demo.py, benchmark.py, tools/wire_capture.py, tools/capture_evidence.py", "updated for v3"],
    ["tests/test_securechat.py", f"{n_tests - 28} new tests"],
], [7, 9.5])

doc.save(OUT)
print("saved", OUT)
