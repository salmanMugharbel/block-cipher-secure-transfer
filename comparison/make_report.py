#!/usr/bin/env python3
"""Build the Word report from comparison/results/ and comparison/screenshots/.

    python comparison/make_report.py
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

HERE = Path(__file__).resolve().parent
SHOTS = HERE / "screenshots"
OUT = HERE.parent / "Block vs Stream Cipher - Comparison Report.docx"
R = json.loads((HERE / "results" / "results.json").read_text(encoding="utf-8"))
NAMES = ["AES-256-CBC", "ChaCha20", "AES-256-GCM", "ChaCha20-Poly1305"]

doc = Document()
for s in doc.sections:
    s.left_margin = s.right_margin = Cm(2.2)
    s.top_margin = s.bottom_margin = Cm(2)
st = doc.styles["Normal"]
st.font.name = "Calibri"
st.font.size = Pt(11)
fig_no = [0]


def p(text: str = "", bold_lead: str | None = None, italic: bool = False):
    para = doc.add_paragraph()
    if bold_lead:
        para.add_run(bold_lead).bold = True
    r = para.add_run(text)
    r.italic = italic
    return para


def bullet(text: str, lead: str | None = None):
    para = doc.add_paragraph(style="List Bullet")
    if lead:
        para.add_run(lead).bold = True
    para.add_run(text)


def shade(cell, hex_fill: str) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_fill)
    tcPr.append(shd)


def table(header: list[str], rows: list[list[str]], widths: list[float] | None = None):
    t = doc.add_table(rows=1, cols=len(header))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, h in enumerate(header):
        c = t.rows[0].cells[i]
        c.text = ""
        run = c.paragraphs[0].add_run(h)
        run.bold = True
        run.font.size = Pt(9.5)
        shade(c, "DCE8F7")
    for row in rows:
        cells = t.add_row().cells
        for i, v in enumerate(row):
            cells[i].text = ""
            cells[i].paragraphs[0].add_run(str(v)).font.size = Pt(9.5)
    if widths:
        for row in t.rows:
            for i, w in enumerate(widths):
                row.cells[i].width = Cm(w)
    doc.add_paragraph()
    return t


def figure(name: str, caption: str, width_cm: float = 16.5) -> None:
    fig_no[0] += 1
    doc.add_picture(str(SHOTS / name), width=Cm(width_cm))
    doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    c = doc.add_paragraph()
    c.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = c.add_run(f"Figure {fig_no[0]}. {caption}")
    r.italic = True
    r.font.size = Pt(9.5)
    r.font.color.rgb = RGBColor(0x55, 0x55, 0x55)


def code(text: str) -> None:
    para = doc.add_paragraph()
    r = para.add_run(text)
    r.font.name = "Consolas"
    r.font.size = Pt(9.5)


def fmt_size(s: str) -> str:
    n = int(s)
    return f"{n // 1048576} MiB" if n >= 1048576 else f"{n // 1024} KiB" if n >= 1024 else f"{n} B"


# --------------------------------------------------------------------------
thr = R["speed"]["throughput"]
sizes = list(thr["AES-256-CBC"])
big = sizes[-1]
sw = R["software"]
mem = R["memory"]
rel = R["reliability"]
tr = R["transfer"]
trials = rel.get("trials", 2000)

doc.add_heading("Block Cipher vs Stream Cipher — Speed, Memory and Reliability on the Client Side", level=1)
p(time.strftime("%b %d, %Y") + " · Salman Mugharbel · follow-up to the AES-256-GCM secure transfer project")

# 1 ------------------------------------------------------------------------
doc.add_heading("1. Task", level=2)
p("The task is to compare a block cipher with a stream (sequence) cipher, using the client side "
  "of the previous project as the example, and to compare their reliability, speed and memory use.")
p("In the previous project the client encrypted messages and files with the AES block cipher "
  "(AES-256-GCM) before sending them to the server. For this task I wrote a comparison program, "
  "comparison/compare_ciphers.py. It runs the same kind of client work (encrypting chat messages "
  "and sending a file to a TCP server) with a block cipher and with a stream cipher, and measures:")
bullet("encryption and decryption throughput for 64 B to 16 MiB of data, messages per second for "
       "short chat messages, the same algorithms without hardware help, and a real 100 MiB file "
       "transfer from client to server.", "Speed: ")
bullet("bytes sent on the network (padding, IV, tag), client RAM, how much data must be buffered "
       "before output appears, and the internal state of each algorithm.", "Memory: ")
bullet("what happens when a bit is flipped, a byte is lost, an attacker edits the message, or the "
       "client reuses a nonce.", "Reliability: ")

# 2 ------------------------------------------------------------------------
doc.add_heading("2. Block ciphers and stream ciphers", level=2)
p("A block cipher is a keyed permutation of a fixed-size block. AES always turns exactly 16 bytes "
  "of plaintext into 16 bytes of ciphertext through 14 rounds (AES-256) of SubBytes, ShiftRows, "
  "MixColumns and AddRoundKey. Longer data needs a mode of operation (CBC, CTR, GCM), and the last "
  "block must be padded if the mode works on whole blocks.", "Block cipher. ")
p("A stream cipher generates a pseudo-random keystream from the key and a nonce and XORs it with "
  "the data byte by byte: C = P ⊕ keystream. There are no blocks to fill and no padding. ChaCha20 "
  "(RFC 8439) builds its keystream from a 64-byte state with 20 rounds of add-rotate-XOR. It is the "
  "stream cipher used in TLS 1.3, SSH and WireGuard.", "Stream (sequence) cipher. ")
table(["", "Block cipher: AES-256", "Stream cipher: ChaCha20"], [
    ["Unit of work", "16-byte block", "1 byte (keystream in 64-byte blocks)"],
    ["Key / nonce", "256-bit key, IV/nonce depends on the mode", "256-bit key, 96-bit nonce + counter"],
    ["Core operations", "S-box look-ups, GF(2^8) multiplication, XOR", "32-bit add, rotate, XOR (ARX)"],
    ["Padding", "needed in ECB/CBC", "never"],
    ["Hardware support", "AES-NI on most desktop/laptop CPUs", "none needed, fast in plain software"],
    ["Authenticated version", "AES-GCM", "ChaCha20-Poly1305"],
], [3.5, 6.5, 6.5])
p("Four ciphers were compared, two of each family. All use 256-bit keys and come from the "
  "same library (cryptography / OpenSSL), so the comparison is fair:")
table(["Cipher", "Family", "Authenticated", "Role in the comparison"], [
    ["AES-256-CBC", "block", "no", "the classic block-cipher mode, shows padding and error propagation"],
    ["ChaCha20", "stream", "no", "the pure stream cipher"],
    ["AES-256-GCM", "block", "yes (AEAD)", "the mode the previous project's client uses"],
    ["ChaCha20-Poly1305", "stream", "yes (AEAD)", "the stream-cipher equivalent of AES-GCM"],
], [3.6, 1.8, 2.6, 8.5])
p("AES-GCM uses AES in counter mode, which makes it behave like a stream cipher: "
  "AES encrypts a counter and the output is XORed with the data. So GCM has no padding "
  "and no error propagation, but it shares the stream-cipher weakness of nonce reuse. "
  "The results below show this.", "Note. ")

# 3 ------------------------------------------------------------------------
doc.add_heading("3. Test program and environment", level=2)
p("The program runs four groups of tests and prints every result in the console. The screenshots "
  "below are the program's own console output, rendered with the same tool the previous project "
  "used for its evidence (tools/capture_evidence.py). Charts are drawn from the saved results "
  "(results/results.json) by make_charts.py.")
code("python comparison\\compare_ciphers.py     # all tests, about 2 minutes\n"
     "python comparison\\make_charts.py         # charts + console screenshots\n"
     "python comparison\\make_report.py         # this report")
p("Test machine: Windows 11, Intel 64-bit CPU (Family 6 Model 142, 8 logical CPUs) with AES-NI, "
  "Python 3.14, cryptography 50.0.2 with OpenSSL 4.0.3. Every speed figure is the best of three runs.")
figure("01_setup_and_speed.png", "Console output: ciphers under test and the speed tests (Test 1 and 1b).")

# 4 ------------------------------------------------------------------------
doc.add_heading("4. Speed", level=2)
doc.add_heading("4.1 Throughput with the library (AES-NI available)", level=3)
table(["Data size"] + [f"{n}\nenc / dec (MB/s)" for n in NAMES],
      [[fmt_size(s)] + [f"{thr[n][s]['encrypt']:,.0f} / {thr[n][s]['decrypt']:,.0f}" for n in NAMES]
       for s in sizes], [2.2, 3.6, 3.6, 3.6, 3.6])
figure("chart_1_speed.png", "Encryption throughput by data size (higher is better).")
ops = R["speed"]["small_msg_ops"]
p(f"With hardware support the block cipher in GCM mode was the fastest for large data "
  f"({thr['AES-256-GCM'][big]['encrypt']:,.0f} MB/s for {fmt_size(big)}, compared with "
  f"{thr['ChaCha20-Poly1305'][big]['encrypt']:,.0f} MB/s for ChaCha20-Poly1305). The CPU runs each "
  f"AES round as one AES-NI instruction. AES-CBC was the slowest "
  f"({thr['AES-256-CBC'][big]['encrypt']:,.0f} MB/s). CBC encryption is sequential, because every "
  f"block needs the previous ciphertext block, so the CPU cannot process several blocks in parallel. "
  f"It also needs a padded copy of the data. For short 64-byte chat messages the fixed cost of each "
  f"call matters most: GCM and ChaCha20-Poly1305 are almost equal "
  f"({ops['AES-256-GCM']:,.0f} and {ops['ChaCha20-Poly1305']:,.0f} messages/s).", "Result. ")

doc.add_heading("4.2 Speed without hardware acceleration", level=3)
p("Many clients, such as cheap phones, routers and IoT devices, have no AES instructions. To see the "
  "algorithms' own cost, the program encrypts 64 KiB with two from-scratch Python implementations. "
  "The AES one comes from the previous project's aes_explained.py. The ChaCha20 one was written for "
  "this task and checked against the RFC 8439 test vector and the library. Both are checked "
  "automatically before timing.")
table(["Implementation", "Speed (KiB/s)"],
      [["AES-256, pure Python", f"{sw['AES-256 (pure Python)']:.1f}"],
       ["ChaCha20, pure Python", f"{sw['ChaCha20 (pure Python)']:.1f}"]], [8, 4])
figure("chart_2_software.png", "Same algorithms in pure software: the stream cipher is much faster.", 13)
p(f"Without hardware help the stream cipher is {sw['ratio_chacha_over_aes']:.0f}× faster. ChaCha20 "
  "uses only add, rotate and XOR. AES needs S-box look-ups and GF(2^8) multiplications in "
  "MixColumns in every round. This is why TLS clients on phones prefer ChaCha20-Poly1305.", "Result. ")

doc.add_heading("4.3 Client → server file transfer (the client example)", level=3)
p("The client splits a 100 MiB file into 64 KiB records, encrypts each record with a new nonce "
  "(nonce = record counter, as in the previous project) and sends it over TCP. The server decrypts "
  "every record and returns a SHA-256 hash of the plaintext, which the client compares with its own.")
table(["Cipher", "Time (s)", "MB/s", "Extra bytes on wire", "Client peak RAM", "SHA-256 OK"],
      [[n, f"{tr[n]['seconds']:.3f}", f"{tr[n]['mbps']:,.0f}",
        f"{tr[n]['overhead']:,} B ({100 * tr[n]['overhead'] / (100 * 1048576):.2f} %)",
        f"{tr[n]['client_peak'] / 1024:,.0f} KiB", "yes" if tr[n]["ok"] else "NO"] for n in NAMES],
      [3.6, 1.8, 1.6, 4.0, 2.8, 2.0])
figure("04_client_transfer.png", "Console output: the client sends a 100 MiB file with each cipher; "
       "the server verifies the SHA-256 hash.")
p("In a real transfer the differences are smaller, because socket copies, hashing and framing take "
  "time too. All four ciphers delivered the file correctly. The authenticated ciphers were the "
  "fastest here because the one-shot AEAD call is very efficient.")

# 5 ------------------------------------------------------------------------
doc.add_heading("5. Memory", level=2)
doc.add_heading("5.1 Size of the ciphertext (bytes on the wire)", level=3)
wire = mem["wire_bytes"]
rows = []
for m in ["1", "15", "16", "17", "100", "1000"]:
    rows.append([f"{m} B"] + [f"{wire[n][m]} (+{wire[n][m] - int(m)})" for n in NAMES])
table(["Plaintext"] + NAMES, rows, [2.2, 3.6, 3.6, 3.6, 3.6])
figure("chart_3_size.png", "Bytes sent for one short message (IV/nonce + ciphertext + tag).")
p("The block cipher in CBC mode must pad to a whole 16-byte block. A 1-byte message becomes "
  "16 bytes, and a 16-byte message becomes 32 bytes because PKCS#7 always adds padding. The stream "
  "cipher's ciphertext is exactly as long as the plaintext, so ChaCha20 only adds its 16-byte nonce. "
  "The AEAD modes add a 12-byte nonce and a 16-byte tag, the price of integrity protection.")

doc.add_heading("5.2 Buffering on the client", level=3)
buf = mem["buffering"]
p("The client typed 'HELLO' one key at a time into an incremental encryptor:")
table(["Cipher", "Ciphertext bytes produced after each key", "Meaning"],
      [[n, str(buf[n]), "sent at once" if all(buf[n]) else "held back until 16 bytes are collected"]
       for n in buf], [3.6, 6, 6.9])
p("A stream cipher can encrypt and send each byte immediately, which suits interactive traffic "
  "such as terminals, voice and keystrokes. A block cipher in CBC mode must wait for 16 bytes or pad "
  "the block. That costs latency, extra buffer memory and extra bytes on the wire.")

doc.add_heading("5.3 Client RAM and algorithm state", level=3)
ram = mem["ram"]
table(["Cipher", "Encrypt 64 MiB at once", "Encrypt in 64 KiB records"],
      [[n, f"{ram[n]['whole'] / 1048576:.1f} MiB", f"{ram[n]['chunked'] / 1024:.0f} KiB"] for n in NAMES],
      [4.5, 5, 5])
p("Encrypting a whole file at once needs an output buffer as large as the file. CBC needs about "
  "double, because it first builds a padded copy of the input. Encrypting record by record, as the "
  "previous project does, keeps client memory under 200 KiB for every cipher, so the protocol design "
  "matters more than the cipher family. At the algorithm level the stream cipher is smaller: AES-256 "
  "keeps 15 round keys (240 B) plus a 256-byte S-box, and fast software versions use about 4 KiB of "
  "lookup tables. ChaCha20 needs only its 64-byte state and no tables. This matters on "
  "microcontroller clients.")
figure("02_memory.png", "Console output: ciphertext size, buffering and RAM (Test 2).")

# 6 ------------------------------------------------------------------------
doc.add_heading("6. Reliability", level=2)
flip, loss, det = rel["bit_flip"], rel["byte_loss"], rel["detection"]
doc.add_heading("6.1 One bit flipped in transit", level=3)
p(f"In a 4 KiB message, one bit of ciphertext byte 1000 was flipped. With AES-CBC "
  f"{flip['AES-256-CBC']['bad_bytes']} plaintext bytes were wrong after decryption: the whole 16-byte "
  f"block became random, and the same bit flipped in the next block (error propagation). With ChaCha20 "
  f"only {flip['ChaCha20']['bad_bytes']} byte, in fact the same single bit, was wrong, so a stream cipher does "
  f"not spread errors. Both unauthenticated ciphers accepted the damaged data without any warning. "
  f"Both AEAD ciphers rejected it.")
doc.add_heading("6.2 One byte lost", level=3)
p(f"When a byte is deleted, the stream cipher loses synchronisation. Every following byte is XORed "
  f"with the wrong keystream, and only {loss['ChaCha20']['correct_bytes']} of 4095 bytes were correct: "
  f"the 1000 bytes before the loss plus a few chance matches. CBC cannot decrypt at all when the length "
  f"is no longer a multiple of 16. If a whole block is lost, CBC resynchronises by itself and only "
  f"one block is damaged ({loss['AES-256-CBC']['correct_bytes']}/4080 bytes correct). Here the "
  f"block cipher is more reliable. In practice TCP prevents data loss, and the AEAD modes detect it.")
doc.add_heading("6.3 Detection of modified data", level=3)
table(["Cipher", "Modifications detected", "Rate"],
      [[n, f"{det[n]}/{trials}", f"{100 * det[n] / trials:.2f} %"] for n in NAMES], [4.5, 4.5, 3])
p("Without authentication neither family can detect changes. CBC notices only when the padding in "
  "the last block happens to break, which was under 1 % of cases. AES-GCM and ChaCha20-Poly1305 "
  "detected every one of the modifications.")
doc.add_heading("6.4 Targeted attack and nonce reuse", level=3)
atk = rel["attack"]
p(f"An attacker who knows the message 'PAY 0100 USD TO BOB' can change the amount to 9999 without the "
  f"key. With ChaCha20 they XOR the difference into the ciphertext, and with CBC they XOR it into the "
  f"IV. The server decrypted '{atk['ChaCha20']}' and '{atk['AES-256-CBC']}'. Both AEAD modes rejected "
  f"the forged message.")
p("When a buggy client reuses the same key and nonce for two messages, the stream cipher fails "
  "completely. The two ciphertexts were encrypted with the same keystream, so C1 ⊕ C2 = P1 ⊕ P2, "
  "and knowing message 1 reveals all of message 2. AES-GCM fails the same way, because it runs as "
  "a stream in counter mode. CBC with a repeated IV only shows that the first blocks of the two "
  "messages are equal. The previous project prevents this with a counter nonce that never repeats.")
figure("03_reliability.png", "Console output: reliability tests (Test 3). Red = data damaged or "
       "exposed, green = the protection worked.")
figure("chart_4_reliability.png", "Error propagation of a single bit error, and detection of random "
       "modifications.")

# 7 ------------------------------------------------------------------------
doc.add_heading("7. Summary and conclusion", level=2)
figure("05_summary.png", "Console output: summary table printed by the program.")
table(["Criterion", "Block cipher (AES)", "Stream cipher (ChaCha20)", "Better"], [
    ["Speed with AES-NI", f"GCM {thr['AES-256-GCM'][big]['encrypt']:,.0f} MB/s",
     f"Poly1305 {thr['ChaCha20-Poly1305'][big]['encrypt']:,.0f} MB/s", "Block (hardware)"],
    ["Speed without AES-NI", f"{sw['AES-256 (pure Python)']:.0f} KiB/s",
     f"{sw['ChaCha20 (pure Python)']:.0f} KiB/s", f"Stream ({sw['ratio_chacha_over_aes']:.0f}×)"],
    ["Ciphertext size", "padded to 16 B (CBC)", "= plaintext", "Stream"],
    ["Buffering / latency", "waits for 16 B (CBC)", "byte by byte", "Stream"],
    ["Algorithm memory", "240 B keys + S-box/tables", "64 B state", "Stream"],
    ["1-bit error", f"{flip['AES-256-CBC']['bad_bytes']} B damaged", "1 bit damaged", "Stream"],
    ["Lost data", "resyncs after a block", "rest of message lost", "Block"],
    ["Nonce/IV reuse", "leaks equal blocks only", "message fully exposed", "Block"],
    ["Tamper detection", "only with GCM: 100 %", "only with Poly1305: 100 %", "Equal"],
], [3.6, 4.4, 4.4, 3.4])
p("Neither family wins on every point:")
bullet("depends on hardware. On a client CPU with AES-NI, as on this laptop, the block cipher (AES-GCM) "
       "is the fastest. On a client without AES instructions the stream cipher is many times faster.",
       "Speed ")
bullet("favours the stream cipher: no padding, no block buffering and a smaller algorithm state. "
       "Client RAM depends mainly on whether data is encrypted in records, not on the cipher.",
       "Memory ")
bullet("is mixed for the raw ciphers. Stream ciphers do not spread bit errors, but they are "
       "destroyed by lost bytes and nonce reuse. Block ciphers spread an error over one block but "
       "resynchronise. The biggest factor is authentication: an unauthenticated cipher of either "
       "family accepts corrupted and forged data, while AES-GCM and ChaCha20-Poly1305 reject 100 %.",
       "Reliability ")
p("For the client of the previous project, AES-256-GCM remains a good choice. Laptops and PCs have "
  "AES-NI, the protocol already sends 64 KiB records, and its counter nonce can never repeat. For a "
  "mobile or IoT client without AES hardware, ChaCha20-Poly1305 would be faster with the same "
  "security, and the protocol could offer it as a second cipher. Whichever family is used, it must be "
  "the authenticated version and the nonce must never repeat.", "Recommendation. ")

doc.add_heading("Files", level=3)
table(["File", "Purpose"], [
    ["comparison/compare_ciphers.py", "all speed, memory, reliability and client-transfer tests"],
    ["comparison/make_charts.py", "charts and console screenshots from the saved results"],
    ["comparison/make_report.py", "builds this report"],
    ["comparison/results/", "results.json and the full console_output.txt"],
    ["comparison/screenshots/", "all figures used in this report"],
], [6, 10.5])

doc.save(OUT)
print("saved", OUT)
