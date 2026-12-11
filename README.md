# Block Cipher Encryption System – Secure Client-Server Transfer (AES-256-GCM)

A working client-server application in which a **client encrypts messages and files with
the AES block cipher in GCM mode**, sends **only ciphertext** over a TCP connection, and the
**server decrypts and verifies** the data and proves it recovered the exact original plaintext.

| Feature | Implementation |
|---|---|
| Block cipher | **AES-256** (FIPS-197) |
| Mode of operation | **GCM** (NIST SP 800-38D): confidentiality + integrity (AEAD) |
| Key exchange | Ephemeral **X25519** Diffie-Hellman, a new key for every session (forward secrecy) |
| Server authentication | **Ed25519** signature, server public key pinned by the client (stops man-in-the-middle) |
| Key derivation | **HKDF-SHA256** → two separate AES-256 keys (client→server, server→client) |
| Nonce / IV | 96-bit, `direction prefix (4 B) ‖ 64-bit counter`, **never repeats** under a key |
| Length hiding (v2) | Every plaintext is padded to a 256-byte bucket before encryption |
| Key at rest (v2) | Server private key **encrypted with a passphrase by default** |
| Quality (v2) | GitHub Actions CI (Windows + Linux), ruff, mypy, coverage, benchmarks, wire capture |
| Mutual authentication (v3) | Every client has its own **Ed25519 key**; the server accepts only keys in `authorized_clients.txt` |
| Cipher negotiation (v3) | **AES-256-GCM** or **ChaCha20-Poly1305**, chosen in a signed handshake (downgrade-proof) |
| Re-keying (v3) | Automatic **key update** after 1 GiB / 1 M records / 1 hour per direction |
| Robustness (v3) | **Resumable uploads**, worker pool with session limit, per-IP rate limit, handshake timeout |
| Attack tool (v3) | `tools/attacker_proxy.py`: a man-in-the-middle that flips, replays, drops, reorders and downgrades **on the network** |
| Tests (v3) | **48** unit + integration tests |
| Extra protection | Replay/reorder detection, header authenticated as AAD, size limits, path-traversal filtering |
| Interfaces | Console server, command-line client, **Tkinter GUI client** |
| Teaching | `aes_explained.py`: AES and GCM implemented from scratch, traced round by round |

---

## 1. Architecture and technology choices

```
┌──────────────────────── CLIENT ────────────────────────┐            ┌──────────────────────── SERVER ────────────────────────┐
│ gui_client.py / client.py   (user interface)           │            │ server.py  (multi-threaded TCP server)                 │
│        │ plaintext                                     │            │        ▲ plaintext + SHA-256 check                     │
│ securechat/client_core.py   SecureClient               │            │ FileReceiver (stream to disk, verify size & hash)      │
│        │                                               │            │        ▲                                               │
│ securechat/protocol.py      handshake + SecureChannel  │   TCP      │ securechat/protocol.py   handshake + SecureChannel     │
│ securechat/crypto_engine.py AES-256-GCM RecordCipher ──┼──cipher───▶│ securechat/crypto_engine.py  verify tag → decrypt      │
│                             X25519 / HKDF / Ed25519    │◀──text─────┤                              (encrypted ACK back)      │
└────────────────────────────────────────────────────────┘            └────────────────────────────────────────────────────────┘
```

* **Python 3** keeps the code short, readable and cross-platform. Run with `python server.py`.
* **`cryptography` library** (OpenSSL backend) provides audited, constant-time AES-GCM, X25519,
  Ed25519 and HKDF. Writing your own crypto for real traffic is an insecure practice. The
  from-scratch AES in `aes_explained.py` exists only to *show how it works*, and it is checked
  against the library.
* **Raw TCP sockets** with length-prefixed frames, so you can see exactly which bytes travel on the wire.
* **Tkinter** for the GUI. It is part of the standard library, so there is nothing extra to install.

### Project structure

```
block cipher/
├── README.md                ← this document
├── requirements.txt
├── server.py                ← run the server
├── client.py                ← command-line client (interactive or one-shot)
├── gui_client.py            ← graphical client
├── demo.py                  ← one-command end-to-end demonstration
├── aes_explained.py         ← AES + GCM from scratch, step by step (educational)
├── securechat/
│   ├── crypto_engine.py     ← AES-256-GCM record layer, nonces, keys, HKDF, Ed25519 identity
│   ├── protocol.py          ← framing, authenticated handshake, SecureChannel
│   ├── client_core.py       ← SecureClient + event formatting (shared by CLI and GUI)
│   └── display.py           ← coloured, thread-safe logging and hex dumps
├── samples/secret_report.txt← sample file to send
├── benchmark.py             ← performance measurements (v2)
├── requirements-dev.txt     ← CI tools: coverage, ruff, mypy (v2)
├── pyproject.toml           ← ruff / mypy / coverage settings (v2)
├── .github/workflows/ci.yml ← GitHub Actions: lint, types, tests, demo, wire capture (v2)
├── tests/test_securechat.py ← 28 unit + integration tests
├── tools/capture_evidence.py← regenerates the screenshots in evidence/
├── tools/wire_capture.py    ← eavesdropper's view: pcap + plaintext search (v2)
├── demo_keys/               ← throw-away development key used by demo.py and tools (git-ignored)
├── evidence/                ← screenshots and transcripts (proof of working communication)
├── keys/                    ← created on first server run (server identity key pair)
└── server_received/         ← files the server decrypted and saved
```

---

## 2. Communication workflow

```
 CLIENT                                                           SERVER
 (knows pinned server Ed25519 public key)                         (holds Ed25519 private key)

 ── Phase 1: authenticated key exchange (handshake) ─────────────────────────────────────
 generate ephemeral X25519 key pair, 32 B random
   ── ClientHello: "STv2" | X25519 pub_c | random_c ─────────────────────────▶
                                                     generate ephemeral X25519 key pair, random_s
                                                     T = SHA-256(label | ClientHello | pub_s | random_s | identity_pub)
   ◀── ServerHello: pub_s | random_s | Ed25519_sign(T) ───────────────────────
 recompute T, verify signature with the PINNED key
 (wrong key → abort: man-in-the-middle detected)
 shared = X25519(priv_c, pub_s)                       shared = X25519(priv_s, pub_c)   (same value)
 K_c2s ‖ K_s2c = HKDF-SHA256(shared, salt = random_c‖random_s, info = label‖T)

 ── Phase 2: encrypted data transfer (each message / file chunk = one record) ───────────
 header = type(1 B) ‖ seq(8 B)
 nonce  = "C2S\0" ‖ seq(8 B)                          (unique: counter never repeats)
 P'     = len(4 B) ‖ plaintext ‖ zeros up to a multiple of 256 B   (length hiding)
 C ‖ tag = AES-256-GCM-Encrypt(K_c2s, nonce, P', AAD = header)
   ── [length | header | C | 16-byte tag] ───────────────────────────────────▶
                                                     check seq == expected  (else: replay → reject)
                                                     AES-256-GCM-Decrypt: verify tag FIRST
                                                     (bad tag → reject, no plaintext released)
                                                     → recovered PLAINTEXT shown / file written
   ◀── encrypted ACK {"status":"ok","sha256": SHA-256(recovered plaintext)} ──
 compare with SHA-256(original) → "VERIFIED"
```

**Files** are sent as `FILE_START {name, size, sha256}` → `FILE_CHUNK` × n (64 KiB each, every
chunk is its own GCM record with its own nonce) → `FILE_END`. The server streams chunks to a
`.part` file, checks the size and SHA-256, and only then renames it into `server_received/`.

---

## 3. Why AES is a block cipher, and how it works

A **block cipher** is a keyed, invertible function `E_K : {0,1}^n → {0,1}^n` that encrypts
**one fixed-size block** at a time. For every key, `E_K` is a permutation of all possible
blocks, and `D_K = E_K⁻¹` undoes it.

AES fits this definition exactly:

* **Fixed block size:** exactly **128 bits (16 bytes)** in, 128 bits out. `encrypt_block()` in
  `aes_explained.py` refuses any other length.
* **Keyed permutation:** a 128-, 192- or 256-bit key is expanded into 11, 13 or 15 round keys,
  and every step below is reversible, so decryption with the same key recovers the block
  (`decrypt_block()`).
* **Iterated rounds** (an SPN, substitution-permutation network) over a 4×4 byte *state*. Each round does:
  1. **SubBytes**: every byte goes through the S-box (inverse in GF(2⁸) + affine map). This is the non-linear step (*confusion*).
  2. **ShiftRows**: row *r* rotates left by *r* bytes (*diffusion* across columns).
  3. **MixColumns**: each column is multiplied by a fixed matrix over GF(2⁸) (*diffusion* within a column). Skipped in the last round.
  4. **AddRoundKey**: XOR with the round key (mixes in the secret).

  AES-256 runs 14 rounds. After only 2 rounds, every output bit depends on every input bit.

Run `python aes_explained.py` to watch this happen on the official FIPS-197 test vector. It
prints the key schedule and the state after every step, and confirms that the result matches
both the FIPS value and OpenSSL. It also shows the **avalanche effect**: flipping 1 input bit
changes about 64 of the 128 output bits.

### Why a mode of operation (GCM) is needed

A block cipher on its own only handles 16 bytes. Real messages are longer, and encrypting each
block independently (ECB) leaks patterns: identical plaintext blocks give identical ciphertext
blocks (`aes_explained.py`, part 2, demonstrates this). **GCM** solves both problems:

* **CTR part (confidentiality):** AES encrypts a sequence of *counter blocks* `nonce‖2, nonce‖3, …`.
  The output is a keystream that is XORed with the plaintext. Every block gets a different
  keystream, so patterns disappear and any message length works.
* **GHASH part (integrity):** the ciphertext and the AAD (our record header) are hashed with a
  polynomial over GF(2¹²⁸), keyed by `H = AES_K(0¹²⁸)`. The **128-bit tag** is
  `AES_K(nonce‖1) ⊕ GHASH`. Any change to the ciphertext, the tag or the header makes
  verification fail, and the receiver releases **no** plaintext.

`aes_explained.py` part 3 builds one real protocol record **by hand** (counter blocks,
keystream, XOR, GHASH, tag) and shows that the result is byte-identical to the library's
`AESGCM.encrypt`.

### Role of the block cipher in the client-server system

AES is the component that actually protects the data. Every byte of every message and file
leaves the client only as `AES-GCM(K_c2s, nonce, …)` output. Every reply from the server is
encrypted with `K_s2c`. The asymmetric primitives (X25519, Ed25519) are used **only** to agree
on and authenticate the AES keys. Bulk data is always handled by the fast symmetric block cipher.

---

## 4. Security considerations

### Key generation
* **Session keys (AES-256):** never generated directly and never transmitted. Each side makes a
  fresh **ephemeral X25519** key pair from the OS CSPRNG (`os.urandom` /
  OpenSSL). The ECDH shared secret goes through **HKDF-SHA256**, salted with both 32-byte
  randoms and bound to the handshake transcript hash. This produces **two independent 256-bit
  keys**, one per direction.
* **Server identity key (Ed25519):** generated once on the first server start (`keys/server_identity.pem`).

### Key exchange
* Diffie-Hellman means **the AES keys never cross the network**. An eavesdropper sees only
  public values.
* Plain DH can be man-in-the-middled, so the server **signs the full handshake transcript** with
  its Ed25519 identity key. The client verifies the signature against a **pinned** public key
  (`keys/server_identity.pub`, handed to clients out-of-band, as with SSH host keys). A wrong key
  aborts the connection (demo step 7).
* **Forward secrecy:** ephemeral keys are thrown away after the session. Stealing the server's
  identity key later does not decrypt recorded traffic.

### Key storage
* Session keys exist **only in memory** for the lifetime of the connection. They are never
  logged or written to disk. The logs only show a *key check value* (a one-way hash) so you can
  see both sides derived the same key.
* **v2: the identity private key is encrypted at rest by default.** It is stored as PKCS#8 PEM
  with password-based encryption (`BestAvailableEncryption`) and owner-only permissions (on POSIX).
  `python server.py` asks for a passphrase (at least 8 characters), or reads
  `SERVER_KEY_PASSPHRASE`. An old unencrypted key is re-encrypted in place on the next start;
  its public key does not change, so clients keep working. Without a passphrase the server refuses
  to start, unless `--insecure-dev` is given for a throw-away development key.
* `demo.py`, the tests and the evidence tools use a separate development key in `demo_keys/`.
* `.gitignore` excludes `keys/*.pem` and `demo_keys/`, so no private key is ever committed.

### Nonce / IV uniqueness
* GCM **must never reuse a (key, nonce) pair**. Reuse leaks the XOR of the plaintexts and allows
  tag forgery. Here, `nonce = direction prefix ‖ 64-bit counter`. The counter only goes up
  (2⁶⁴ records per session), and each direction has its own key **and** its own prefix, so a
  repeat is impossible by construction. A test checks that 2,000 consecutive nonces are unique.

### Other protections
| Threat | Defence |
|---|---|
| Eavesdropping | AES-256-GCM encryption |
| Modifying ciphertext / tag / header | GCM tag check; header bound as AAD (demo step 5) |
| Replay / reordering / dropping records | Sequence number must equal the expected value (demo step 6) |
| Reflecting server data back to the server | Separate keys and nonce prefixes per direction |
| Man-in-the-middle | Ed25519-signed transcript + pinned key (demo step 7) |
| Malicious file names (`../../x`) | `safe_filename()` keeps only the base name |
| Memory exhaustion | 1 MiB frame limit, 200 MiB file limit, idle timeout |
| Traffic analysis of message sizes (v2) | Padding to 256-byte buckets: 1 and 250-byte messages look identical |
| Stolen server disk (v2) | Private key encrypted with a passphrase |
| Old / incompatible clients (v2) | Protocol magic `STv2`; v1 handshakes are refused |

**Insecure practices avoided:** no ECB, no CBC without a MAC, no static or random-but-unchecked
IVs, no hard-coded keys, no MD5/SHA-1, no custom crypto on real traffic, no plaintext released
before tag verification, and timing-safe hash comparison.

**Known limitations (planned for Phase 2 of the improvement proposal):** single pinned server key,
no client authentication, no key rotation inside very long sessions. For production you would use TLS 1.3,
which follows the same design ideas.

---

## 5. Installation

Requirements: **Python 3.10+** (CI tests 3.10, 3.12 and 3.14 on Windows and Linux).

```bash
cd "block cipher"
python -m venv .venv
```
Activate the venv: `.venv\Scripts\activate` (Windows) or `source .venv/bin/activate` (macOS/Linux).
```bash
pip install -r requirements.txt
```
Tkinter ships with the standard Python installer on Windows and macOS. On Debian/Ubuntu:
`sudo apt install python3-tk`.

## 6. Running it

### Option A: one-command demonstration (recommended first)
```bash
python demo.py
```
Starts the real server and clients on TCP sockets and runs 13 steps: mutual-auth handshake, text
message, text file, 300 KB binary file, ChaCha20-Poly1305 negotiation, re-keying, resumed upload,
unauthorized client, three attacks through the man-in-the-middle proxy (bit flip, replay,
downgrade), wrong server key and connection limits. Ends with a PASS/FAIL summary (14 checks).
The transcript is saved to `evidence/demo_transcript.txt`.

### Option B: separate server and client (two terminals)
**Terminal 1: server**
```bash
python server.py
```
The server asks for a passphrase (twice the first time) and keeps `keys/server_identity.pem`
encrypted with it. On first start it also writes `keys/server_identity.pub` (public, give it to
clients). To start without typing, set the passphrase in the environment first, for example
`$env:SERVER_KEY_PASSPHRASE = "..."` in PowerShell. For a quick throw-away test key only:
`python server.py --insecure-dev --keys demo_keys`.

**Terminal 2: CLI client.** Since v3 the client needs its own key, and the server must know it:
```bash
python client.py --show-key                 # creates client_keys/ and prints the key
python server.py --authorize client_keys/client_identity.pub --name alice
python client.py
```
Then type a message and press Enter. Other commands:
```
/file samples/secret_report.txt     send a file
/tamper Transfer $100 to Alice      flip 1 ciphertext bit in transit → server rejects
/replay                             re-send the previous frame     → server rejects
/quit
```
One-shot variant:
```bash
python client.py --message "Hello" --file samples/secret_report.txt --tamper-test --replay-test
```

**Or the GUI client:**
```bash
python gui_client.py
```
Click **Connect**, type a message and click **Send message**, or **Send file…**. Tick the
*Tamper* box or press *Replay last frame* to try the attacks.

**Two different computers:** start `python server.py --host 0.0.0.0`, copy
`keys/server_identity.pub` to the client machine, then run
`python client.py --host <server-ip> --server-key server_identity.pub`.

### Option C: see the block cipher itself
```bash
python aes_explained.py
python aes_explained.py --full
```
The first command prints rounds 1 and 10 in detail. The second prints every round.

### Tests
```bash
python -m unittest discover -s tests -v
```
There are 28 tests. The 12 added in v2 cover length padding, the encrypted key at rest
(refused without a passphrase, wrong passphrase, migration, server start), and refusing v1 clients.
The original 16 cover: FIPS-197 AES-128/256 vectors, hand-built GCM equals the library, nonce
uniqueness, tamper/header/replay/direction rejection, path traversal, and end-to-end text and
multi-chunk file transfer, tamper, replay and MITM over real sockets.

### Regenerate the screenshots
```bash
python tools/capture_evidence.py
```

---

## 7. Demonstration and evidence

All files in `evidence/` were produced by actually running the system:

| File | Shows |
|---|---|
| `01_gui_client.png` | GUI client: plaintext → nonce / AAD / ciphertext / tag → encrypted ACK → SHA-256 verified |
| `02_server_console.png` | Server log: ciphertext received → tag verified → **PLAINTEXT recovered**, file saved, tamper & replay rejected |
| `03_cli_client.png` | CLI client: message + file + both attack tests |
| `demo_transcript.txt` | Full interleaved client + server transcript of `demo.py` (all 6 checks PASS) |
| `server_log.txt`, `cli_client_output.txt` | Raw text behind the screenshots |
| `aes_explained_output.txt` | Round-by-round AES trace and hand-built GCM record |
| `04_wire_capture.png`, `wire_capture_report.txt` | v2: eavesdropper's view. 0 plaintext hits, logged ciphertext found on the wire byte-for-byte, entropy 7.9 bits/byte |
| `wire_capture.pcap` | v2: the captured session as packets. Open in Wireshark → *Follow TCP Stream* |
| `benchmark_results.md` | v2: measured AES-GCM speed and 1 / 10 / 100 MB transfer times |

---

## 8. Version 2: Phase 1 improvements

These come from the *Improvement Proposal* (quick wins). Each is listed with its proposal ID and how to see it.

| ID | Improvement | How to see it |
|---|---|---|
| S4 | **Length padding.** Plaintext is padded to 256-byte buckets inside the encryption, so sizes leak only coarsely | Client log line `padding : 62 plaintext bytes -> 256 encrypted bytes` |
| S3 | **Server key encrypted at rest by default** (passphrase, migration of old keys, `--insecure-dev` escape hatch) | `python server.py` prompts; startup line `Private key : ENCRYPTED at rest` |
| U1 | **Wire capture.** A key-less tap records every byte between client and server, writes a pcap and searches it for the plaintext | `python tools/wire_capture.py` |
| E2 | **Benchmarks.** Record-layer speed and end-to-end transfer times | `python benchmark.py` (or `--quick`) |
| E1, E3 | **CI.** GitHub Actions runs ruff, mypy, the 28 tests with coverage, the demo and the wire capture on Windows + Linux | `.github/workflows/ci.yml`, Actions tab on GitHub |

**Measured on the development laptop** (Intel, 8 logical CPUs, Python 3.14):
- AES-256-GCM encrypts 64 KiB records at about 700 MB/s.
- A 100 MB file transfers end-to-end in 1.2 s (84 MB/s, localhost), with the server's SHA-256 check passing.
- Padding adds under 0.5% to file chunks.

See `evidence/benchmark_results.md`.

**Live Wireshark capture (optional).** `wire_capture.py` rebuilds packets from a tap, because
Windows needs Npcap to sniff loopback traffic. To capture live instead:
1. Install Wireshark with Npcap.
2. Start a capture on *Adapter for loopback traffic capture* with the filter `tcp.port == 5050`.
3. Run `python server.py` and `python client.py`, and send a message.
4. Use *Follow TCP Stream*: only the `STv3` handshake values and random-looking bytes appear.

## 9. Version 3: Phase 2 improvements

| ID | Improvement | How to see it |
|---|---|---|
| S1 | **Mutual authentication.** The client signs the handshake transcript with its Ed25519 key; unknown keys get a `REJECT` | `python client.py --show-key`, `python server.py --authorize ...`; demo step 8 |
| S2 | **Automatic re-keying.** `KEY_UPDATE` record, next key = HKDF(old key), counter restarts | demo step 6 (limit lowered to 100 KB), `--rekey-bytes` |
| P1 | **Resumable uploads.** Partial files kept per client + SHA-256; `FILE_START` is answered with the offset | demo step 7 |
| P3 | **Connection limits.** Fixed worker pool (`--max-sessions`), per-IP handshake rate (`--rate-limit`), 10 s handshake timeout | demo step 13 |
| P4 | **Cipher-suite negotiation.** AES-256-GCM or ChaCha20-Poly1305, client preference, choice signed | `python client.py --cipher chacha20-poly1305`; demo steps 5 and 11 |
| U2 | **Man-in-the-middle proxy** for real network attacks | `python tools/attacker_proxy.py --listen 6060 --target 5050 --attack flip:0` |

Protocol magic is now `STv3`; v1/v2 clients are refused. `python tools/phase2_evidence.py`
regenerates the Phase 2 screenshots in `evidence/phase2/`.

![GUI client](evidence/01_gui_client.png)
![Server console](evidence/02_server_console.png)
![CLI client](evidence/03_cli_client.png)

### Excerpt: one message end to end (from a `demo.py` run)

Hex values change on every run, because every session uses fresh random keys. The structure
stays the same: the client's ciphertext bytes arrive at the server unchanged.

**Client: plaintext before encryption, and what goes on the wire**
```
[CLIENT] >>> TEXT record #0: encrypted with AES-256-GCM and sent
[CLIENT]   plaintext  : 'Hello Server! Meet at 10:00. Account no. 12345 (confidential).'
[CLIENT]   nonce (IV) : 43325300 00000000 00000000   (direction prefix + seq 0)
[CLIENT]   AAD header : 010000000000000000   (type=1, seq=0, authenticated)
[CLIENT]   ciphertext : 07577469 1cded895 b36a6f88 00d2466f 9e144343 af07ff8a ...
[CLIENT]   auth tag   : 03fe9280 2c8a5383 3884b831 e15f0f7b
```
**Server: ciphertext received, decrypted plaintext**
```
[SERVER] <<< Encrypted TEXT record #0 received (91 bytes on the wire)
[SERVER]     ciphertext : 07577469 1cded895 b36a6f88 00d2466f 9e144343 af07ff8a ...
[SERVER]     AES-GCM    : tag VERIFIED -> 62 plaintext bytes recovered
[SERVER]     PLAINTEXT  : 'Hello Server! Meet at 10:00. Account no. 12345 (confidential).'
```
**Client: proof of exact recovery**
```
[CLIENT] VERIFIED: server's SHA-256 of the decrypted data matches the original (91e9ea458d366502...)
```
**Attack: one bit flipped in transit**
```
[SERVER] !!! INTEGRITY FAILURE: authentication tag mismatch - ciphertext, tag or header was modified
[SERVER]     AES-GCM released NO plaintext. Record rejected, session terminated.
```
