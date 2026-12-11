# Benchmark results

- Machine: Windows 11, AMD64, 8 logical CPUs (Intel64 Family 6 Model 142 Stepping 11, GenuineIntel)
- Python 3.14.7, cryptography 50.0.2 (OpenSSL backend, AES-NI when the CPU supports it)
- Date: 2026-12-11 11:29

## A. Record layer for both negotiable cipher suites (8 MB of data for 64 B records, 64 MB for the others)

| Cipher suite | Record size | Encrypt (MB/s) | Decrypt + verify (MB/s) | Wire bytes per plaintext byte |
| --- | --- | --- | --- | --- |
| AES-256-GCM | 64 B | 15 | 11 | 4.453 |
| AES-256-GCM | 1 KiB | 217 | 156 | 1.278 |
| AES-256-GCM | 16 KiB | 838 | 1,138 | 1.017 |
| AES-256-GCM | 64 KiB | 899 | 1,496 | 1.004 |
| ChaCha20-Poly1305 | 64 B | 15 | 11 | 4.453 |
| ChaCha20-Poly1305 | 1 KiB | 202 | 127 | 1.278 |
| ChaCha20-Poly1305 | 16 KiB | 717 | 838 | 1.017 |
| ChaCha20-Poly1305 | 64 KiB | 813 | 1,112 | 1.004 |

Overhead per record: 4-byte length frame + 9-byte header + 16-byte tag + padding to the next 256-byte bucket. It dominates tiny messages and is under 0.5% for 64 KiB file chunks.

## B. End-to-end encrypted file transfer over TCP (localhost)

| Cipher suite | File size | Time (s) | Throughput (MB/s) | SHA-256 verified by server |
| --- | --- | --- | --- | --- |
| AES-256-GCM | 1 MB | 0.02 | 56.1 | yes |
| AES-256-GCM | 10 MB | 0.09 | 116.2 | yes |
| AES-256-GCM | 100 MB | 0.77 | 130.2 | yes |
| ChaCha20-Poly1305 | 1 MB | 0.02 | 53.5 | yes |
| ChaCha20-Poly1305 | 10 MB | 0.09 | 106.3 | yes |
| ChaCha20-Poly1305 | 100 MB | 0.79 | 127.3 | yes |

Localhost removes real network delay, so part B measures the cost of the software itself: hashing, encryption, framing, decryption and disk writes.
