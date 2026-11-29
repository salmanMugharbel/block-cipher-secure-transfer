# Benchmark results

- Machine: Windows 11, AMD64, 8 logical CPUs (Intel64 Family 6 Model 142 Stepping 11, GenuineIntel)
- Python 3.14.7, cryptography 50.0.2 (OpenSSL backend, AES-NI when the CPU supports it)
- Date: 2026-11-29 17:03

## A. AES-256-GCM record layer (64 MB of data per row)

| Record size | Encrypt (MB/s) | Decrypt + verify (MB/s) | Bytes on the wire per plaintext byte |
| --- | --- | --- | --- |
| 64 B | 16 | 10 | 4.453 |
| 1 KiB | 194 | 111 | 1.278 |
| 16 KiB | 646 | 783 | 1.017 |
| 64 KiB | 715 | 615 | 1.004 |

Overhead per record: 4-byte length frame + 9-byte header + 16-byte tag + padding to the next 256-byte bucket. It dominates tiny messages and is about 0.5% for 64 KiB file chunks.

## B. End-to-end encrypted file transfer over TCP (localhost)

| File size | Time (s) | Throughput (MB/s) | SHA-256 verified by server |
| --- | --- | --- | --- |
| 1 MB | 0.04 | 25.6 | yes |
| 10 MB | 0.18 | 56.6 | yes |
| 100 MB | 1.19 | 84.0 | yes |

Localhost removes real network delay, so part B measures the cost of the software itself: hashing, encryption, framing, decryption and disk writes.
