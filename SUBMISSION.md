# Network Packet Analysis with Python — Submission

**Name:** _______________________  **Student ID:** _______________________

**Environment:** Kali Linux 2026.3 virtual machine in VirtualBox 7.2.22 (Linux 7.1.5+kali-amd64), Python 3.14.7 in a virtual environment at `~/cyberlabs/Module1-Network-Attacks-and-Defense/Session1/.venv`, standard library only (`struct`, `sys`, `base64`, `hashlib`). Full run output: `outputs_kali.txt`.

| File | Task |
|---|---|
| `make_ref_frame.py` | writes the reference frame `ref_frame.bin` (59 B) and `ref_frame_padded.bin` (60 B) |
| `build_frame.py` | **Task 1** — builds the frame with `struct.pack`, compares → `MATCH` |
| `parse_frame.py` | **Task 2** — parses Ethernet → IPv4 → TCP → payload |
| `ip_checksum.py` | **Task 3** — computes/verifies the IPv4 checksum, modifies TTL and source address |
| `make_lab_capture.py` | writes the lab capture `lab_capture.bin` (5 frames) |
| `payload_harvester.py` | **Task 4** — carves every payload, detects and decodes credentials |
| `exposure_report.py` | **Task 4** — classifies each conversation CLEARTEXT / PARTIAL / opaque |
| `run_all.sh` | runs everything in order; output saved to `outputs.txt` |

Full terminal output of every run is in **`outputs.txt`**. Screenshots go in `screenshots/`.

---

## Task 1 — Build a Network Frame

The frame is built **inside-out**: TCP header in front of the payload, IPv4 in front of that, Ethernet in front of everything. Because every wrap *prepends*, `eth + ip + tcp + payload` is already wire order.

Key lines of `build_frame.py`:

```python
data_offset = (5 << 4)                       # 5 words = 20-byte TCP header, high nibble
tcp = struct.pack("!HHLLBBHHH", SRC_PORT, DST_PORT, SEQ, ACK,
                  data_offset, FLAGS, WINDOW, TCP_CHECKSUM, 0)
version_ihl  = (4 << 4) | 5                  # 0x45: IPv4, 20-byte header
total_length = 20 + len(tcp) + len(PAYLOAD)  # 45
return eth + ip + tcp + PAYLOAD
```

- `!` = network byte order (big-endian) and standard sizes; without it `L` would be 8 bytes on 64-bit Linux and the byte order would be reversed.
- `'!HHLLBBHHH'` = 2+2+4+4+1+1+2+2+2 = 20 bytes (TCP); `'!6s6sH'` = 14 bytes (Ethernet).

**Result:** `[+] MATCH: built_frame.bin is byte-for-byte identical to ref_frame.bin`, confirmed independently by `cmp built_frame.bin ref_frame.bin && echo IDENTICAL`.

📷 `screenshots/task1-build.png`

---

## Task 2 — Parse and Analyze a Network Frame

Parsed **outside-in**. Fields extracted from `ref_frame.bin`:

| Layer | Field | Value |
|---|---|---|
| Ethernet [0:14] | destination / source MAC | `08:00:27:ab:cd:ef` / `08:00:27:12:34:56` |
| | EtherType | `0x0800` → IPv4 |
| IPv4 [14:34] | version / IHL | 4 / 5 → 20-byte header |
| | total length | 45 |
| | TTL | 64 |
| | protocol | 6 → TCP |
| | header checksum | `0x087d` |
| | source → destination IP | `10.0.0.4` → `10.0.2.5` |
| TCP [34:54] | source → destination port | 50000 → **80** (HTTP) |
| | data offset | 5 → 20-byte header |
| | flags | `0x18` → ACK+PSH |
| Payload [54:59] | data | `b'hello'` (5 bytes) |

For `ref_frame_padded.bin` the parser reports the same `b'hello'` and flags `1 trailing byte at [59:60]` as **padding, not payload**.

### How the headers identify the next protocol

Each header carries a **next-layer pointer** that tells the parser how to read the bytes that follow it:

- **EtherType** (Ethernet bytes 12–13): `0x0800` = IPv4 (`0x0806` = ARP, `0x86DD` = IPv6).
- **Protocol** (IPv4 byte 9): `6` = TCP, `17` = UDP, `1` = ICMP.
- **Destination port** (TCP/UDP): `80` = HTTP, i.e. which application gets the payload.

Boundaries are **computed from the headers**, never assumed:
transport starts at `14 + IHL×4`, payload starts at `+ data_offset×4`, and payload ends at `14 + total_length` — not at `len(frame)`, because short frames are padded to Ethernet's 60-byte minimum.

📷 `screenshots/task2-parse.png`

---

## Task 3 — Basic Security Inspection (IPv4 checksum)

The checksum is a **16-bit one's-complement sum**: zero the checksum field, add the header as 16-bit big-endian words (folding carries back into the low 16 bits), store the complement.

| Check | Result |
|---|---|
| sum with checksum field zeroed | `0xf782` |
| computed checksum | `0x087d` — matches the packet |
| receiver's sum over whole header | `0xffff` → complement `0x0000` = intact |
| TTL changed to 63, checksum **not** updated | complement `0x0100` → **rejected** as corrupted |
| TTL 63, checksum recomputed | `0x097d` → valid again |
| source forged to `10.0.0.99`, checksum recomputed | `0x081e` → **valid** |

**What happens when a field is modified:** if the checksum is not updated, the receiver's sum no longer complements to zero and the packet is dropped as corrupted. If the checksum *is* recomputed — which every router legitimately does when it decrements the TTL — the edited header verifies perfectly.

**Why a valid checksum does not prove a packet is trustworthy:** the checksum is plain public arithmetic with no secret key. It only detects **accidental** corruption (flipped bits on the wire). Anyone who can modify the header can recompute the checksum in three lines, as the forged source address `10.0.0.99` shows: a spoofed packet with a perfectly valid checksum. Authenticity and integrity against an attacker require cryptography (a MAC or signature), e.g. IPsec or TLS.

📷 `screenshots/task3-checksum.png`

---

## Task 4 — Detect Cleartext Information

`payload_harvester.py` walks `lab_capture.bin` slot by slot, follows EtherType → protocol → port, and carves each payload using the header lengths.

| Slot | Conversation | What could be read |
|---|---|---|
| 0 | `10.0.0.4 → 10.0.0.9:21` FTP | `USER admin` — username |
| 1 | `10.0.0.4 → 10.0.0.9:21` FTP | `PASS Sup3rS3cr3t!` — **password** |
| 2 | `10.0.0.4 → 10.0.0.9:80` HTTP | `GET /admin`, `Authorization: Basic YWRtaW46czNjcjN0` → decoded **`admin:s3cr3t`** |
| 3 | `10.0.0.4 → 10.0.0.53:53` DNS | hostname looked up: `vault.lab.local` |
| 4 | `10.0.0.4 → 10.0.0.9:443` TLS | nothing — ciphertext |

`exposure_report.py` classifies them: FTP×2 and HTTP = **CLEARTEXT** (100% printable, credentials flagged), DNS = **PARTIAL** (hostname leaks), TLS = **opaque**. 3 conversations carried credentials in the clear (ports 21, 21, 80).

**Exposed credentials found:** FTP `admin` / `Sup3rS3cr3t!`; HTTP Basic `admin:s3cr3t`. (Note: HTTP Basic auth is only base64 — an encoding, not encryption.)

### Cleartext vs. encrypted traffic, and why HTTPS/TLS matters

- **Cleartext** traffic (FTP, HTTP, Telnet, plain DNS) sends application data exactly as typed. Anyone on the path — the same Wi-Fi, a compromised switch or router, an ARP-spoofing attacker — can read it with nothing but the header offsets; no decryption is needed because nothing was encrypted.
- **Encrypted** traffic (TLS, as in slot 4) is turned into ciphertext before it is sent. An eavesdropper still sees IPs and ports, but the payload is unreadable random-looking bytes.
- **Why HTTPS/TLS is important:** it gives **confidentiality** (credentials and data cannot be read), **integrity** (tampering is detected with a keyed MAC — unlike the IPv4 checksum), and **server authentication** (certificates stop an attacker impersonating the server). The fix for slots 0–2 is not better parsing — it is FTPS/SFTP and HTTPS; for DNS, DNS-over-TLS/HTTPS.

**Why cleartext credentials are a security risk:** a single captured packet gives an attacker a working username and password — leading to account takeover, lateral movement, and (because people reuse passwords) compromise of other systems. It also needs no skill: the payload harvester is ~60 lines.

📷 `screenshots/task4-cleartext.png`

---

## What I learned

- A packet is just bytes at agreed offsets; `struct` with `!` reads and writes them in network byte order.
- Each header names the next protocol (EtherType → protocol → port), and lengths must be read from the headers, never hard-coded (options and padding break assumptions).
- The IPv4 checksum detects accidental corruption only — it is not a security control.
- Unencrypted protocols expose credentials to anyone on the path; TLS is the defence.

## AI Assistance

_State here how you used AI tools (e.g. "Claude helped complete the TODO sections and draft explanations; I ran, verified and explained every script myself")._
