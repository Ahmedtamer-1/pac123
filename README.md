# Network Packet Analysis with Python

Building, parsing and inspecting Ethernet / IPv4 / TCP frames as raw bytes with Python's `struct` module, then using that to find security weaknesses: a checksum that proves nothing about who sent a packet, and passwords sent in cleartext.

Everything runs on **Kali Linux 2026.3** in **VirtualBox 7.2.22**, in a Python virtual environment, using **only the standard library**. No real network traffic is touched: every frame is generated locally from bytes.

---

## Contents

- [The core idea](#the-core-idea)
- [Files](#files)
- [How to run](#how-to-run)
- [Task 1: Build a network frame](#task-1--build-a-network-frame)
- [Task 2: Parse and analyze a frame](#task-2--parse-and-analyze-a-frame)
- [Task 3: Checksum and security inspection](#task-3--checksum-and-security-inspection)
- [Task 4: Detect cleartext information](#task-4--detect-cleartext-information)
- [What I learned](#what-i-learned)
- [Environment setup (VirtualBox + Kali)](#environment-setup-virtualbox--kali)

---

## The core idea

A network packet is **just a sequence of bytes**. There are no labels, separators or field names inside it. Every field sits at an **agreed offset**: the sender writes it there and the receiver reads it back from the same place.

Packets are layered like envelopes inside envelopes. Each layer adds a header in front of the data it carries:

```
offset 0          14                34               54       59
       ┌───────────┬─────────────────┬────────────────┬────────┐
       │ Ethernet  │      IPv4       │      TCP       │ "hello"│
       │  14 bytes │    20 bytes     │    20 bytes    │ 5 bytes│
       └───────────┴─────────────────┴────────────────┴────────┘
        MAC addrs    IP addrs, TTL,    ports, seq/ack,  the data
        EtherType    protocol, length  flags
```

Every header contains a **next-layer pointer** that tells you how to read what comes after it:

| Header | Field | Value here | Meaning |
|---|---|---|---|
| Ethernet | EtherType | `0x0800` | the next header is IPv4 |
| IPv4 | Protocol | `6` | the next header is TCP |
| TCP | Destination port | `80` | hand the data to the web server (HTTP) |

### Python's `struct` module

`struct.pack` turns numbers into bytes and `struct.unpack` turns bytes back into numbers, following a format string:

| Letter | Size | Meaning |
|---|---|---|
| `B` | 1 byte | unsigned integer |
| `H` | 2 bytes | unsigned integer |
| `L` | 4 bytes | unsigned integer |
| `6s`, `4s` | N bytes | raw bytes (MAC / IP addresses) |
| `!` | n/a | **network byte order** (big-endian) with fixed standard sizes |

The `!` matters. Networks store multi-byte numbers big-endian (most significant byte first), while x86 CPUs store them little-endian. Without `!`, port `50000` (`c3 50`) would be read as `20675`.

---

## Files

| File | Purpose |
|---|---|
| `make_ref_frame.py` | Writes the reference frame `ref_frame.bin` (59 B) and `ref_frame_padded.bin` (60 B) |
| `build_frame.py` | **Task 1**: builds the frame with `struct.pack` and compares it with the reference |
| `parse_frame.py` | **Task 2**: parses Ethernet → IPv4 → TCP → payload |
| `ip_checksum.py` | **Task 3**: computes and verifies the IPv4 checksum, then modifies and forges header fields |
| `make_lab_capture.py` | Writes the lab capture `lab_capture.bin`: 5 frames (FTP, FTP, HTTP, DNS, TLS) |
| `payload_harvester.py` | **Task 4**: carves every payload, finds and decodes credentials |
| `exposure_report.py` | **Task 4**: classifies each conversation as CLEARTEXT / PARTIAL / opaque |
| `run_all.sh` | Runs every task in order |
| `kali_setup.sh` | One-command setup inside the Kali VM |
| `outputs_kali.txt` | Full output of every script, run inside Kali |
| `SUBMISSION.md` | The written answers to every assignment question |
| `VIDEO_SCRIPT.md` | Walkthrough script for the screen recording |

---

## How to run

```bash
cd ~/cyberlabs/Module1-Network-Attacks-and-Defense/Session1
python3 -m venv .venv
source .venv/bin/activate

python3 make_ref_frame.py          # reference frame
python3 build_frame.py             # Task 1
python3 parse_frame.py             # Task 2
python3 parse_frame.py ref_frame_padded.bin
python3 ip_checksum.py             # Task 3
python3 make_lab_capture.py        # lab capture
python3 payload_harvester.py       # Task 4
python3 exposure_report.py         # Task 4

# or all at once:
bash run_all.sh | tee outputs.txt
```

---

## Task 1: Build a network frame

**Goal:** reproduce the 59-byte reference frame exactly using `struct.pack`.

The frame is built **inside-out**: the TCP header goes in front of the payload, the IPv4 header in front of that, and the Ethernet header in front of everything. Because each wrap is *prepended*, plain concatenation already gives wire order:

```python
data_offset = (5 << 4)                       # TCP header = 5 words = 20 bytes (high nibble)
tcp = struct.pack("!HHLLBBHHH",
                  SRC_PORT, DST_PORT,        # 50000, 80
                  SEQ, ACK,
                  data_offset, FLAGS,        # 0x50, 0x18 (ACK+PSH)
                  WINDOW, TCP_CHECKSUM, 0)

version_ihl  = (4 << 4) | 5                  # 0x45: IPv4, header 5 words = 20 bytes
total_length = 20 + len(tcp) + len(PAYLOAD)  # 20 + 20 + 5 = 45

return eth + ip + tcp + PAYLOAD
```

- `'!HHLLBBHHH'` = 2+2+4+4+1+1+2+2+2 = **20 bytes** (TCP); `'!6s6sH'` = 6+6+2 = **14 bytes** (Ethernet).
- IPv4's first byte holds **two 4-bit fields** (version and IHL), so it is assembled with a shift and an OR: `(4 << 4) | 5 = 0x45`.

**Result:**

```
[*] built 59 bytes
    08 00 27 ab cd ef 08 00 27 12 34 56 08 00 45 00 00 2d 1c 46 40 00 40 06 08 7d ...
[+] MATCH: built_frame.bin is byte-for-byte identical to ref_frame.bin
$ cmp built_frame.bin ref_frame.bin && echo IDENTICAL
IDENTICAL
```

---

## Task 2: Parse and analyze a frame

**Goal:** take the frame apart **outside-in**, following each next-layer pointer.

Sub-byte fields are read with a shift (high nibble) and a mask (low nibble):

```python
version    = version_ihl >> 4        # 4
ihl        = version_ihl & 0x0F      # 5
header_len = ihl * 4                 # 20 bytes (IHL counts 32-bit words)
```

Every boundary is **computed from the headers, never assumed**:

```
transport starts at  14 + IHL × 4                  = 34
payload   starts at  14 + IHL × 4 + data_offset × 4 = 54
payload   ends   at  14 + total_length              = 59   (not len(frame)!)
```

**Fields extracted:**

| Layer | Field | Value |
|---|---|---|
| Ethernet `[0:14]` | Destination MAC | `08:00:27:ab:cd:ef` |
| | Source MAC | `08:00:27:12:34:56` |
| | EtherType | `0x0800` → **IPv4** |
| IPv4 `[14:34]` | Version / IHL | 4 / 5 → 20-byte header |
| | Total length | 45 |
| | Identification | `0x1c46` |
| | Flags | `0x4000` (Don't Fragment) |
| | TTL | 64 |
| | Protocol | 6 → **TCP** |
| | Header checksum | `0x087d` |
| | Source → Destination IP | `10.0.0.4` → `10.0.2.5` |
| TCP `[34:54]` | Source → Destination port | `50000` → **`80` (HTTP)** |
| | Sequence / Ack | `0x001a2b3c` / `0x00e5f6a7` |
| | Data offset | 5 → 20-byte header |
| | Flags | `0x18` → **ACK+PSH** |
| | Window | `0xffff` |
| Payload `[54:59]` | Data | **`b'hello'`** |

### Why the padded frame matters

Ethernet will not send a frame shorter than **60 bytes**, so a real capture of this 59-byte frame has one zero byte of padding on the end. Because the parser uses the IPv4 **total length** rather than the file length, it still returns exactly `b'hello'`:

```
Application  [54:59]  payload
  5 bytes: b'hello'
  (1 trailing byte(s) at [59:60] are padding, not payload)
```

Using `frame[54:]` would have returned `b'hello\x00'`, which is the wrong payload.

### How headers identify the next protocol

Each header tells the parser what the following bytes are: **EtherType** `0x0800` → IPv4, IPv4 **protocol** `6` → TCP, TCP **destination port** `80` → HTTP. These numbers come from public IANA registries, so the parser follows a chain of pointers instead of guessing.

---

## Task 3: Checksum and security inspection

### How the IPv4 checksum works

It is a **16-bit one's-complement sum**:

1. Set the checksum field to zero.
2. Add the header as 16-bit big-endian words. Any carry out of bit 16 is added back into the low bits: `total = (total & 0xFFFF) + (total >> 16)`.
3. Store the inverted result (`~sum & 0xFFFF`).

The receiver adds the **whole** header, checksum included. An intact header sums to `0xFFFF`, whose complement is `0x0000`.

### Results

```
16-bit words (checksum zeroed): 4500 002d 1c46 4000 4006 0000 0a00 0004 0a00 0205
sum with the checksum field zeroed : 0xf782
computed checksum                  : 0x087d
checksum carried in the packet     : 0x087d  -> MATCH
receiver's sum over the whole header: 0xffff  ->  complement 0x0000  (header intact)

[*] TTL changed to 63, old checksum kept: receiver complement 0x0100 -> REJECTED (looks corrupted)
after lowering the TTL to 63       : 0x097d  (recomputed — header verifies again)

[*] source forged to 10.0.0.99, checksum recomputed: 0x081e  -> VALID
```

### What happens when a header field is modified

- **Checksum not updated:** the receiver's sum no longer complements to zero, and the packet is dropped as corrupted.
- **Checksum recomputed:** the edited header verifies perfectly. Routers do exactly this on every hop when they decrement the TTL.

### Why a valid checksum does not mean a packet is trustworthy

The checksum is **plain public arithmetic with no secret key**. It only detects *accidental* corruption, such as a bit flipped on the wire. Anyone who can modify a packet can recompute the checksum in a few lines. The script proves this by forging the source address to `10.0.0.99`: the spoofed packet still has a **valid** checksum.

> A checksum protects against **accidents**, not **attackers**. Proving who sent a packet and that nobody tampered with it requires **cryptography** (a keyed MAC or digital signature), as in **TLS** or **IPsec**.

---

## Task 4: Detect cleartext information

> ⚠️ Lab data only. `lab_capture.bin` is generated locally. Reading traffic you do not own or are not authorized to inspect is illegal.

The capture holds 5 frames from one workstation, stored in fixed 128-byte slots. `payload_harvester.py` follows the same header chain for each one and carves the payload using the header lengths.

### What could be read

```
[slot 0] 10.0.0.4:50101 -> 10.0.0.9:21  TCP
    | USER admin
    [!] contains 'USER' — in the clear

[slot 1] 10.0.0.4:50101 -> 10.0.0.9:21  TCP
    | PASS Sup3rS3cr3t!
    [!] contains 'PASS' — in the clear

[slot 2] 10.0.0.4:50102 -> 10.0.0.9:80  TCP
    | GET /admin HTTP/1.1
    | Authorization: Basic YWRtaW46czNjcjN0
    [!] contains 'Authorization:' — in the clear
    [!] decoded credentials: 'admin:s3cr3t'

[slot 3] 10.0.0.4:50103 -> 10.0.0.53:53  UDP
    | *............vault.lab.local.....

[slot 4] 10.0.0.4:50104 -> 10.0.0.9:443  TCP
    | .... ...x..L.c......n..?.%.h...*..HA.
```

### Exposure report

```
slot conversation              proto  bytes  print%  verdict    credential finding
0    10.0.0.4 -> 10.0.0.9:21   TCP       12    100%  CLEARTEXT  [!] USER in the clear
1    10.0.0.4 -> 10.0.0.9:21   TCP       19    100%  CLEARTEXT  [!] PASS in the clear
2    10.0.0.4 -> 10.0.0.9:80   TCP       62    100%  CLEARTEXT  [!] Authorization: Basic in the clear
3    10.0.0.4 -> 10.0.0.53:53  UDP       33     42%  PARTIAL
4    10.0.0.4 -> 10.0.0.9:443  TCP       37     30%  opaque
```

| Conversation | Verdict | What leaks |
|---|---|---|
| FTP `:21` (USER) | CLEARTEXT | username `admin` |
| FTP `:21` (PASS) | CLEARTEXT | password **`Sup3rS3cr3t!`** |
| HTTP `:80` | CLEARTEXT | Basic auth, decoded to **`admin:s3cr3t`** |
| DNS `:53` | PARTIAL | hostname `vault.lab.local` |
| TLS `:443` | opaque | nothing; it is encrypted |

**Exposed credentials:** FTP `admin` / `Sup3rS3cr3t!` and HTTP Basic `admin:s3cr3t`. HTTP Basic authentication is only **base64**, which is an encoding anyone can reverse, not encryption.

### Cleartext vs. encrypted traffic

- **Cleartext** (FTP, HTTP, Telnet, plain DNS): data travels exactly as typed. Anyone on the path (same Wi-Fi, a compromised switch or router, an ARP-spoofing attacker) can read it using nothing but the header offsets. No decryption is needed because nothing was encrypted.
- **Encrypted** (TLS, slot 4): the payload becomes ciphertext before it is sent. An eavesdropper still sees IP addresses and ports, but the content is unreadable.

### Why HTTPS / TLS is important

TLS provides:

- **Confidentiality:** passwords and data cannot be read.
- **Integrity:** tampering is detected with a keyed MAC, unlike the IPv4 checksum.
- **Authentication:** certificates prove you are talking to the real server.

### Why cleartext credentials are a risk

One captured packet gives an attacker a working login, which leads to account takeover and lateral movement. Because people reuse passwords, it often unlocks other systems too. The fix is not "parse more carefully". The fix is to **stop sending secrets in the clear**: HTTPS instead of HTTP, SFTP/FTPS instead of FTP, DNS-over-TLS/HTTPS for lookups.

---

## What I learned

1. A packet is just bytes at fixed offsets; `struct` with `!` (network byte order) reads and writes them.
2. Each header names the next protocol (EtherType → protocol → port), and lengths must be read from the headers, never hard-coded, because options and padding break assumptions.
3. The IPv4 checksum only detects accidental corruption. It is not a security control: a forged source address still validates.
4. Unencrypted protocols expose credentials to anyone on the path. TLS is the defence.

---

## Environment setup (VirtualBox + Kali)

1. Installed **VirtualBox 7.2.22** from [virtualbox.org](https://www.virtualbox.org/wiki/Downloads).
2. Downloaded the official **Kali Linux 2026.3 VirtualBox image** from [kali.org](https://www.kali.org/get-kali/#kali-virtual-machines) (Get Kali → Virtual Machines → VirtualBox 64-bit), verified its SHA256, extracted the `.7z` and registered the `.vbox` in VirtualBox.
3. VM settings: 4 GB RAM, 4 CPUs, a shared folder `lab` → `/media/sf_lab`.
4. Inside Kali: `sudo bash /media/sf_lab/kali_setup.sh` copies the scripts to `~/cyberlabs/Module1-Network-Attacks-and-Defense/Session1`, creates `.venv` and runs every task.

| Component | Version |
|---|---|
| VirtualBox | 7.2.22 r175245 |
| Kali Linux | 2026.3 (kernel 7.1.5+kali-amd64) |
| Python | 3.14.7 (in `.venv`) |
| Dependencies | none (standard library only) |
