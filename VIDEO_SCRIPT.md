# Video Script — Network Packet Analysis with Python

**Length:** about 10–12 minutes. **Setup before you hit record:** Kali VM open, one terminal, font big enough to read (terminal menu **View → Zoom In** twice). Then:

```bash
cd ~/cyberlabs/Module1-Network-Attacks-and-Defense/Session1
source .venv/bin/activate
clear
```

Lines in *italics* are what you **say**. `code` lines are what you **type**. Speak in your own words — this is a guide, not something to read word-for-word.

---

## 0. Intro (~1 min)

*"Hi, I'm Ahmed Tamer Mostafa, student ID 231027913. This is my packet analysis assignment. I'm working in a Kali Linux virtual machine in VirtualBox, inside a Python virtual environment, and everything uses only Python's standard library — mainly the `struct` module."*

*"A network packet is just a sequence of bytes. There are no labels or separators — every field sits at an agreed position. In this video I'll do four things: build a frame byte by byte, parse it back apart, check the IPv4 checksum and show why it isn't a security feature, and finally pull cleartext passwords out of a lab capture to show why encryption matters."*

`ls`

*"These are my scripts. `make_ref_frame.py` writes the reference frame we're given, and the others are the tasks."*

---

## 1. Task 1 — Build the frame (~2 min)

`python3 make_ref_frame.py`

*"First I generate the reference frame — 59 bytes. That's the 'correct answer' I have to reproduce."*

`cat build_frame.py`  (scroll to the `build()` function)

*"I build it from the inside out. The payload is the word 'hello'. In front of it I put the TCP header, then the IPv4 header, then the Ethernet header — each layer wraps the one inside it by adding bytes to the front."*

Point at the TCP `struct.pack` line:

*"`struct.pack` turns numbers into bytes. The format string is a recipe: `H` is 2 bytes, `L` is 4 bytes, `B` is 1 byte. The exclamation mark means network byte order — big-endian — which is how the wire stores numbers. These letters add up to 20 bytes, exactly the TCP header size."*

Point at `version_ihl` and `total_length`:

*"Two IPv4 fields I calculate myself. The first byte holds two 4-bit values: version 4 and header length 5, so I shift 4 left and OR in 5, giving 0x45. Total length is the IP header plus TCP plus the payload: 20 + 20 + 5 = 45."*

Point at `return eth + ip + tcp + PAYLOAD`:

*"And because every wrap goes on the front, simply joining them in this order gives the bytes in wire order."*

`python3 build_frame.py`

*"It says MATCH — my bytes are identical to the reference."*

`cmp built_frame.bin ref_frame.bin && echo IDENTICAL`

*"And `cmp`, a separate Linux tool, confirms it independently."*

`hexdump -C built_frame.bin`

*"Here's the raw frame. You can see 'hello' in the ASCII column on the right at the end."*

📷 **Screenshot:** MATCH + IDENTICAL.

---

## 2. Task 2 — Parse the frame (~2.5 min)

`cat parse_frame.py`  (scroll through, stop at the TODO parts)

*"Parsing is the mirror image: I start from the outside and work in. Each header tells me what comes next."*

Point at `version = version_ihl >> 4` / `ihl = version_ihl & 0x0F`:

*"To split the first IPv4 byte I shift right by 4 for the version and mask with 0x0F for the header length. The header length is counted in 4-byte words, so 5 means 20 bytes."*

Point at `transport_off` / `end`:

*"I never hard-code where things start. The TCP header starts after the IP header length, and the packet ends at the total length from the IP header — not at the end of the file."*

`python3 parse_frame.py`

Walk down the output:

- *"Ethernet: destination and source MAC addresses, and the EtherType 0x0800 — that's the field that says 'the next header is IPv4'."*
- *"IPv4: version 4, 20-byte header, total length 45, TTL 64, and protocol 6 — that number says 'the next header is TCP'. Source IP 10.0.0.4, destination 10.0.2.5."*
- *"TCP: source port 50000, destination port 80 — port 80 tells us this data goes to a web server. Flags ACK and PSH."*
- *"And the payload: the 5 bytes 'hello'."*

*"So the chain is: EtherType says IPv4, the protocol field says TCP, the port says which application. Each header points to the next one — that's how a parser knows how to read the bytes without guessing."*

`python3 parse_frame.py ref_frame_padded.bin`

*"This is the same frame as a real capture would show it. Ethernet frames must be at least 60 bytes, so there's one extra zero byte at the end. Because I use the total length from the IP header, my parser still gives 'hello' and correctly says the last byte is padding, not data. If I'd used the end of the file, I'd have read the wrong payload."*

📷 **Screenshot:** the padded parse.

---

## 3. Task 3 — Checksum & security inspection (~2 min)

`cat ip_checksum.py`  (point at `ones_complement_sum`)

*"The IPv4 header has a checksum. The sender sets the checksum field to zero, adds the header up as 16-bit numbers, folds any overflow back in, and stores the inverted result."*

`python3 ip_checksum.py`

- *"With the checksum zeroed the sum is 0xf782; inverted that's 0x087d — exactly the value in the packet. Match."*
- *"The receiver adds the whole header including the checksum and gets 0xffff, which inverts to zero — that means the header arrived intact."*
- *"Now I change one field: the TTL from 64 to 63. If I don't update the checksum, the receiver gets 0x0100 instead of zero and drops the packet as corrupted. That's what a checksum is for — catching accidental bit errors."*
- *"But if I recompute it, I get 0x097d and the header is valid again. Routers actually do this on every hop."*
- *"Here's the security point: I forged the source IP to 10.0.0.99, recomputed the checksum — and it's VALID."*

*"So a valid checksum does not mean a packet is trustworthy. It's just public arithmetic with no secret key. Anyone who can edit a packet can fix the checksum in a few lines. It protects against accidents, not attackers. To really prove who sent something you need cryptography — like TLS or IPsec."*

📷 **Screenshot:** the checksum output.

---

## 4. Task 4 — Cleartext detection (~2.5 min)

`python3 make_lab_capture.py`

*"This generates a lab capture of five packets from one workstation. This is lab data I created myself — reading real traffic you don't own isn't allowed."*

`python3 payload_harvester.py`

*"This tool walks through each packet, follows the same header chain, cuts out the payload, and looks for credentials."*

- *"Packet 0 and 1 are FTP on port 21: I can read the username 'admin' and the password 'Sup3rS3cr3t!' directly. No hacking, no decryption — it's just sitting there."*
- *"Packet 2 is HTTP on port 80 with Basic authentication. That looks scrambled, but it's only base64 — an encoding, not encryption — so the tool decodes it instantly to admin:s3cr3t."*
- *"Packet 3 is DNS. Mostly binary, but the hostname 'vault.lab.local' leaks — anyone watching knows what this computer was looking for."*
- *"Packet 4 is on port 443 — TLS, encrypted. It's just random-looking bytes. Nothing to read."*

`python3 exposure_report.py`

*"This is the defender's version: it ranks each conversation. FTP and HTTP are CLEARTEXT and carry credentials, DNS is PARTIAL, and only TLS is opaque. Three out of five conversations leaked credentials."*

*"The difference: cleartext traffic is sent exactly as typed, so anyone on the network path — same Wi-Fi, a compromised router — can read it. Encrypted traffic is scrambled before it's sent, so they only see IPs and ports. HTTPS uses TLS, which gives confidentiality so passwords can't be read, integrity so tampering is detected — unlike the IP checksum — and authentication so you know you're talking to the real server."*

*"Cleartext credentials are dangerous because one captured packet gives an attacker a working login. And people reuse passwords, so it often unlocks other accounts too. The fix isn't better parsing — it's not sending them in the clear: use HTTPS, SFTP or FTPS."*

📷 **Screenshot:** the harvester with the decoded credentials.

---

## 5. Summary (~1 min)

*"To sum up what I learned:"*

1. *"A packet is just bytes at fixed positions, and `struct` with network byte order reads and writes them."*
2. *"Each header points to the next protocol — EtherType, protocol number, port — and lengths must come from the headers, not be assumed."*
3. *"The IPv4 checksum only detects accidental corruption. It's not security — I forged a source address and it still validated."*
4. *"Unencrypted protocols expose passwords to anyone on the path. TLS is the defence."*

*"Thanks for watching."*

---

### If something goes wrong while recording
- Forgot the venv (no `(.venv)` in prompt) → `source .venv/bin/activate`
- Files missing → `python3 make_ref_frame.py` and `python3 make_lab_capture.py`
- Lost your place → `clear` and carry on; small mistakes are fine and show it's real work.
