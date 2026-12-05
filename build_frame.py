#!/usr/bin/env python3
# @starter build_frame.py
"""build_frame.py — build the reference frame inside-out with struct.pack.

Three packs and a concatenation produce the 59 bytes on the wire:

    payload  ->  + TCP  ->  + IPv4  ->  + Ethernet

Each header is one struct.pack with that header's format string. The leading
'!' on every format string means network byte order (big-endian) — the wire's
law, not your CPU's habit.
"""
import struct

# --- the values that go in each field ----------------------------------------
DST_MAC = bytes.fromhex("080027abcdef")   # 08:00:27:ab:cd:ef
SRC_MAC = bytes.fromhex("080027123456")   # 08:00:27:12:34:56
ETHERTYPE_IPV4 = 0x0800                   # "inside me: IPv4"

SRC_IP = bytes([10, 0, 0, 4])
DST_IP = bytes([10, 0, 2, 5])
PROTO_TCP = 6                             # "inside me: TCP"
IP_CHECKSUM = 0x087D                      # given here, computed in Exercise 3

SRC_PORT, DST_PORT = 50000, 80
SEQ, ACK = 0x001A2B3C, 0x00E5F6A7
FLAGS = 0x18                              # PSH + ACK
WINDOW = 0xFFFF
TCP_CHECKSUM = 0x6F69                     # covers a pseudo-header, beyond this session

PAYLOAD = b"hello"


def build():
    # --- innermost first: TCP over the payload -------------------------------
    # TODO 1 (done): pack the 20-byte TCP header with '!HHLLBBHHH'.
    # `data_offset` is the high nibble of one byte (5 four-byte words = a
    # 20-byte header); the low nibble is reserved and stays 0.
    data_offset = (5 << 4)
    tcp = struct.pack(
        "!HHLLBBHHH",
        SRC_PORT, DST_PORT,               # 2 + 2 bytes
        SEQ, ACK,                         # 4 + 4 bytes
        data_offset, FLAGS,               # 1 + 1 byte
        WINDOW, TCP_CHECKSUM,             # 2 + 2 bytes
        0,                                # urgent pointer, 2 bytes
    )

    # --- wrap that in IPv4 ---------------------------------------------------
    # TODO 2 (done): the two computed fields.
    #   version_ihl  — version 4 in the high nibble, IHL 5 in the low nibble
    #   total_length — 20 (IPv4 header) + TCP header + payload
    version_ihl = (4 << 4) | 5            # 0x45
    total_length = 20 + len(tcp) + len(PAYLOAD)   # 20 + 20 + 5 = 45
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl, 0x00,                 # version/IHL, DSCP and ECN
        total_length,                      # this header + everything it carries
        0x1C46, 0x4000,                    # identification, flags (DF) + offset
        64, PROTO_TCP,                     # time to live, next-layer pointer
        IP_CHECKSUM,                       # header checksum
        SRC_IP, DST_IP,                    # '4s' = four raw bytes, not a number
    )

    # --- and Ethernet around all of it ---------------------------------------
    eth = struct.pack("!6s6sH", DST_MAC, SRC_MAC, ETHERTYPE_IPV4)

    # TODO 3 (done): every wrap prepends, so wire order is outermost first.
    return eth + ip + tcp + PAYLOAD


def main():
    frame = build()
    print(f"[*] built {len(frame)} bytes")
    print(f"    {frame.hex(' ')}")

    with open("built_frame.bin", "wb") as fh:
        fh.write(frame)

    # The proof: byte-for-byte against the frame the card handed up.
    with open("ref_frame.bin", "rb") as fh:
        reference = fh.read()
    if frame == reference:
        print("[+] MATCH: built_frame.bin is byte-for-byte identical to ref_frame.bin")
    else:
        print("[!] MISMATCH — first differing offset:")
        for i, (a, b) in enumerate(zip(frame, reference)):
            if a != b:
                print(f"    offset {i}: built {a:#04x} != reference {b:#04x}")
                break


if __name__ == "__main__":
    main()
