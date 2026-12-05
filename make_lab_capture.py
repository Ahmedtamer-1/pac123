#!/usr/bin/env python3
# @generator make_lab_capture.py
# @expect writes lab_capture.bin (640 bytes = 5 slots x 128)
"""make_lab_capture.py — write a short capture off the lab segment.

Five frames from one workstation's afternoon: two FTP commands, a web request,
a DNS lookup, and one TLS record. Every checksum is computed, so these are real
frames, not sketches.

The capture is a run of fixed 128-byte slots, one frame per slot, zero-padded —
so slot n is blob[n*128:(n+1)*128] and anything after the frame is buffer slack.

Writes lab_capture.bin.
"""
import hashlib
import struct

SLOT = 128
DST_MAC = bytes.fromhex("080027abcdef")
SRC_MAC = bytes.fromhex("080027123456")
CLIENT = bytes([10, 0, 0, 4])


def ones_complement_sum(data):
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return total


def checksum(data):
    return ~ones_complement_sum(data) & 0xFFFF


def frame(payload, *, server, proto=6, src_port=50000, dst_port=80, ident=0x1C46):
    if proto == 6:
        transport = struct.pack("!HHLLBBHHH", src_port, dst_port,
                                0x001A2B3C, 0x00E5F6A7, 5 << 4, 0x18, 0xFFFF, 0, 0)
    else:
        transport = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0)

    pseudo = struct.pack("!4s4sBBH", CLIENT, server, 0, proto,
                         len(transport) + len(payload))
    value = checksum(pseudo + transport + payload)
    at = 16 if proto == 6 else 6
    transport = transport[:at] + struct.pack("!H", value) + transport[at + 2:]

    total_length = 20 + len(transport) + len(payload)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0x00, total_length,
                         ident, 0x4000, 64, proto, 0, CLIENT, server)
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]

    eth = struct.pack("!6s6sH", DST_MAC, SRC_MAC, 0x0800)
    return eth + header + transport + payload


def slot(data):
    if len(data) > SLOT:
        raise SystemExit(f"[!] frame of {len(data)} bytes will not fit a slot")
    return data.ljust(SLOT, b"\x00")


def dns_query(name):
    """A real DNS query: 12-byte header, then the name as length-prefixed labels."""
    qname = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return (struct.pack("!HHHHHH", 0x2A1F, 0x0100, 1, 0, 0, 0)
            + qname + b"\x00" + struct.pack("!HH", 1, 1))


def tls_record():
    """One TLS application-data record: the 5-byte header, then ciphertext."""
    body = hashlib.sha256(b"tls record, lab segment").digest()
    return b"\x17\x03\x03" + struct.pack("!H", len(body)) + body


def main():
    files = bytes([10, 0, 0, 9])
    resolver = bytes([10, 0, 0, 53])

    frames = [
        frame(b"USER admin\r\n", server=files, src_port=50101, dst_port=21,
              ident=0x0101),
        frame(b"PASS Sup3rS3cr3t!\r\n", server=files, src_port=50101, dst_port=21,
              ident=0x0102),
        frame(b"GET /admin HTTP/1.1\r\n"
              b"Authorization: Basic YWRtaW46czNjcjN0\r\n\r\n",
              server=files, src_port=50102, dst_port=80, ident=0x0103),
        frame(dns_query("vault.lab.local"), server=resolver, proto=17,
              src_port=50103, dst_port=53, ident=0x0104),
        frame(tls_record(), server=files, src_port=50104, dst_port=443,
              ident=0x0105),
    ]

    blob = b"".join(slot(f) for f in frames)
    with open("lab_capture.bin", "wb") as fh:
        fh.write(blob)
    print(f"[+] lab_capture.bin  {len(blob)} bytes = {len(frames)} slots x {SLOT}")
    for n, f in enumerate(frames):
        print(f"    slot {n}: {len(f)}-byte frame")


if __name__ == "__main__":
    main()
