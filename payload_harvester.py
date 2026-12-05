#!/usr/bin/env python3
# @starter payload_harvester.py
"""payload_harvester.py — read every application payload out of a capture.

Walk the capture slot by slot, follow the chain each frame declares
(EtherType -> protocol -> ports), carve the payload out at the offsets the
headers give, and print whatever the application put there.

LAB ONLY: run it on lab_capture.bin or traffic you are authorized to inspect.

Usage:  python3 payload_harvester.py [capture.bin]
"""
import base64
import struct
import sys

SLOT = 128
PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}
INTERESTING = (b"USER ", b"PASS ", b"Authorization:", b"password", b"login")


def ipv4(raw):
    return ".".join(str(b) for b in raw)


def carve(s):
    """Return (summary, payload) for one slot, or (summary, None) if not IPv4."""
    ethertype = struct.unpack("!H", s[12:14])[0]
    if ethertype != 0x0800:
        return f"EtherType 0x{ethertype:04x} — not IPv4", None

    ihl = s[14] & 0x0F
    total_length = struct.unpack("!H", s[16:18])[0]
    proto = s[23]
    src, dst = ipv4(s[26:30]), ipv4(s[30:34])
    transport = 14 + ihl * 4

    # TODO 1 (done): ports, and where the payload starts.
    if proto == 6:
        src_port, dst_port = struct.unpack("!HH", s[transport:transport + 4])
        data_offset = s[transport + 12] >> 4
        start = transport + data_offset * 4
    elif proto == 17:
        src_port, dst_port = struct.unpack("!HH", s[transport:transport + 4])
        start = transport + 8
    else:
        return f"protocol {proto} — no ports to read", None

    # TODO 2 (done): the payload ends where IPv4 says, not at the slot's end.
    end = 14 + total_length
    summary = f"{src}:{src_port} -> {dst}:{dst_port}  {PROTOCOLS[proto]}"
    return summary, s[start:end]


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "lab_capture.bin"
    with open(path, "rb") as fh:
        blob = fh.read()

    for n in range(len(blob) // SLOT):
        summary, payload = carve(blob[n * SLOT:(n + 1) * SLOT])
        print(f"\n[slot {n}] {summary}")
        if payload is None:
            continue
        for line in payload.splitlines() or [b""]:
            shown = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in line)
            print(f"    | {shown}")

        for marker in INTERESTING:
            if marker in payload:
                print(f"    [!] contains {marker.decode().strip()!r} — in the clear")

        # HTTP Basic authentication is not encryption; it is base64 of user:pass.
        if b"Authorization: Basic " in payload:
            token = payload.split(b"Authorization: Basic ")[1].split(b"\r\n")[0]
            print(f"    [!] decoded credentials: "
                  f"{base64.b64decode(token).decode()!r}")

    print("\n[*] Every byte above came off the wire exactly as the application sent "
          "it. Reading it took the headers, and nothing else.")


if __name__ == "__main__":
    main()
