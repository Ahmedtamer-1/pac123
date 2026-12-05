#!/usr/bin/env python3
"""ip_checksum.py — compute and verify the IPv4 header checksum by hand.

Usage:  python3 ip_checksum.py [frame.bin]
"""
import struct
import sys


def ones_complement_sum(data):
    """Add data as 16-bit big-endian words, folding every carry back in."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return total


def checksum(data):
    return ~ones_complement_sum(data) & 0xFFFF


def words(data):
    return [f"{w:04x}" for w in struct.unpack(f"!{len(data) // 2}H", data)]


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "ref_frame.bin"
    with open(path, "rb") as fh:
        frame = fh.read()

    ihl = frame[14] & 0x0F                     # header length from IHL, not 20
    header = frame[14:14 + ihl * 4]
    carried = struct.unpack("!H", header[10:12])[0]

    # --- sender's view: checksum field zeroed --------------------------------
    zeroed = header[:10] + b"\x00\x00" + header[12:]
    print(f"[*] IPv4 header: IHL {ihl} -> {len(header)} bytes")
    print(f"    16-bit words (checksum zeroed): {' '.join(words(zeroed))}")
    s = ones_complement_sum(zeroed)
    computed = checksum(zeroed)
    print(f"sum with the checksum field zeroed : 0x{s:04x}")
    print(f"computed checksum                  : 0x{computed:04x}")
    print(f"checksum carried in the packet     : 0x{carried:04x}  -> "
          f"{'MATCH' if computed == carried else 'MISMATCH'}")

    # --- receiver's view: sum everything, checksum included ------------------
    rx = ones_complement_sum(header)
    print(f"receiver's sum over the whole header: 0x{rx:04x}  ->  "
          f"complement 0x{~rx & 0xFFFF:04x}  "
          f"({'header intact' if (~rx & 0xFFFF) == 0 else 'header corrupted'})")

    # --- modify a field: TTL 64 -> 63 ----------------------------------------
    edited = bytearray(header)
    edited[8] = 63                              # TTL is byte 8 of the IPv4 header
    rx_stale = ones_complement_sum(bytes(edited))
    print(f"\n[*] TTL changed to 63, old checksum kept: receiver complement "
          f"0x{~rx_stale & 0xFFFF:04x} -> REJECTED (looks corrupted)")
    edited[10:12] = b"\x00\x00"
    new = checksum(bytes(edited))
    print(f"after lowering the TTL to 63       : 0x{new:04x}  (recomputed — "
          "header verifies again)")

    # --- the security point: forge the source and fix the checksum -----------
    spoof = bytearray(header)
    spoof[12:16] = bytes([10, 0, 0, 99])        # source address 10.0.0.4 -> 10.0.0.99
    spoof[10:12] = b"\x00\x00"
    spoof[10:12] = struct.pack("!H", checksum(bytes(spoof)))
    ok = (~ones_complement_sum(bytes(spoof)) & 0xFFFF) == 0
    print(f"\n[*] source forged to 10.0.0.99, checksum recomputed: 0x"
          f"{struct.unpack('!H', spoof[10:12])[0]:04x}  -> "
          f"{'VALID' if ok else 'INVALID'}")
    print("[!] A valid checksum only proves the bytes were not corrupted in "
          "transit.\n    Anyone who edits the header can recompute it — it is "
          "arithmetic, not a signature.")


if __name__ == "__main__":
    main()
