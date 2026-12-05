#!/usr/bin/env python3
# @generator make_ref_frame.py
# @expect writes ref_frame.bin (59 bytes) and ref_frame_padded.bin (60 bytes)
"""make_ref_frame.py — write this session's reference frame to disk.

These are the bytes a network card hands up to software: one Ethernet frame
carrying an IPv4 packet, a TCP segment, and the five ASCII bytes "hello".
Two files are written:

  ref_frame.bin          the 59 bytes exactly as transmitted
  ref_frame_padded.bin   the same frame as a capture shows it, padded out to
                         Ethernet's 60-byte minimum

Nothing here parses or builds anything — this only lays the bytes down so you
have something real to read.
"""

# The reference frame, byte for byte. Grouped by layer for readability only;
# on the wire it is one uninterrupted run of 59 bytes.
REF_HEX = (
    "0800 27ab cdef  0800 2712 3456  0800"                  # Ethernet   14 B
    "4500 002d 1c46 4000 4006 087d 0a00 0004 0a00 0205"     # IPv4       20 B
    "c350 0050 001a 2b3c 00e5 f6a7 5018 ffff 6f69 0000"     # TCP        20 B
    "6865 6c6c 6f"                                          # "hello"     5 B
)


def main():
    frame = bytes.fromhex(REF_HEX)
    if len(frame) != 59:
        raise SystemExit(f"[!] expected 59 bytes, built {len(frame)}")

    # A card will not put a frame shorter than 60 bytes on the wire, so a real
    # capture of this frame carries one padding byte that is NOT payload.
    padded = frame + b"\x00" * (60 - len(frame))

    with open("ref_frame.bin", "wb") as fh:
        fh.write(frame)
    with open("ref_frame_padded.bin", "wb") as fh:
        fh.write(padded)

    print(f"[+] ref_frame.bin        {len(frame)} bytes")
    print(f"[+] ref_frame_padded.bin {len(padded)} bytes (padded to the 60-byte minimum)")
    print("[*] Read them with:  hexdump -C ref_frame.bin")


if __name__ == "__main__":
    main()
