#!/usr/bin/env python3
"""exposure_report.py — rank the conversations in a capture by what they expose.

Walks the capture slot by slot, carves each IPv4 TCP/UDP payload with the same
boundary arithmetic as payload_harvester.py, and classifies it:

  CLEARTEXT  more than 90% of the bytes are printable
  PARTIAL    mostly binary, but with a printable run of 4+ bytes
  opaque     no printable run that long

Usage:  python3 exposure_report.py [capture.bin]
"""
import struct
import sys

SLOT = 128
PROTOCOLS = {6: "TCP", 17: "UDP"}
MARKERS = (b"USER ", b"PASS ", b"Authorization: Basic ", b"password")
PRINTABLE = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}


def ipv4(raw):
    return ".".join(str(b) for b in raw)


def carve(s):
    """Return (src, dst, dst_port, proto_name, payload) or None if not IPv4 TCP/UDP."""
    if struct.unpack("!H", s[12:14])[0] != 0x0800:
        return None
    ihl = s[14] & 0x0F
    total_length = struct.unpack("!H", s[16:18])[0]
    proto = s[23]
    if proto not in PROTOCOLS:
        return None
    transport = 14 + ihl * 4
    _, dst_port = struct.unpack("!HH", s[transport:transport + 4])
    if proto == 6:
        start = transport + (s[transport + 12] >> 4) * 4
    else:
        start = transport + 8
    end = 14 + total_length
    return ipv4(s[26:30]), ipv4(s[30:34]), dst_port, PROTOCOLS[proto], s[start:end]


def longest_printable_run(data):
    best = run = 0
    for b in data:
        run = run + 1 if b in PRINTABLE else 0
        best = max(best, run)
    return best


def classify(payload):
    if not payload:
        return 0.0, "opaque"
    pct = 100 * sum(b in PRINTABLE for b in payload) / len(payload)
    if pct > 90:
        return pct, "CLEARTEXT"
    if longest_printable_run(payload) >= 4:
        return pct, "PARTIAL"
    return pct, "opaque"


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "lab_capture.bin"
    with open(path, "rb") as fh:
        blob = fh.read()

    rows, readable, opaque, cred_ports = [], 0, 0, []
    for n in range(len(blob) // SLOT):
        got = carve(blob[n * SLOT:(n + 1) * SLOT])
        if got is None:
            continue
        src, dst, port, proto, payload = got
        pct, verdict = classify(payload)
        found = [m.decode().strip() for m in MARKERS if m in payload]
        if verdict == "opaque":
            opaque += 1
        else:
            readable += 1
        if found:
            cred_ports.append(port)
        rows.append((n, f"{src} -> {dst}:{port}", proto, len(payload), pct, verdict,
                     ", ".join(found)))

    print(f"{'slot':<5}{'conversation':<26}{'proto':<6}{'bytes':>6}{'print%':>8}  "
          f"{'verdict':<10} credential finding")
    print("-" * 88)
    for n, conv, proto, size, pct, verdict, found in rows:
        flag = f"[!] {found} in the clear" if found else ""
        print(f"{n:<5}{conv:<26}{proto:<6}{size:>6}{pct:>7.0f}%  {verdict:<10} {flag}")

    print("\nSummary")
    print(f"  {readable} of {len(rows)} conversations gave up something readable")
    print(f"  {len(cred_ports)} carried credentials in the clear, on ports: "
          f"{', '.join(str(p) for p in cred_ports) or 'none'}")
    print(f"  {opaque} resisted the tool — only traffic encrypted before it was sent "
          "(TLS) does,\n  and that is rare here because FTP, HTTP and DNS never "
          "encrypt anything.")
    print("[*] Fix: stop sending it in the clear — FTPS/SFTP, HTTPS (TLS), DNS over "
          "TLS/HTTPS.")


if __name__ == "__main__":
    main()
