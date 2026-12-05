#!/usr/bin/env bash
# run_all.sh — run every task of the assignment in order, inside the VM.
# Usage (from the lab folder, venv active):  bash run_all.sh | tee outputs.txt
set -u
step() { echo; echo "================================================================"; echo "\$ $*"; echo "================================================================"; "$@"; }

echo "Host: $(uname -n)  |  $(uname -sr)  |  $(python3 --version)  |  python: $(which python3)"

# Task 1 — build the frame
step python3 make_ref_frame.py
step python3 build_frame.py
cmp built_frame.bin ref_frame.bin && echo "IDENTICAL"
step hexdump -C built_frame.bin

# Task 2 — parse the frame
step python3 parse_frame.py
step python3 parse_frame.py ref_frame_padded.bin

# Task 3 — checksum / security inspection
step python3 ip_checksum.py

# Task 4 — cleartext detection
step python3 make_lab_capture.py
step python3 payload_harvester.py
step python3 exposure_report.py
step strings -n 4 lab_capture.bin
