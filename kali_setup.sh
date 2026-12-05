#!/usr/bin/env bash
# kali_setup.sh — run INSIDE the Kali VM, once:
#     sudo bash /media/sf_lab/kali_setup.sh
# Copies the lab from the VirtualBox shared folder into the course path,
# makes the .venv, and runs every task once to check it works.
set -e
U="${SUDO_USER:-kali}"
H="$(getent passwd "$U" | cut -d: -f6)"
D="$H/cyberlabs/Module1-Network-Attacks-and-Defense/Session1"

mkdir -p "$D"
cp /media/sf_lab/*.py /media/sf_lab/run_all.sh "$D"/
sed -i 's/\r$//' "$D"/*.py "$D"/run_all.sh
chmod +x "$D"/*.py "$D"/run_all.sh
usermod -aG vboxsf "$U" || true          # lets you read the shared folder without sudo next login
chown -R "$U:$U" "$H/cyberlabs"

sudo -u "$U" bash -c "
  cd '$D'
  [ -d .venv ] || python3 -m venv .venv || python3 -m venv --without-pip .venv
  source .venv/bin/activate
  bash run_all.sh > outputs.txt 2>&1
  grep -E 'MATCH|IDENTICAL|decoded credentials' outputs.txt
"
cp "$D/outputs.txt" /media/sf_lab/outputs_kali.txt 2>/dev/null || true

echo
echo "[+] Lab ready in $D"
echo "[*] To work on it:"
echo "      cd ~/cyberlabs/Module1-Network-Attacks-and-Defense/Session1"
echo "      source .venv/bin/activate"
echo "      python3 build_frame.py"
