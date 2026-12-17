#!/bin/bash
set -euo pipefail
tar -xzf /archive.tar.gz
cd bundle
export STAGE=m5
export VELOX_QMP=/work/control.sock
timeout 300 ./boot --verify </dev/null >/work/serial.log 2>&1 &
vm=$!
trap 'kill "$vm" 2>/dev/null || true; cp /work/serial.log /proof/serial.log; tail -16 /work/serial.log' EXIT
for i in {1..600}; do test ! -S "$VELOX_QMP" || break; sleep 0.1; done
timeout 230 python3 -u /faults.py
wait "$vm"
grep -q '^VELOX-M5 guest-pass' /work/serial.log
grep -q 'reboot: Power down' /work/serial.log
if grep -Eq 'Kernel panic|VELOX-M[15] FAIL' /work/serial.log; then exit 1; fi
sha256sum -c SHA256SUMS
echo "VELOX-M5 PASS $VELOX_FAULT"
