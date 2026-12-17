#!/bin/bash
set -euo pipefail
tar -xzf /archive.tar.gz
cd bundle
export VELOX_QMP=/work/control.sock
timeout 300 ./boot --verify </dev/null > /work/serial.log 2>&1 &
vm=$!
trap 'kill "$vm" 2>/dev/null || true; tail -60 /work/serial.log' ERR
timeout 120 python3 - <<'PY'
import json
import os
import socket
import time

with socket.socket(socket.AF_UNIX) as sock:
    while True:
        try:
            sock.connect(os.environ["VELOX_QMP"])
            break
        except (FileNotFoundError, ConnectionRefusedError):
            time.sleep(0.2)
    stream = sock.makefile("rb")
    print("QMP version:", json.loads(stream.readline())["QMP"]["version"])
    for cmd in ("qmp_capabilities", "query-status", "query-cpus-fast"):
        sock.sendall(json.dumps({"execute": cmd}).encode() + b"\n")
        result = json.loads(stream.readline())
        while "event" in result:
            result = json.loads(stream.readline())
        value = result["return"]
        if cmd == "query-status" and not value["running"]:
            raise RuntimeError(value)
        if cmd == "query-cpus-fast" and len(value) != 2:
            raise RuntimeError(value)
    print("VELOX-M1 QMP running cpus=2")
PY
if [ "$STAGE" = m3 ] || [ "$STAGE" = m4 ] || [ "$STAGE" = m5 ]; then
    timeout 250 python3 /display.py
fi
wait "$vm"
trap - ERR
cat /work/serial.log
sha256sum -c SHA256SUMS
grep -q 'Linux version 6.12.122+deb13-arm64' /work/serial.log
grep -q 'Machine model:' /work/serial.log
grep -q '^VELOX-M1 root=/dev/vda .*ext4 .*write=ok' /work/serial.log
grep -q '^VELOX-M1 pid1=/usr/lib/systemd/systemd .*arch=aarch64' /work/serial.log
grep -q '^VELOX-M1 PASS systemd=running multi-user=active' /work/serial.log
grep -q 'reboot: Power down' /work/serial.log
grep -q 'EXT4-fs (vda): mounted filesystem .* ro ' /work/serial.log
grep -q 'EXT4-fs (vda): re-mounted .* r/w' /work/serial.log
if grep -Eq 'Kernel panic|VELOX-M1 FAIL|Failed to start|Emergency Mode' /work/serial.log; then
    exit 1
fi
if [ "$STAGE" != m1 ]; then
    for marker in devices= untrusted= worker= lock= manager= 'PASS B3'; do
        grep -q "^VELOX-M2 $marker" /work/serial.log
    done
fi

if [ "$STAGE" = m3 ] || [ "$STAGE" = m4 ] || [ "$STAGE" = m5 ]; then
    grep -q '^VELOX-M3 PASS B4' /work/serial.log
    grep -q 'M3 protected output 720x1440' /work/serial.log
fi
if [ "$STAGE" = m4 ] || [ "$STAGE" = m5 ]; then
    python3 - <<'PY'
import re
from pathlib import Path

log = Path("/work/serial.log").read_text(errors="replace")
pids = re.findall(r"M4 connected uid=61005 pid=(\d+)", log)
if len(set(pids)) != 2 or len(pids) != 2:
    raise RuntimeError(pids)
for pid in pids:
    for marker in ["count=0", "count=1", "closed"]:
        if f"M4 {marker} pid={pid}" not in log:
            raise RuntimeError((pid, marker))
if re.findall(r"M4 focus=(\w+)", log)[:5] != ["desktop","counter","desktop","counter","desktop"]:
    raise RuntimeError("focus sequence")
if log.count("M4 ack serial=") != 2:
    raise RuntimeError("configure handshake")
print("VELOX-M4 PASS B5")
PY
    grep -q '^VELOX-M4 foreground=none process=gone' /work/serial.log
    grep -q 'All filesystems unmounted' /work/serial.log
    if grep -Ei 'stop job .*timed out|timed out stopping|Failed unmounting' /work/serial.log; then exit 1; fi
    echo 'VELOX-M4 PASS B6'
fi
