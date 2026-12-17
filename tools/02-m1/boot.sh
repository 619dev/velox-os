#!/bin/bash
set -euo pipefail
tar -xzf /src/out/m6/A/velox-0.1-arm64.tar.gz
cd bundle
sha256sum -c SHA256SUMS >/dev/null
disk=velox-0.1-arm64.raw
sed '/^systemctl start velox-desktop/r /src/tools/02-m1/replug
s/seq 1 180/seq 1 480/' /src/images/debian/m3/check-display >/work/check-display
if [[ $M1_CASE == shell ]]; then
 sed -i '/^systemctl start velox-desktop/r /src/tools/02-m3/restart' /work/check-display
fi
chmod 755 /work/check-display
{
 echo 'rm /etc/systemd/system/velox-desktop.service'
 echo 'write /src/images/debian/m3/velox-desktop.service /etc/systemd/system/velox-desktop.service'
 echo 'rm /usr/lib/velox/check-display'
 echo 'write /work/check-display /usr/lib/velox/check-display'
 for exe in desktop compositor counter; do
    echo "rm /usr/lib/velox/$exe"
    echo "write /primary/release/$exe /usr/lib/velox/$exe"
 done
} > /work/overlay
debugfs -w -f /work/overlay "$disk" >/proof/overlay.log 2>&1
cp /src/platform/qemu-arm64/boot boot
sha256sum /primary/release/{desktop,compositor,counter} > /proof/binaries.sha256
sha256sum $(awk '{print $2}' SHA256SUMS) > sums
mv sums SHA256SUMS
export VELOX_QMP=/work/control.sock
timeout 600 ./boot --verify </dev/null >/work/serial.log 2>&1 &
vm=$!
trap 'kill "$vm" 2>/dev/null || true; cp /work/serial.log /proof/serial.log' EXIT
for i in {1..600}; do test ! -S "$VELOX_QMP" || break; sleep 0.1; done
timeout 560 python3 -u /test.py
wait "$vm"
grep -q '^VELOX-M1 PASS' /work/serial.log
grep -q 'reboot: Power down' /work/serial.log
sha256sum -c SHA256SUMS >/dev/null
echo '02-01 PASS clean shutdown'
