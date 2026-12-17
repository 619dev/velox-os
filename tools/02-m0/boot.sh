#!/bin/bash
set -euo pipefail
tar -xzf /archive.tar.gz
cd bundle
sha256sum -c SHA256SUMS >/dev/null
disk=velox-0.1-arm64.raw
grep -E '^CONFIG_(INPUT_EVDEV|VIRTIO_INPUT|CGROUP_FREEZER|CGROUPS)=' /boot/config-* || true
if [[ $BASELINE == 1 ]]; then
 awk '/^if test -x .*check-display/ {system("cat /src/tools/02-m0/memory")} {print}' /src/images/debian/check-root >/work/check-root
 chmod 755 /work/check-root
 printf '%s\n' 'rm /usr/lib/velox/check-root' 'write /work/check-root /usr/lib/velox/check-root' >/work/overlay
 debugfs -w -f /work/overlay "$disk" >/proof/overlay.log 2>&1
else
mkdir payload
cp /bench/release/observe payload/
ldd payload/observe | awk '/lib(input|evdev|mtdev|wacom|gudev|gobject|glib|ffi|atomic).* => / {print $3}' | xargs -I{} cp -L {} payload/
cp /src/tools/02-m0/guest payload/
sed '/^if test -x .*check-display/i bash /m0/guest' /src/images/debian/check-root >/work/check-root
chmod 755 /work/check-root
{
 echo 'mkdir /m0'
 for f in payload/*; do echo "write $f /m0/${f##*/}"; done
 for exe in desktop compositor counter; do
    echo "rm /usr/lib/velox/$exe"
    echo "write /primary/release/$exe /usr/lib/velox/$exe"
 done
 echo 'rm /usr/lib/velox/check-root'
 echo 'write /work/check-root /usr/lib/velox/check-root'
} > /work/overlay
debugfs -w -f /work/overlay "$disk" >/proof/overlay.log 2>&1
sed -i 's/-device virtio-tablet-pci/-device virtio-tablet-pci -device virtio-multitouch-pci/' boot
fi
sha256sum $(awk '{print $2}' SHA256SUMS) > sums
mv sums SHA256SUMS
export VELOX_QMP=/work/control.sock
timeout 260 ./boot --verify </dev/null >/work/serial.log 2>&1 &
vm=$!
trap 'kill "$vm" 2>/dev/null || true; cp /work/serial.log /proof/serial.log; tail -18 /work/serial.log' EXIT
for i in {1..600}; do test ! -S "$VELOX_QMP" || break; sleep 0.1; done
timeout 210 python3 -u /inject.py
wait "$vm"
grep -q '^VELOX-M1 PASS' /work/serial.log
grep -q 'reboot: Power down' /work/serial.log
sha256sum -c SHA256SUMS
if [[ $BASELINE == 1 ]]; then
 test "$(grep -c 'M0 memory' /work/serial.log)" = 3
else
 python3 /src/tools/02-m0/verify.py /work/serial.log
fi
