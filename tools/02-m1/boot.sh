#!/bin/bash
set -euo pipefail
tar -xzf /src/out/m6/A/velox-0.1-arm64.tar.gz
cd bundle
sha256sum -c SHA256SUMS >/dev/null
disk=velox-0.1-arm64.raw
sed '/^systemctl start velox-desktop/r /src/tools/02-m1/replug
s/seq 1 180/seq 1 720/' /src/images/debian/m3/check-display >/work/check-display
if [[ $M1_CASE == shell ]]; then
 sed -i '/^systemctl start velox-desktop/r /src/tools/02-m3/restart' /work/check-display
fi
if [[ $M1_CASE =~ ^(tasks|pressure|multi|privacy|journey)$ ]]; then
 cp /src/tools/02-m5/check /work/check-display
 if [[ $M1_CASE == pressure ]]; then cp /src/tools/02-m6/pressure /work/check-display; fi
 if [[ $M1_CASE == multi || $M1_CASE == privacy || $M1_CASE == journey ]]; then cp /src/tools/02-m6/check /work/check-display; fi
 if [[ $M1_CASE == journey ]]; then cat /src/tools/02-m6/document >>/work/check-display; fi
 sed 's/Requires=velox-probe.socket/Requires=velox-probe.socket velox-tasks.service/' /src/images/debian/m2/velox-session.service >/work/session
fi
if [[ ${M7_PATH:-} == faults ]]; then
    cp /src/tools/02-m7/faults /work/check-display
    sed '/^    for unit in velox-session/,/^    done$/c\    echo "M7 fault test shutdown"' /src/images/debian/check-root >/work/check-root
    chmod 755 /work/check-root
fi
chmod 755 /work/check-display
(cd /src && grep fonts-wqy tools/02-m0/inputs.lock | sha256sum -c -)
dpkg-deb -x /src/out/02m0/debs/fonts-wqy-microhei_0.2.0-beta-4_all.deb /work/font
sed 's/WatchdogSec=20s/WatchdogSec=8s/' /src/images/debian/m4/velox-counter@.service >/work/unit
{
 echo 'rm /etc/systemd/system/velox-desktop.service'
 echo 'write /src/images/debian/m3/velox-desktop.service /etc/systemd/system/velox-desktop.service'
 echo 'rm /etc/systemd/system/velox-counter@.service'
 echo 'write /work/unit /etc/systemd/system/velox-counter@.service'
 echo 'write /primary/release/ime /usr/lib/velox/ime'
 echo 'write /work/font/usr/share/fonts/truetype/wqy/wqy-microhei.ttc /usr/lib/velox/wqy.ttc'
 echo 'write /work/font/usr/share/doc/fonts-wqy-microhei/copyright /usr/lib/velox/wqy-copyright'
 if [[ ${M7_PATH:-} == faults ]]; then
    echo 'rm /usr/lib/velox/check-root'
    echo 'write /work/check-root /usr/lib/velox/check-root'
 fi
 echo 'rm /usr/lib/velox/check-display'
 echo 'write /work/check-display /usr/lib/velox/check-display'
 for exe in desktop compositor counter; do
    echo "rm /usr/lib/velox/$exe"
    echo "write /primary/release/$exe /usr/lib/velox/$exe"
 done
 if [[ $M1_CASE =~ ^(tasks|pressure|multi|privacy|journey)$ ]]; then
   if [[ $M1_CASE == multi || $M1_CASE == privacy || $M1_CASE == journey ]]; then echo 'write /src/tools/02-m6/check /etc/velox-multi'; fi
   echo 'rm /etc/systemd/system/velox-session.service'
   echo 'write /work/session /etc/systemd/system/velox-session.service'
   echo 'write /src/tools/02-m5/velox-tasks.service /etc/systemd/system/velox-tasks.service'
   echo 'rm /usr/lib/velox/velox-sessiond'
   for exe in taskd velox-sessiond taskcheck; do
     echo "write /primary/release/$exe /usr/lib/velox/$exe"
   done
   for dir in draft test{1..5}; do echo "mkdir /var/lib/velox-$dir"; done
 fi
} > /work/overlay
debugfs -w -f /work/overlay "$disk" >/proof/overlay.log 2>&1
cp /src/platform/qemu-arm64/boot boot
sha256sum /primary/release/{desktop,compositor,counter,ime} > /proof/binaries.sha256
if [[ $M1_CASE =~ ^(tasks|pressure|multi|privacy|journey)$ ]]; then sha256sum /primary/release/{taskd,velox-sessiond,taskcheck} >>/proof/binaries.sha256; fi
sha256sum $(awk '{print $2}' SHA256SUMS) > sums
mv sums SHA256SUMS
export VELOX_QMP=/work/control.sock
timeout 2200 ./boot --verify </dev/null >/work/serial.log 2>&1 &
vm=$!
trap 'kill "$vm" 2>/dev/null || true; cp /work/serial.log /proof/serial.log' EXIT
for i in {1..600}; do test ! -S "$VELOX_QMP" || break; sleep 0.1; done
if [[ $M1_CASE != pressure ]]; then timeout 2100 python3 -u /test.py; fi
wait "$vm"
grep -q '^VELOX-M1 PASS' /work/serial.log
grep -q 'reboot: Power down' /work/serial.log
sha256sum -c SHA256SUMS >/dev/null
echo '02-01 PASS clean shutdown'
