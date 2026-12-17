#!/bin/bash
set -euo pipefail
chroot root groupadd -g 61005 vcounter
chroot root useradd -K UID_MAX=61999 -M -u 61005 -g vcounter -d /nonexistent -s /usr/sbin/nologin vcounter
install -m755 target/release/counter root/usr/lib/velox/
install -m644 /guest/m4/*.service /guest/m4/*.socket root/etc/systemd/system/
sed -i 's/velox-probe.socket/velox-probe.socket velox-counter.socket/g' root/etc/systemd/system/velox-session.service
sed -i 's/RuntimeDirectoryMode=0750/RuntimeDirectoryMode=0751/' root/etc/systemd/system/velox-display.service
