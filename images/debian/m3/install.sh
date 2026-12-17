#!/bin/bash
set -euo pipefail
(cd /src/out/m0/debs && sha256sum -c /guest/m3/debs.lock)
mkdir root/velox-debs
while read -r hash name; do
    cp "/src/out/m0/debs/$name" root/velox-debs/
done < /guest/m3/debs.lock
chroot root sh -ec 'dpkg -i /velox-debs/*.deb'
rm -r root/velox-debs
chroot root dpkg-query -W -f='${Package} ${Version} ${Architecture}\n' | LC_ALL=C sort >bundle/packages.txt
chroot root groupadd -g 61004 vdisplay
chroot root useradd -K UID_MAX=61999 -M -u 61004 -g vdisplay -d /nonexistent -s /usr/sbin/nologin vdisplay
install -m755 target/release/{compositor,desktop} root/usr/lib/velox/
install -m755 /guest/m3/check-display root/usr/lib/velox/
install -m644 /guest/m3/*.service root/etc/systemd/system/
mkdir -p root/etc/systemd/system/graphical.target.wants
ln -s ../velox-desktop.service root/etc/systemd/system/graphical.target.wants/
ln -sfn /usr/lib/systemd/system/graphical.target root/etc/systemd/system/default.target
