#!/bin/sh
set -eu
for spec in vsession:61001 vcontrol:61002 vprobe:61003; do
    name=${spec%:*}
    id=${spec#*:}
    chroot root groupadd -g "$id" "$name"
    chroot root useradd -K UID_MAX=61999 -M -u "$id" -g "$name" -d /nonexistent -s /usr/sbin/nologin "$name"
done
install -m755 target/release/velox-sessiond target/release/velox-probe root/usr/lib/velox/
install -m755 target/release/veloxctl root/usr/bin/
install -m644 /guest/m2/*.service /guest/m2/*.socket root/etc/systemd/system/
ln -s ../velox-session.service root/etc/systemd/system/multi-user.target.wants/velox-session.service
mkdir -p root/etc/modules-load.d
printf 'virtio_gpu\nvirtio_input\nevdev\n' > root/etc/modules-load.d/velox.conf
install -m755 /guest/m2/check-session root/usr/lib/velox/check-session
