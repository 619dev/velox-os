#!/bin/sh
set -eu
# This runs in a fresh M0 container. Retain signed indexes only for provenance.
mmdebstrap --mode=root --variant=minbase --architectures=arm64 \
    --skip=chroot/mount --skip=cleanup/apt/lists \
    --include=systemd-sysv,udev,dbus,libbpf1,initramfs-tools,busybox,e2fsprogs,linux-image-6.12.122+deb13-arm64 \
    --aptopt='Acquire::Retries "3"' trixie /work/root \
    'deb http://deb.debian.org/debian trixie main' \
    'deb http://deb.debian.org/debian-security trixie-security main'
cd /work/root
sha256sum var/lib/apt/lists/*InRelease > /output/indices.txt
chroot . dpkg-query -W -f='${Package} ${Version} ${Architecture}\n' > /work/list
LC_ALL=C sort /work/list > /output/candidate.txt
chroot . apt-get clean
find var/lib/apt/lists -type f -delete
tar -cf /output/root.tar.tmp .
mv /output/root.tar.tmp /output/root.tar
cd /output
sha256sum root.tar > root.sha256
