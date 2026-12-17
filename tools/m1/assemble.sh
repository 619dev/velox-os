#!/bin/bash
set -euo pipefail
cd /work
mkdir root bundle
label=${STAGE^^}
if [ "$STAGE" = m3 ] || [ "$STAGE" = m4 ] || [ "$STAGE" = m5 ]; then
    sh /src/tools/m3/compile.sh
elif [ "$STAGE" = m2 ]; then
    sh /src/tools/m2/compile.sh
fi
(cd /input && sha256sum -c root.sha256)
tar -xf /input/root.tar -C root
abi=6.12.122+deb13-arm64
test -d "root/lib/modules/$abi"
test -x root/usr/lib/systemd/systemd
chroot root dpkg-query -W -f='${Package} ${Version} ${Architecture}\n' > guest-packages
LC_ALL=C sort guest-packages > bundle/packages.txt
diff -u /guest/packages.lock bundle/packages.txt
echo velox > root/etc/hostname
printf '127.0.0.1 localhost\n127.0.1.1 velox\n::1 localhost\n' > root/etc/hosts
echo '/dev/vda / ext4 defaults 0 1' > root/etc/fstab
printf 'NAME="Velox OS"\nID=velox\nID_LIKE=debian\nVERSION_ID=0.1\nPRETTY_NAME="Velox OS 0.1 %s"\n' "$label" > root/etc/velox-release
ln -sfn velox-release root/etc/os-release
: > root/etc/machine-id
: > root/etc/resolv.conf
rm -f root/var/lib/systemd/random-seed root/var/lib/dbus/machine-id
find root/var/log -type f -delete
install -Dm755 /guest/check-root root/usr/lib/velox/check-root
install -m644 /guest/velox-m1.service root/etc/systemd/system/
ln -s ../velox-m1.service root/etc/systemd/system/multi-user.target.wants/velox-m1.service
ln -sfn /usr/lib/systemd/system/multi-user.target root/etc/systemd/system/default.target
if [ "$STAGE" != m1 ]; then
    sh /guest/m2/install.sh
fi
if [ "$STAGE" = m3 ] || [ "$STAGE" = m4 ] || [ "$STAGE" = m5 ]; then
    bash /guest/m3/install.sh
    if [ "$STAGE" = m4 ] || [ "$STAGE" = m5 ]; then bash /guest/m4/install.sh; fi
    if [ "$STAGE" = m5 ]; then bash /guest/m5/install.sh; fi
fi
python3 - "$abi" <<'PY'
from pathlib import Path
import gzip, sys
data = Path("root/boot/vmlinuz-" + sys.argv[1]).read_bytes()
if data.startswith(b"\x1f\x8b"):
    data = gzip.decompress(data)
if data[56:60] != b"ARM\x64":
    raise ValueError("Expected ARM64 Image")
Path("bundle/Image").write_bytes(data)
PY
echo FSTYPE=ext4 > root/etc/initramfs-tools/conf.d/velox
chroot root mkinitramfs -o "/boot/initrd.img-$abi" "$abi"
cp "root/boot/initrd.img-$abi" bundle/initrd.img
lsinitramfs bundle/initrd.img > modules
for mod in ext4 virtio_blk; do grep -E "/$mod[.]ko([.]|$)" modules; done
grep -E "/fsck[.]ext4$" modules
disk=bundle/velox-0.1-arm64.raw
truncate -s 8G "$disk"
mkfs.ext4 -q -m 1 -L VELOX_ROOT -d root "$disk"
e2fsck -fn "$disk"
install -m755 /platform/boot bundle/boot
cp /platform/boot-profile.md bundle/
cp /input/indices.txt bundle/apt-indices.txt
sha256sum /tools/*.sh /tools/m1 /platform/* /guest/check-root /guest/packages.lock /guest/*.service > bundle/inputs.sha256
if [ "$STAGE" = m3 ] || [ "$STAGE" = m4 ] || [ "$STAGE" = m5 ]; then
    if [ "$STAGE" = m4 ] || [ "$STAGE" = m5 ]; then sha256sum /guest/m4/* /src/tools/m4/* >> bundle/inputs.sha256; fi
    if [ "$STAGE" = m5 ]; then sha256sum /guest/m5/* /src/tools/m5/* >> bundle/inputs.sha256; fi
    sha256sum /guest/m3/* /src/tools/m3/* /src/shell/Cargo.toml /src/shell/src/*.rs /src/shell/src/bin/*/*.rs >> bundle/inputs.sha256
fi
if [ "$STAGE" != m1 ]; then
    sha256sum /guest/m2/* /src/tools/m2/* /src/Cargo.* /src/services/session/Cargo.toml /src/services/session/src/{,bin/}*.rs >> bundle/inputs.sha256
fi
printf '{"version":"0.1-%s","arch":"arm64","kernel":"%s","baseCommit":"%s","qemu":"10.0.13","rootTarSha256":"%s"}\n' "$label" "$abi" "$SOURCE" "$(cut -d" " -f1 /input/root.sha256)" > bundle/build-info.json
(cd bundle && sha256sum * > SHA256SUMS)
tar -Scf - bundle | gzip -1 > /output/velox-0.1-${STAGE}-arm64.tar.gz.tmp
mv /output/velox-0.1-${STAGE}-arm64.tar.gz.tmp /output/velox-0.1-${STAGE}-arm64.tar.gz
