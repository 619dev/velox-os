#!/bin/sh
set -eu
cd /work
test "$(dpkg --print-architecture)" = arm64
dpkg-query -W -f='${Package} ${Version} ${Architecture}\n' | LC_ALL=C sort > installed
diff -u /src/tools/m0/installed.lock installed
rustc -vV
cargo -V
rustc -vV | grep -qx 'host: aarch64-unknown-linux-gnu'
cp -r /src/Cargo.toml /src/Cargo.lock /src/tests /src/services .
# Earlier milestones only contain local crates. Exclude the later graphics workspace.
sed -i 's/, "shell"//' Cargo.toml
cargo generate-lockfile --offline
cargo fmt --all --check
cargo clippy --workspace --all-targets --frozen -- -D warnings
cargo build --release --frozen
file target/release/velox-m0-probe
test "$(target/release/velox-m0-probe)" = 'Velox M0: aarch64-linux'
libs="libdrm libinput xkbcommon wayland-server pixman-1 libseat"
for lib in $libs; do
    printf '%s ' "$lib"
    pkg-config --modversion "$lib"
done
cc -o graphics-check -x c - -Wl,--no-as-needed $(pkg-config --cflags --libs $libs) <<'C'
#include <xf86drm.h>
#include <libinput.h>
#include <xkbcommon/xkbcommon.h>
#include <wayland-server.h>
#include <pixman.h>
#include <libseat.h>
int main(void) { return 0; }
C
./graphics-check
test -s /usr/share/keyrings/debian-archive-keyring.pgp
test -s /usr/share/X11/xkb/rules/evdev
test -s /usr/share/fonts/truetype/dejavu/DejaVuSans.ttf
mmdebstrap --version
mkinitramfs -o initrd "$(basename /lib/modules/*)"
lsinitramfs initrd > initrd.list
for name in RD_GZIP PCI_HOST_GENERIC ARM_GIC_V3 SERIAL_AMBA_PL011_CONSOLE VIRTIO_PCI; do
    grep -qx "CONFIG_${name}=y" /boot/config-*
done
for name in VIRTIO_BLK EXT4_FS DRM_VIRTIO_GPU INPUT_EVDEV VIRTIO_INPUT; do
    grep -Eq "^CONFIG_${name}=[ym]$" /boot/config-*
done
for module in virtio_blk ext4; do
    grep -Eq "/$module[.]ko([.]|$)" initrd.list
done
echo 'PASS: graphics linkage, kernel config and initramfs'
truncate -s 64M probe.ext4
mkfs.ext4 -q probe.ext4
e2fsck -fn probe.ext4
qemu-system-aarch64 --version
qemu-img create -f raw probe.raw 8G
timeout 90 python3 /src/tools/m0/qemu.py
