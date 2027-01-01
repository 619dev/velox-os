# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic newc with the measured device nodes and single legacy LZ4 block geometry."""
import stat
import struct

from ram.verify import require

DEVICES = {b"dev/console": (5, 1), b"dev/kmsg": (1, 11), b"dev/null": (1, 3), b"dev/urandom": (1, 9)}
DIRS = (b"proc", b"sys", b"dev")


def inert_archive(total, size, *, log_node="normal", stall_driver=False, stall_clock=False, damaged_firmware=False, replacement=None):
    require(0 < size <= 1 << 20 and size < total <= 8 << 20 and total % 4 == 0, "invalid archive size")

    def entry(name, mode=0, length=0, dev=(0, 0)):
        fields = (len(data)+1, mode, 0, 0, 1, 0, length, 0, 0, *dev, len(name)+1, 0)
        data.extend(b"070701" + b"".join(b"%08x" % n for n in fields) + name + b"\0")
        data.extend(bytes(-len(data) % 4 + length))
        data.extend(bytes(-len(data) % 4))

    data = bytearray()
    for name in DIRS:
        entry(name, stat.S_IFDIR | 0o755)
    require(log_node in ("normal", "wrong-minor", "regular"), "unexpected log fixture")
    for name, dev in DEVICES.items():
        if name == b"dev/kmsg" and log_node == "regular":
            entry(name, stat.S_IFREG | 0o600)
        else:
            if name == b"dev/kmsg" and log_node == "wrong-minor":
                dev = (1, 3)
            entry(name, stat.S_IFCHR | 0o755, dev=dev)
    entry(b"init", stat.S_IFREG | 0o755, size)
    require(not (stall_driver and stall_clock), "ambiguous stall target")
    if stall_driver or stall_clock:
        # QEMU only. A FIFO without a writer blocks the original loader in open().
        name = b"clk-qcom.ko" if stall_clock else b"gh_arm_drv.ko"
        entry(b"lib/modules/"+name, stat.S_IFIFO | 0o600)
    if damaged_firmware:
        entry(b"lib/firmware/adsp.b41", stat.S_IFREG | 0o400, 1)
    if replacement is not None:
        entry(*replacement)
    # Account for all other files with one inert, zero-filled regular file.
    filler = total - len(data) - 120 - 124
    require(filler >= 0, "archive too small")
    entry(b"velox-pad", stat.S_IFREG | 0o400, filler)
    entry(b"TRAILER!!!")
    require(len(data) == total, "newc geometry changed")
    return bytes(data)


def legacy_block(raw, target):
    # One literal prefix, one distance-1 zero match in the filler, then
    # a literal trailer. LZ4 encodes each extra 255 bytes with another byte.
    n = len(raw)
    require(1024 < target < n <= 8 << 20, "invalid compressed geometry")

    def extension(length):
        return b"\xff" * (length // 255) + bytes([length % 255])

    for tail in range(124, 140):
        prefix = target - 8 - tail - 4 - n // 255
        for k in range(prefix-4, prefix+5):
            match = n - k - tail
            if k < 15 or match < 19:
                continue
            a, b, c = extension(k-15), extension(match-19), extension(tail-15)
            if 8 + 4 + k + tail + len(a+b+c) != target:
                continue
            require(not any(raw[k-1:n-tail]), "nonzero match region")
            return (struct.pack("<II", 0x184c2102, target-8) + b"\xff" + a + raw[:k] +
                    b"\x01\x00" + b + b"\xf0" + c + raw[-tail:])
    raise ValueError("unrepresentable LZ4 size")
