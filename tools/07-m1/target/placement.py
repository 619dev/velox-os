"""Conditional memory bounds for the reviewed waffle ABL, never a boot permit."""
import struct

from boot_selection import application
from layout import aligned
from ram.verify import require
PAGE = 4096

DT_GAP = (2 << 20) + PAGE


def fallback(image):
    # application pins both the complete partition and the decompressed PE.
    # RVAs 0x745c..7494 query the pair. On failure 0x74bc..7504 select
    # the first two words for ARM64, OR the first into the base and add
    # the second to the base. Model only a base with the offset bit clear.
    pe = application(image)
    for addr, name in ((0x8d7d8, "KernelBaseAddr"), (0x8db82, "KernelSize")):
        require(pe.startswith((name + "\0").encode("utf-16le"), addr), "wrong ABL keys")
    offset, size = struct.unpack_from("<II", pe, 0x8d63c)
    require((offset, size) == (0x80000, 0x5600000), "wrong ARM64 fallback")
    return offset, size


def bounds(offset, size, memory, ram, config, dt):
    # 0x76b4..76f8: normal v4, boot ramdisk empty. Reject w-register
    # wraparound before computing relative offsets with Python integers.
    require(0 < ram and aligned(ram) + PAGE < 1 << 32, "ramdisk arithmetic overflow")
    reserve = aligned(ram) + PAGE
    require(0 < config <= reserve - ram, "config exceeds ramdisk window")
    require(0 < dt <= DT_GAP, "merged tree exceeds gap")
    require(0 <= offset < size < 1 << 64 and 0 < memory < 1 << 64, "invalid span")
    initrd = size - reserve
    tree = initrd - DT_GAP
    # 0x7a18..7a2c compares Image.image_size with DTB minus kernel start.
    require(offset + memory <= tree, "runtime kernel overlaps DTB")
    return dict(kernel_offset=offset, window_bytes=size, dtb_offset=tree,
                ramdisk_offset=initrd, kernel_headroom_bytes=tree-offset-memory,
                dtb_headroom_bytes=DT_GAP-dt, ramdisk_headroom_bytes=reserve-ram-config,
                minimum_window_bytes=offset + memory + DT_GAP + reserve)


def compare(image, stock, target, ram, config, dt):
    offset, size = fallback(image)
    # 0x768c..76b0 uses Image.text_offset when image_size is nonzero.
    # arm64() requires zero text_offset for both reviewed Images.
    result = dict(packed_board_bytes=dt, fixture_config_bytes=config, ramdisk_bytes=ram,
                  runtime_parameters_verified=False, physical_placement_verified=False)
    for name, memory in (("ota", stock), ("velox", target)):
        layout = bounds(offset, size, memory, ram, config, dt)
        result[name] = dict(fallback=layout, minimum_dynamic_window_bytes=
                            layout["minimum_window_bytes"] - offset)
    return result
