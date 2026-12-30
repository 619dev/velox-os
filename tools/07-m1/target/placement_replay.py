"""Cross-check Android resource edges against the reviewed ARM64 Image layout."""
import ctypes
import struct

from ram.verify import require
from target.placement import DT_GAP


def assess(observation, chosen, measured, stock_bytes, text_offset, packed_size):
    require(observation["chosen"] == chosen, "different initrd observation")
    resources = observation["resources"]
    require(set(resources) == {"kernel_code", "kernel_data"}, "unreviewed resource set")
    code, data = resources["kernel_code"], resources["kernel_data"]
    require(0 < code["offset"] < code["offset"] + code["length"] <= data["offset"]
            and data["length"] > 0, "invalid kernel resources")
    # Linux's code/data resources need not cover the whole PE sections.
    # Compare only the outer edges, relative to the candidate XBL base.
    require(code["offset"] == text_offset and data["offset"] + data["length"] == stock_bytes,
            "resource edges differ from OTA")
    base = int(measured["kernel_base"], 16)
    layout = measured["velox"]
    dtb, ram = int(layout["dtb_start"], 16), int(layout["ramdisk_start"], 16)
    target_end = int(layout["kernel_end_exclusive"], 16)
    size = observation["fdt_bytes"]
    require(type(size) is int and 40 <= size <= 2 << 20 and ram-dtb == DT_GAP
            and max(size, packed_size) <= ram-dtb, "unsupported DTB extent")
    require(base + stock_bytes <= dtb and base < target_end <= dtb, "kernel overlaps DTB")
    return dict(code_start_matches_ota_text=True, data_end_matches_ota_footprint=True,
                velox_growth_bytes=target_end-base-stock_bytes, kernel_gap_bytes=dtb-target_end,
                fdt_bytes=size, fdt_gap_bytes=ram-dtb-size,
                larger_tree_gap_bytes=ram-dtb-max(size, packed_size),
                physical_dtb_address_verified=False, bootloader_entry_verified=False)


def expand_tree(raw, size):
    """Preserve the virt hardware, adding free space within the FDT total size."""
    from controller.tree import checked, lib
    require(len(raw) <= size <= 2 << 20, "invalid virtual tree size")
    buf = ctypes.create_string_buffer(size)
    checked(lib.fdt_open_into(raw, buf, size))
    checked(lib.fdt_check_full(buf, size))
    require(struct.unpack_from(">I", buf, 4)[0] == size, "tree size mismatch")
    return buf.raw
