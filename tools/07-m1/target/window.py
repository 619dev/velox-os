"""Compare the OTA XBL Kernel window with the merged waffle board, offline."""
from pathlib import Path
import struct
import tempfile

from boot_selection import XBL_CONFIG
from builtin.check import digest
from ram.verify import require
from target.placement import bounds


def config_tree(raw):
    require(digest(raw) == XBL_CONFIG, "unreviewed XBL config")
    from controller.tree import Tree
    # The pinned config contains two FDTs. Only the second has the UEFI map.
    offset = 0x141b0
    magic, size = struct.unpack_from(">II", raw, offset)
    require((magic, size) == (0xd00dfeed, 81068), "unexpected XBL tree")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "map.dtb"
        path.write_bytes(raw[offset:offset+size])
        return Tree(path)


def children(tree, path):
    parent = tree.node(path)
    for key in ("#address-cells", "#size-cells"):
        require(tree.cells(parent, key) == [2], "unexpected map cells")
    for node in tree.nodes():
        if tree.path(node).rpartition("/")[0] == path:
            yield node


def interval(start, size):
    require(0 < size and 0 <= start < start + size <= 1 << 64, "invalid memory extent")
    return start, start + size


def board_ranges(tree):
    require(tree.prop(tree.node("/reserved-memory"), "ranges") == b"", "translated reservations")
    fixed = []
    dynamic = placeholders = 0
    for node in children(tree, "/reserved-memory"):
        raw = tree.prop(node, "reg")
        if raw is None:
            require(any(tree.cells(node, "size")), "missing reservation size")
            dynamic += 1
            continue
        require(raw and len(raw) % 16 == 0, "invalid reserved reg")
        for start, size in struct.iter_unpack(">QQ", raw):
            if start == size == 0:
                placeholders += 1
            else:
                fixed.append(interval(start, size))
    require(fixed, "empty reservation map")
    return fixed, dynamic, placeholders


def kernel_window(entries, fixed):
    windows = [span for name, span in entries if name == "Kernel"]
    require(len(windows) == 1, "need one Kernel window")
    start, end = windows[0]
    require(start % (2 << 20) == 0, "misaligned Kernel base")
    for name, (low, high) in entries:
        require(name == "Kernel" or high <= start or low >= end, "XBL region overlaps Kernel")
    for low, high in fixed:
        require(high <= start or low >= end, "board reservation overlaps Kernel")
    return start, end


def audit(raw, board, stock, target, ram, config, dt):
    from controller.tree import lib
    tree = config_tree(raw)
    entries = []
    for node in children(tree, "/soc/memorymap"):
        names = tree.strings(node, "MemLabel")
        reg = tree.prop(node, "reg")
        require(len(names) == 1 and reg and len(reg) == 16, "invalid XBL entry")
        entries.append((names[0], interval(*struct.unpack(">QQ", reg))))
    require(lib.fdt_num_mem_rsv(board.buf) == 0, "unexpected FDT reserve table")
    fixed, dynamic, placeholders = board_ranges(board)
    start, end = kernel_window(entries, fixed)
    report = dict(xbl_config_sha256=XBL_CONFIG, xbl_other_regions=len(entries)-1,
                  board_fixed_ranges=len(fixed), board_dynamic_nodes=dynamic,
                  board_placeholder_ranges=placeholders, kernel_base=hex(start),
                  window_end_exclusive=hex(end), window_bytes=end-start,
                  runtime_parameters_verified=False, dynamic_reservations_verified=False,
                  physical_placement_verified=False, native_boot_verified=False)
    # Conditional on ABL receiving the XBL pair unchanged. Both Images have
    # zero text_offset. Avoid treating the board DT's empty /memory as DRAM.
    for name, memory in (("ota", stock), ("velox", target)):
        layout = bounds(0, end-start, memory, ram, config, dt)
        report[name] = dict(kernel_end_exclusive=hex(start+memory),
                            dtb_start=hex(start+layout["dtb_offset"]),
                            ramdisk_start=hex(start+layout["ramdisk_offset"]),
                            kernel_headroom_bytes=layout["kernel_headroom_bytes"])
    return report
