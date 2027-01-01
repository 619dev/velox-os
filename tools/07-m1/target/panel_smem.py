# SPDX-License-Identifier: AGPL-3.0-only
"""Provide one synthetic SMEM item in QEMU RAM. No phone memory or MMIO."""
import ctypes
import struct

from device import require

BASE = 0x71000000  # Leave the RAM console at 0x70000000 undisturbed.
SIZE = 0x200000
LOCK = BASE + SIZE
LOCK_SIZE = 0x20000
PROJECTS = {"project-match": 22825, "project-other": 22824}


def check_route(tree):
    smem = "/reserved-memory/smem_region@81d00000"
    lock = "/soc/hwlock"
    syscon = "/soc/syscon@1f40000"
    for path, compat in ((smem, "qcom,smem"), (lock, "qcom,tcsr-mutex"), (syscon, "syscon")):
        require(tree.status(path) in (["okay"], ["ok"]) and
                tree.strings(tree.node(path), "compatible") == [compat], "changed SMEM platform")
    region, mutex, regs = map(tree.node, (smem, lock, syscon))
    require(tree.cells(region, "reg") == [0, 0x81d00000, 0, SIZE] and
            tree.prop(region, "no-map") == b"" and tree.prop(region, "qcom,rpm-msg-ram") is None,
            "unexpected SMEM reservation")
    require(tree.cells(mutex, "#hwlock-cells") == [1] and len(tree.cells(mutex, "phandle")) == 1 and
            tree.cells(region, "hwlocks") == tree.cells(mutex, "phandle") + [3], "changed SMEM lock")
    require(tree.cells(regs, "reg") == [0x1f40000, LOCK_SIZE] and len(tree.cells(regs, "phandle")) == 1 and
            tree.cells(mutex, "syscon") == tree.cells(regs, "phandle") + [0, 4096], "changed mutex routing")


def heap(project):
    # Linux drivers/soc/qcom/smem.c v11 global heap, legacy header and TOC.
    # Use the 136-byte ProjectInfoOCDT size reported by the pinned module.
    # Only ProjectNo is populated. The optional partition table is absent.
    require(project in PROJECTS.values(), "unknown synthetic project")
    data = bytearray(SIZE)
    offset, length = 0x4000, 136
    struct.pack_into("<I", data, 64 + 7*4, 11 << 16)
    struct.pack_into("<4I", data, 192, 1, offset+length, SIZE-4096-offset-length, 0)
    struct.pack_into("<4I", data, 208 + 135*16, 1, offset, length, 0)
    struct.pack_into("<I", data, offset+4, project)
    return bytes(data)


def attach(raw, kernel):
    from controller.tree import checked, lib
    require(LOCK+LOCK_SIZE < kernel, "SMEM overlaps image")
    buf = ctypes.create_string_buffer(len(raw)+4096)
    checked(lib.fdt_open_into(raw, buf, len(buf)))
    size = ctypes.c_int()
    model = lib.fdt_getprop(buf, 0, b"model", ctypes.byref(size))
    require(model and ctypes.string_at(model, size.value) == b"linux,dummy-virt\0", "not QEMU")

    def prop(node, key, value):
        checked(lib.fdt_setprop(buf, node, key, value, len(value)))

    def child(parent, name):
        return checked(lib.fdt_add_subnode(buf, parent, name.encode()))

    # Dedicated RAM backs both the heap and the local lock register.
    # The dummy syscon implements no remote processors or contention.
    reserved = lib.fdt_path_offset(buf, b"/reserved-memory")
    if reserved == -1:
        reserved = child(0, "reserved-memory")
    checked(reserved)
    for key in (b"#address-cells", b"#size-cells"):
        prop(reserved, key, struct.pack(">I", 2))
    prop(reserved, b"ranges", b"")
    for name, base, size in (("smem_region", BASE, SIZE), ("lock_ram", LOCK, LOCK_SIZE)):
        node = child(reserved, f"{name}@{base:x}")
        prop(node, b"reg", struct.pack(">QQ", base, size))
        prop(node, b"no-map", b"")
        if base == BASE:
            prop(node, b"compatible", b"qcom,smem\0")
            prop(node, b"hwlocks", struct.pack(">II", 0x7f02, 3))
    node = child(0, f"syscon@{LOCK:x}")
    prop(node, b"compatible", b"syscon\0")
    prop(node, b"reg", struct.pack(">QQ", LOCK, LOCK_SIZE))
    prop(node, b"phandle", struct.pack(">I", 0x7f01))
    node = child(0, "hwlock")
    prop(node, b"compatible", b"qcom,tcsr-mutex\0")
    prop(node, b"phandle", struct.pack(">I", 0x7f02))
    prop(node, b"#hwlock-cells", struct.pack(">I", 1))
    prop(node, b"syscon", struct.pack(">III", 0x7f01, 0, 4096))
    checked(lib.fdt_pack(buf))
    length = struct.unpack_from(">I", buf.raw, 4)[0]
    checked(lib.fdt_check_full(buf, length))
    return buf.raw[:length]
