# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the board's RAM reservations on virtual CPUs, never its MMIO."""
from pathlib import Path
import re
import struct
import tempfile

from device import require
from target import poweroff
from target.window import children


def command():
    cmd = poweroff.command()
    cmd[cmd.index("-smp")+1] = "8"
    cmd[cmd.index("-m")+1] = "4096"
    return cmd


def attach(raw, board, *, omit_log):
    from target.pmsg_export import layout
    from controller.tree import Tree, checked, lib
    path = Path("mem-virt.dtb")
    path.write_bytes(raw)
    tree = Tree(path)
    require(tree.strings(0, "model") == ["linux,dummy-virt"], "not QEMU")
    ram = tree.node("/memory@40000000")
    require(tree.cells(ram, "reg") == [0, 0x40000000, 1, 0], "different virtual RAM")
    # Keep the stub and synthetic SMEM below guest DRAM, backed by virt RAM.
    def put(n, k, v):
        checked(lib.fdt_setprop(tree.buf, n, k.encode(), v, len(v)))
    put(ram, "reg", struct.pack(">QQ", 0x80000000, 3 << 30))
    parent = tree.node("/reserved-memory")
    fixed = dynamic = pools = 0
    for source in reversed(list(children(board, "/reserved-memory"))):
        reg = board.prop(source, "reg")
        if reg == bytes(16):
            continue
        name = board.path(source).split("/")[-1]
        if omit_log and name == "botloader_mem@0x81CE4000":
            require(reg == struct.pack(">QQ", 0x81ce4000, 65536), "changed boot log")
            continue
        if reg is not None:
            start, length = struct.unpack(">QQ", reg)
            require(0x80000000 <= start < start+length <= 0x140000000 and
                    (start+length <= 0xa8000000 or start >= 0xb8000000), "bad fixed range")
            fixed += 1
        else:
            require(len(board.prop(source, "size") or b"") == 8, "unknown dynamic reservation")
            dynamic += 1
        node = checked(lib.fdt_add_subnode(tree.buf, parent, name.encode()))
        # No board phandles, device drivers, firmware, or shared memory contents.
        for key in ("reg", "size", "no-map", "reusable", "alloc-ranges", "alignment", "linux,cma-default"):
            value = board.prop(source, key)
            if value is not None:
                put(node, key, value)
        if name == "ramoops_region":
            for key, value in layout(board).items():
                put(node, key, value)
        if board.strings(source, "compatible") == ["shared-dma-pool"]:
            put(node, "compatible", b"shared-dma-pool\0")
            pools += 1
    tree.validate()
    size = struct.unpack_from(">I", tree.buf, 4)[0]
    return tree.buf.raw[:size], dict(fixed=fixed, dynamic=dynamic, pools=pools, omitted_boot_log=omit_log)


def validate(text, geometry):
    omit = geometry["omitted_boot_log"]
    require((geometry["fixed"], geometry["dynamic"], geometry["pools"]) == (39-int(omit), 15, 16),
            "different reservation counts")
    failures = re.findall(r"failed to reserve memory for node '([^']+)'", text)
    require(failures == ([] if omit else ["aop_tme_uefi_merged_region@81c80000"])
            and text.count("OVERLAP DETECTED!") == int(not omit)
            and text.count("OF: reserved mem: 0x") == 56-int(omit)
            and text.count("created CMA memory pool at ") == 16
            and text.count("618496K cma-reserved") == 1
            and text.count("smp: Brought up 1 node, 8 CPUs") == 1, "unexpected reservation or SMP state")
    rows = re.findall(r"OF: reserved mem: (0x[0-9a-f]+)\.\.(0x[0-9a-f]+) "
                      r"\(2304 KiB\) map non-reusable ramoops_region\s*$", text, re.M)
    require(len(rows) == 1, "missing dynamic log")
    start, end = (int(v, 16) for v in rows[0])
    require(1 << 32 <= start < end < 0x140000000 and start % 4096 == 0 and
            end+1-start == 0x240000, "invalid simulated log placement")
    require(text.count(f"ramoops: using 0x240000@{start:#x},") == 1, "driver placement differs")
    return start


def observe(load, geometry, expected):
    from target.generic_lab import unpacked
    from target.quiet import unpack_console, CONSOLE_SIZE
    log = Path("memory.log")
    cmd = command()
    cmd[cmd.index("-machine")+1] += ",memory-backend=ram"
    with tempfile.TemporaryDirectory() as tmp:
        backing = Path(tmp)/"virt.mem"
        shutdown = poweroff.observe(cmd+["-object", f"memory-backend-file,id=ram,size=4G,mem-path={backing},share=on",
                                        "-serial", "file:"+str(log)]+load)
        text = log.read_text(errors="replace")
        poweroff.check_start(text)
        unpacked(text)
        start = validate(text, geometry)
        with backing.open("rb") as f:
            f.seek(start-0x40000000)
            console = unpack_console(f.read(CONSOLE_SIZE)).decode(errors="replace")
    require(text.splitlines().count("VELOX07 "+expected) == 1, "missing serial result")
    return console, dict(shutdown, **geometry, simulated_cpus=8, guest_dram_mib=3072,
                         dynamic_console_above_4g=True, cma_mib=604, protected_kvm=True,
                         virtual_log_end_gap_bytes=0x140000000-start-0x240000,
                         reservation_failures=int(not geometry["omitted_boot_log"]))
