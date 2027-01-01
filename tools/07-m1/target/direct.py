"""Enter the extracted Image at the candidate address on virtual hardware only."""
from pathlib import Path
import struct

from ram.verify import require
from ram.warm import reserve
from target.quiet import capture
from target.entry import validate
from target.fixture import verify_board
from target import poweroff

STUB = 0x40200000


def trampoline(kernel, dtb):
    # AArch64: load x0 from PC+24, clear x1..x3, load x4 from PC+16, branch.
    return struct.pack("<6I2Q", 0x580000c0, 0xaa1f03e1, 0xaa1f03e2, 0xaa1f03e3,
                       0x58000084, 0xd61f0080, dtb, kernel)


def boot_tree(args, ram, end, identity=None):
    from controller.tree import Tree, checked, lib
    tree = Tree("smc.dtb")
    if identity is not None:
        compatible, ids = identity
        for key, value in ((b"compatible", compatible), (b"qcom,msm-id", ids)):
            checked(lib.fdt_setprop(tree.buf, 0, key, value, len(value)))
    for name, data in ((b"bootargs", args.encode("ascii")+b"\0"),
                       (b"linux,initrd-start", struct.pack(">Q", ram)),
                       (b"linux,initrd-end", struct.pack(">Q", end))):
        checked(lib.fdt_setprop(tree.buf, tree.node("/chosen"), name, data, len(data)))
    tree.validate()
    size = struct.unpack_from(">I", tree.buf, 4)[0]
    return tree.buf.raw[:size]


def addresses(window):
    layout = window["velox"]
    kernel = int(window["kernel_base"], 16)
    dtb = int(layout["dtb_start"], 16)
    ram = int(layout["ramdisk_start"], 16)
    end = ram + Path("test.initrd").stat().st_size
    limit = int(window["window_end_exclusive"], 16)
    require(STUB + 40 <= kernel < int(layout["kernel_end_exclusive"], 16) <= dtb < ram < end
            <= limit <= 0xc0000000, "outside virtual RAM or overlapping")
    return kernel, dtb, ram, end


def loaders(kernel, dtb, ram, *, storage):
    load = []
    if storage:
        # No backing file or host device. Never attach a physical disk.
        load += ["-blockdev", "driver=null-co,node-name=sentinel,size=16777216,read-only=on",
                 "-device", "nvme,drive=sentinel,serial=velox-test"]
    for name, addr in (("Image", kernel), ("direct.dtb", dtb), ("test.initrd", ram), ("entry.bin", STUB)):
        cpu = ",cpu-num=0" if addr == STUB else ""
        load += ["-device", f"loader,file={name},addr={addr:#x},force-raw=on{cpu}"]
    return load


def run(window, args, mode, *, silent=False, run_id=None, dropped_id=None, log_name=None,
        fdt_bytes=None, identity=None, expect_reset=None, stale_receipt=False):
    require((silent and mode == "split-inputs") or (not silent and mode == "wrong-soc")
            or mode in ("board", "wrong-slot", "missing-init", "root-fault", "strict-stop", "storage"), "unknown direct case")
    reset = mode == "root-fault"
    if reset or mode == "strict-stop":
        # Override only the virtual DT after normal payload/argument checks.
        args += " rdinit=/missing"
    kernel, dtb, ram, end = addresses(window)
    raw = boot_tree(args, ram, end, identity)
    if silent:
        require(kernel >= 0x70240000 and "console=ttyAMA0" not in args and "loglevel=6" in args.split(),
                "invalid silent placement or command line")
        if expect_reset is None:
            raw = reserve(raw)
    if fdt_bytes is not None:
        from target.placement_replay import expand_tree
        raw = expand_tree(raw, fdt_bytes)
    require(dtb + len(raw) <= ram, "virt DT overlaps initrd")
    Path("direct.dtb").write_bytes(raw)
    Path("entry.bin").write_bytes(trampoline(kernel, dtb))
    log = Path(f"direct-{log_name or mode}.log")
    load = loaders(kernel, dtb, ram, storage=mode == "storage")
    if expect_reset is not None:
        from target.return_probe import observe
        return observe(load, args, mode, run_id, None if silent else log, expect_reset)
    if silent:
        return capture(load, mode, run_id=run_id, dropped_id=dropped_id,
                       smc=True, timed="panic=1" in args.split(), stale_receipt=stale_receipt)
    shutdown = poweroff.observe(poweroff.command() + ["-serial", "file:" + str(log)] + load, reset=reset)
    text = log.read_text(errors="replace")
    if mode == "strict-stop":
        from target.quiet import strict_stop
        return strict_stop(text.encode(), shutdown, timed=True)
    if reset:
        from target.quiet import fault_evidence
        return fault_evidence(text.encode(), shutdown, timed=True)
    from target.cmdline import verify_guest
    verify_guest(text.encode(), None)
    poweroff.check_start(text)
    # The kernel removes the 331-byte bootconfig and 20-byte trailer first.
    freed = (end - ram - 351) // 4096 * 4
    require("unable to open an initial console" not in text and
            text.count("Load bootconfig: 331 bytes 26 nodes") == 1 and
            text.count(f"Freeing initrd memory: {freed}K") == 1, "unexpected initrd delivery")
    if mode == "storage":
        require("nvme nvme0: pci function" in text and
                text.index("nvme nvme0: pci function") < text.index("Run /velox-init as init process"),
                "missing early virtual disk probe")
    if mode == "board":
        validate(text, 7)
    else:
        verify_board(mode, text)
    return dict(poweroff=shutdown, el2_protected_kvm=True,
                kernel=hex(kernel), dtb=hex(dtb), initrd=hex(ram), initrd_end=hex(end),
                virtual_hardware=True, worker_ready=(mode == "board"), shutdown=True, native_boot_verified=False)
