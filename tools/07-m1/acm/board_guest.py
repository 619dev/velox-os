"""Run inside the offline builder. Only the QEMU UART uses stdin and stdout."""
import gzip
import json
import os
from pathlib import Path
import subprocess
import sys

from boot_identity import properties
from layout import aligned
from builtin.check import digest
from ram.package import archive as overlay
from ram.start import bootconfig, compress
from ram.verify import require
from target import poweroff
from target.cmdline import vendor_args
from target.direct import addresses, boot_tree, STUB, trampoline
from target.fixture import config_for
from target.measured_initrd import fixture
from target.modified_replay import archive
from target.outcomes import run_suffix
from target.placement_replay import expand_tree


def record(name):
    return json.loads(Path(f"/record/{name}.json").read_text())


def launch(mode, token, profile):
    require(profile in ("uart", "suppliers"), "bad profile")
    flags = []
    if profile == "suppliers":
        from target.phy import MODULES, PROVIDERS, SUPPLIERS, CONTROLLER
        from target.stages import plan, header
        early = plan(MODULES, PROVIDERS, SUPPLIERS, CONTROLLER)
        require(list(early) == record("phy")["early_order"], "changed supplier set")
        Path("stages.h").write_text(header(early, CONTROLLER, record("crdroid-bindings"),
                                          record("usb-resources"), record("crdroid-pins")))
        flags = ["-DVELOX_BOARD_SUPPLIER_TEST", "-I/tmp"]
    elif mode == "wrong-model":
        raise ValueError("supplier control only")
    require(mode in ("board", "wrong-slot", "storage", "wrong-model") and run_suffix(token), "bad case")
    vendor = Path("/vendor_boot.img").read_bytes()
    require(digest(vendor) == record("receipt")["partitions"]["vendor_boot"]["sha256"]
            and digest(Path("/Image").read_bytes()) == record("target")["kernel_sha256"], "wrong images")
    subprocess.run(["gcc", *flags, "-DVELOX_WAFFLE_PROBE", "-DVELOX_LIVE_UART_TEST", "-std=c11",
                    "-Wall", "-Wextra", "-Werror", "-Os", "-static", "-s", "-Wl,--build-id=none",
                    "/project/platform/oneplus12/ram/start.c", "-o", "probe"], check=True)
    extra = compress(gzip.decompress(overlay(Path("probe").read_bytes(), overlay=True)))
    config = config_for("wrong-slot" if mode == "wrong-slot" else "board", bootconfig(vendor), record("boot-path"))
    size = int.from_bytes(vendor[24:28], "little")
    generic = compress(archive(record("modified-init")["init_bytes"]))
    capacity = aligned(record("modified-init")["header"]["ramdisk_bytes"])
    require(len(extra) + len(generic) <= capacity, "overlay too large")
    padded = (extra + generic).ljust(capacity, b"\0")
    window, ramdisk, _ = fixture(record("window"), record("initrd-range"),
                                 vendor[4096:4096+size] + padded, config)
    Path("test.initrd").write_bytes(ramdisk)
    kernel, dtb, ram, end = addresses(window)
    args = vendor_args(vendor) + f" VELOX_RUN={token} loglevel=7 init=/init ro panic=0 console=ttyAMA0"
    tree = expand_tree(boot_tree(args, ram, end, properties()), record("boot-placement")["fdt_bytes"])
    require(dtb + len(tree) <= ram, "overlapping tree")
    if mode == "wrong-model":
        require(tree.count(b"linux,dummy-virt\0") == 1, "missing virtual model")
        tree = tree.replace(b"linux,dummy-virt\0", b"linux,other-virt\0")
    Path("board.dtb").write_bytes(tree)
    Path("entry.bin").write_bytes(trampoline(kernel, dtb))
    cmd = poweroff.command() + ["-serial", "stdio"]
    if mode == "storage":
        cmd += ["-blockdev", "driver=null-co,node-name=sentinel,size=16777216,read-only=on",
                "-device", "nvme,drive=sentinel,serial=velox-test"]
    for name, addr in (("/Image", kernel), ("board.dtb", dtb), ("test.initrd", ram), ("entry.bin", STUB)):
        cpu = ",cpu-num=0" if addr == STUB else ""
        cmd += ["-device", f"loader,file={name},addr={addr:#x},force-raw=on{cpu}"]
    os.execvp(cmd[0], cmd)


if __name__ == "__main__":
    launch(*sys.argv[1:])
