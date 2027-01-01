# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise built-in Recovery against a deliberately non-executable external /init."""
import json
from pathlib import Path
import subprocess
import sys

from device import require
from layout import aligned
from ram.package import archive
from ram.start import bootconfig
from target import recovery_service as service
from target.fixture import identity_tree, config_for, COMMAND
from target.generic_direct import full_config, command
from target.handoff import word
from target.usb_entry import record
from builtin.check import digest


def placed(kernel, args, external, cfg, small):
    from boot_identity import properties
    from target import direct, poweroff
    from target.fixture import merged_board
    from target.image_v4 import arm64
    from target.placement import bounds
    from target.placement_replay import expand_tree

    poweroff.prepare(merged_board(record("boot-path")))
    window = record("window")
    base = int(window["kernel_base"], 16)
    layout = record("recovery-placement")["fallback" if small else "dynamic"]
    tree = record("boot-placement")["fdt_bytes"]
    plan = bounds(layout["kernel_offset"], layout["window_bytes"], arm64(kernel),
                  len(external), len(cfg), tree)
    start, dtb, ram = [base + plan[k] for k in ("kernel_offset", "dtb_offset", "ramdisk_offset")]
    end = ram + len(external) + len(cfg)
    require(direct.STUB+40 < start < dtb < ram < end <= 0xc0000000, "outside virtual RAM")
    Path("Image").write_bytes(kernel)
    Path("test.initrd").write_bytes(external + cfg)
    Path("source.dtb").write_bytes(direct.boot_tree(args, ram, end, properties()))
    service.model("source.dtb")
    Path("direct.dtb").write_bytes(expand_tree(Path("providers.dtb").read_bytes(), tree))
    Path("entry.bin").write_bytes(direct.trampoline(start, dtb))
    return poweroff.command() + direct.loaders(start, dtb, ram, storage=False)


def run():
    virtual = json.loads(Path("/proof/input.json").read_text())["virtual_adjustment"]
    kernel = Path("/proof/Image").read_bytes()
    packed = Path("/proof/recovery.cpio.zst").read_bytes()
    require(kernel.count(packed) == 1, "wrong built-in archive")
    vendor = Path("/vendor_boot.img").read_bytes()
    require(digest(vendor) == record("receipt")["partitions"]["vendor_boot"]["sha256"], "wrong vendor")
    board = record("boot-path")
    identity_tree(board)
    service.model()
    cfg = full_config(config_for("board", bootconfig(vendor), board), record("boot-identity"))
    fragment = vendor[4096:4096+word(vendor, 24)]
    # Model only the external copy length, never use private ramdisk bytes.
    external = archive(b"invalid external entry\n", generic=True)
    size = aligned(record("modified-init")["header"]["ramdisk_bytes"])
    data = fragment + external.ljust(size, b"\0")
    Path("external").write_bytes(data + cfg)
    args = command(vendor, record("early-args")) + " console=ttyAMA0 ro panic=1 printk.devkmsg=on loglevel=8"
    mode = sys.argv[1] if len(sys.argv) == 2 else "guest"
    require(mode in ("guest", "dynamic", "fallback"), "unknown mode")
    if mode == "guest":
        cmd = COMMAND + ["-kernel", "/proof/Image", "-initrd", "external", "-append", args,
                         "-dtb", "providers.dtb"]
    else:
        cmd = placed(kernel, args, data, cfg, mode == "fallback")
    log = Path("/proof", mode+".log")
    cmd += ["-serial", "file:"+str(log)]
    log.unlink(missing_ok=True)
    service.observe(cmd, log, service=virtual)
    text = log.read_text(errors="replace")
    require("Load bootconfig:" in text and "Trying to unpack rootfs image as initramfs" not in text
            and "Unpacking initramfs..." not in text and "Failed to execute /init" not in text,
            "external ramdisk unexpectedly used")
    if virtual:
        service.check_modules(subprocess.check_output(["lz4", "-dc"], input=fragment), text)
    report = service.classify(text, "service" if virtual else "devices", False)
    report.update(virtual_hardware=True, virtual_module_adjustment=virtual, synthetic_external_init=True,
                  external_archive_ignored=True, recovery_menu_verified=False, phone_contacted=False)
    Path("/proof", mode+".json").write_text(json.dumps(report, indent=2)+"\n")
    print(report)


if __name__ == "__main__":
    run()
