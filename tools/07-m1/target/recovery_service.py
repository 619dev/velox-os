# SPDX-License-Identifier: AGPL-3.0-only
"""Diagnose Recovery init in diskless virt. Never export the simulated vendor archive."""
import re
import struct
import subprocess
import time
from pathlib import Path

from controller.ramdisk_scope import entries
from device import require
from target.fixture import COMMAND
from target.generic_entry import PAGE
from target.handoff import word
from target.init_boot import padded_ramdisk

MODULES = b"lib/modules/modules.load.recovery"
FIRST = "init: init first stage started!"
ROUTE = "VXRECOVERY stock first stage requested"
MISC = "recovery: failed to stat /dev/block/bootdevice/by-name/misc try 1:"
FAILURES = {"base": ["bhs-irq-controller", "boot_stats"], "devices": ["gunyah_qcom"]}


def model(source="board.dtb"):
    from controller.tree import Tree, lib, checked
    tree = Tree(source)
    require(tree.strings(0, "model") == ["linux,dummy-virt"] and
            tree.cells(tree.node("/memory@40000000"), "reg") == [0, 0x40000000, 0, 0x80000000],
            "wrong virt memory")
    def add(parent, name, props):
        node = checked(lib.fdt_add_subnode(tree.buf, parent, name.encode()))
        for key, value in props.items():
            checked(lib.fdt_setprop(tree.buf, node, key.encode(), value, len(value)))
        return node

    cells = struct.pack(">I", 2)
    reserved = add(0, "reserved-memory", {"#address-cells": cells, "#size-cells": cells, "ranges": b""})
    # Disposable zero-filled pages, not physical registers or a ticking clock.
    for i, compat in enumerate(("qcom,msm-imem-boot_stats", "qcom,mpm2-sleep-counter")):
        base = 0x71000000+i*4096
        add(reserved, f"region@{base:x}", {"reg": struct.pack(">QQ", base, 4096), "no-map": b"",
            "compatible": compat.encode()+b"\0", "clock-frequency": struct.pack(">I", 32768)})
    # Supply an unused SPI for lookup only. No IRQ injection or modem.
    add(0, "smp2p", {"compatible": b"qcom,smp2p\0", "interrupts": struct.pack(">III", 0, 100, 4),
                     "qcom,remote-pid": struct.pack(">I", 1)})
    checked(lib.fdt_pack(tree.buf))
    tree.validate()
    Path("providers.dtb").write_bytes(tree.buf.raw[:int.from_bytes(tree.buf[4:8], "big")])


def adjusted(raw):
    listing = dict(entries(raw))[MODULES]
    key = b"gunyah_qcom.ko\n"
    require(raw.count(listing) == 1 and listing.count(key) == 1 and
            listing.splitlines(keepends=True).count(key) == 1, "unexpected Recovery list")
    changed = listing.replace(key, b" "*(len(key)-1)+b"\n")
    return raw.replace(listing, changed)


def check_modules(original, text):
    files = dict(entries(original))
    names = files[MODULES].decode("ascii").splitlines()
    require(len(names) == len(set(names)) == 374 and
            b"blocklist llcc_perfmon" in files[b"lib/modules/modules.blocklist"].splitlines(),
            "unexpected Recovery module policy")
    expected = set(names) - {"llcc_perfmon.ko", "gunyah_qcom.ko"}
    actual = re.findall(r"init: Loaded kernel module /lib/modules/([\w.-]+\.ko)", text)
    require(len(actual) == text.count("init: Loaded kernel module ") == 372 and
            set(actual) == expected, "different Recovery module set")


def classify(text, mode, routed):
    require(text.count("Run /init as init process") == text.count(FIRST) == 1 and
            text.count(ROUTE) == int(routed) and (not routed or text.index(ROUTE) < text.index(FIRST))
            and not any(s in text for s in ("Kernel panic", "BUG:", "Oops:", "rdinit=", "VXRECOVERY rejected",
                                            "Initramfs unpacking failed", "VELOX07")), "unexpected Recovery boot")
    failures = sorted(re.findall(r"init: Failed to insmod '/lib/modules/([\w-]+)\.ko'.*?No such device", text))
    require(text.count("init: Failed to insmod") == len(failures), "unexpected module error")
    counts = re.findall(r"init: Loaded (\d+) modules from /lib/modules", text)
    require(len(counts) == 1, "missing module summary")
    summary = dict(loaded=int(counts[0]), no_device=failures, recovery_process=False)
    if mode in FAILURES:
        require(failures == FAILURES[mode] and text.count("init: Failed to load kernel modules") == 1
                and text.index("init: Failed to load kernel modules") < text.index("init: InitFatalReboot: signal 6")
                < text.index("reboot: Restarting system with command 'recovery'")
                and "init second stage" not in text, "unexpected first-stage failure")
        return summary
    require(mode == "service" and not failures and summary["loaded"] == 372 and
            not any(s in text for s in ("InitFatalReboot", "reboot: Restarting", "gunyah_qcom.ko",
                                        "Failed to load kernel modules")), "unexpected modeled module result")
    pids = re.findall(r"init: \.\.\. started service 'recovery' has pid ([1-9]\d*)", text)
    require(len(pids) == 1, "ambiguous Recovery launch")
    events = [FIRST, "init: Loaded 372 modules from /lib/modules", "First stage mount skipped (recovery mode)",
              "init: Loading SELinux policy", "init: init second stage started!",
              "init: ... started service 'recovery' has pid "+pids[0], "T"+pids[0]+"] "+MISC]
    require(all(text.count(e) == 1 for e in events) and
            [text.index(e) for e in events] == sorted(text.index(e) for e in events), "wrong Recovery sequence")
    return dict(summary, recovery_process=True, misc_device_missing=True)


def observe(cmd, log, *, service):
    with subprocess.Popen(cmd) as guest:
        try:
            if service:
                deadline = time.monotonic()+180
                while time.monotonic() < deadline and guest.poll() is None:
                    if log.exists() and MISC in log.read_text(errors="replace"):
                        break
                    time.sleep(0.25)
                else:
                    raise ValueError("missing Recovery process activity")
            else:
                require(guest.wait(timeout=90) == 0, "unexpected QEMU exit")
        finally:
            if guest.poll() is None:
                guest.terminate()
                try:
                    guest.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    guest.kill()


def diagnose(boot, fragment, prefix, config, args, stock, routed):
    model()
    original = subprocess.check_output(["lz4", "-dc"], input=fragment)
    virtual = subprocess.check_output(["lz4", "-l", "-c"], input=adjusted(original))
    for mode, image, name in (("base", stock, "base"), ("devices", stock, "devices"),
                              ("service", stock, "stock"), ("service", routed, "routed")):
        vendor = virtual if mode == "service" else fragment
        data, _ = padded_ramdisk(boot, image, vendor+prefix+image[PAGE:PAGE+word(image, 12)], config)
        # Keep the full synthetic initrd and the virtual DT outside the proof directory.
        Path("diag.ram").write_bytes(data+config)
        log = Path("/proof", "diagnostic-"+name+".log")
        tree = "board.dtb" if mode == "base" else "providers.dtb"
        cmd = COMMAND+["-kernel", "kernel", "-initrd", "diag.ram", "-append",
                       args+" printk.devkmsg=on loglevel=8", "-dtb", tree, "-serial", "file:"+str(log)]
        observe(cmd, log, service=mode == "service")
    return review(original, Path("/proof"))


def review(original, folder):
    report = {}
    for name in ("base", "devices", "stock", "routed"):
        mode = name if name in FAILURES else "service"
        text = (folder/("diagnostic-"+name+".log")).read_text(errors="replace")
        if mode == "service":
            check_modules(original, text)
        report[name] = classify(text, mode, name == "routed")
    require(report["stock"] == report["routed"], "different Recovery service results")
    return dict(cases=report, virtual_only=True, service_module_set_verified=True,
                service_list_omits=["gunyah_qcom.ko"],
                recovery_ui_verified=False, physical_restore_verified=False, phone_contacted=False)
