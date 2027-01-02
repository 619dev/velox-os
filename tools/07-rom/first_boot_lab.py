# SPDX-License-Identifier: AGPL-3.0-only
"""Isolated B-slot Recovery control and candidate, with optional disposable media."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from device import require
from ram.start import bootconfig
from target import recovery_service as service
from target.fixture import identity_tree, config_for, COMMAND
from target.generic_direct import full_config
from target.handoff import word
from target.init_boot import padded_ramdisk
from target.usb_entry import record


def simulate():
    def source(name):
        data = Path("/" + name + ".img").read_bytes()
        require(hashlib.sha256(data).hexdigest() == record("receipt")["partitions"][name]["sha256"],
                "unexpected reference input")
        return data

    boot, vendor = source("boot"), source("vendor_boot")
    generic = source("init_boot")
    board = record("boot-path")
    identity_tree(board)
    service.model()
    Path("kernel").write_bytes(boot[4096:4096+word(boot, 8)])
    base = config_for("board", bootconfig(vendor), board)
    cfg = full_config(base, record("boot-identity"))
    require(b"androidboot.slot_suffix=_b\n" in cfg, "B slot required")
    args = vendor[28:2076].split(b"\0", 1)[0].decode("ascii")
    original = subprocess.check_output(["lz4", "-dc"], input=vendor[4096:4096+word(vendor, 24)])
    adjusted = service.adjusted(original)
    reports = {}
    dedicated = Path("/candidate.img").read_bytes()
    cases = {"reference": source("recovery"), "dedicated": dedicated}
    local = sys.argv[1:] == ["--local-storage-package"]
    compact = sys.argv[1:] == ["--compact-storage-package"]
    storage = compact or local or sys.argv[1:] == ["--storage-package"]
    usb = (storage and not local) or sys.argv[1:] == ["--usb-package"]
    menu = usb or sys.argv[1:] == ["--menu"]
    stock = sys.argv[1:] == ["--stock-package"]
    package = storage or usb or stock or sys.argv[1:] == ["--package"]
    display = package or menu or sys.argv[1:] == ["--display"]
    simulate_bcb = display or sys.argv[1:] == ["--bcb"]
    if simulate_bcb:
        import bcb_lab
        subprocess.run(["gcc", "-static", "-Wall", "-Wextra", "-Werror", "-Os", "-s",
                        *(["-DVX_STORAGE"] if storage else []),
                        *(["-DVX_USB_PACKAGE"] if usb else []),
                        *(["-DVX_PACKAGE"] if package else []),
                        "/recipe/bcb_observer.c", "-o", "observer"], check=True)
        cases = dict.fromkeys(bcb_lab.MODES, dedicated)
    if display:
        subprocess.run(["bash", "/recipe/virtual-display", sys.argv[1]], check=True)
        if storage:
            cases = {"local_storage" if local else "storage": dedicated}
        elif usb:
            # Reuse the same read-only ZIP volume in two fresh guests.
            cases = {"usb_package": dedicated, "stock_usb_package": source("recovery")}
        else:
            cases = {"once": source("recovery") if stock else dedicated}
    if package:
        import package_lab
        if storage:
            import storage_lab
            subprocess.run(["bash","/recipe/portrait-vkms"],check=True,stdout=sys.stderr)
            if compact:
                import compact_recovery
                compact_recovery.prepare()
            else:
                storage_lab.create()
        else:
            package_lab.media()
    if menu:
        adjusted = bcb_lab.virtual_usb(adjusted)
        import struct
        body = cfg[:-20]
        require(body.count(b"a600000.dwc3") == 1, "controller")
        body = body.replace(b"a600000.dwc3", b"dummy_udc.0")
        cfg = body + struct.pack("<II", len(body), sum(body)) + b"#BOOTCONFIG\n"
    virtual = subprocess.check_output(["lz4", "-l", "-c"], input=adjusted)
    for name, recovery in cases.items():
        prefix = recovery[4096:4096+word(recovery, 12)]
        if simulate_bcb:
            raw = subprocess.check_output(["lz4", "-dc"], input=prefix)
            if compact:
                raw=compact_recovery.inject(raw)
            test = bcb_lab.fixture(raw, "once" if usb or storage else name, Path("observer").read_bytes(),
                                   Path("vkms.ko").read_bytes() if display else None,
                                   Path("dummy.ko").read_bytes() if menu else None, package=package, storage=storage)
            prefix = subprocess.check_output(["lz4", "-l", "-c"], input=test)
        combined = virtual + prefix + generic[4096:4096+word(generic, 12)]
        data, _ = padded_ramdisk(boot, generic, combined, cfg)
        Path("ram").write_bytes(data+cfg)
        log = Path(name + ".log")
        cmd = COMMAND + ["-kernel", "kernel", "-initrd", "ram", "-append",
                         args+" console=ttyAMA0 ro panic=1 printk.devkmsg=on loglevel=8",
                         "-dtb", "providers.dtb", "-serial", "file:"+str(log)]
        if package:
            case = name if usb or storage else ("stock_package" if stock else "local_package")
            reports[case] = package_lab.run(cmd, log, original, case.startswith("stock_"), usb, storage,compact=compact)
            continue
        if simulate_bcb:
            reports[name] = bcb_lab.run_case(cmd, log, original, name, display, menu)
            continue
        try:
            service.observe(cmd, log, service=True)
            text = log.read_text(errors="replace")
            service.check_modules(original, text)
            reports[name] = service.classify(text, "service", False)
        except ValueError:
            text = log.read_text(errors="replace") if log.exists() else ""
            reports[name] = dict(recovery_process=False, stages={
                key: marker in text for key, marker in (
                    ("kernel_init", "Run /init as init process"), ("first", service.FIRST),
                    ("second", "init second stage started!"), ("panic", "Kernel panic"),
                    ("reboot", "reboot: Restarting"), ("misc", service.MISC))})
    omitted = ["gunyah_qcom.ko"]
    if menu:
        omitted.extend(sorted(bcb_lab.USB_OMITTED))
    print(json.dumps(dict(slot="b", generic="12.11 original", cases=reports, virtual_only=True, omitted=omitted,
                          device_boot_verified=False, sideload_verified=False), indent=2))
    if simulate_bcb:
        return
    require(reports["reference"] == reports["dedicated"] and reports["dedicated"]["recovery_process"],
            "B-slot service comparison failed")


if __name__ == "__main__":
    simulate()
