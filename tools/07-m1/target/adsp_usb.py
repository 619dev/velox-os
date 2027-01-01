# SPDX-License-Identifier: AGPL-3.0-only
"""Merge ADSP and USB stages on diskless virt, never on a handset."""
import json
from pathlib import Path
import subprocess

from builtin.check import digest
from device import require
from ram.package import archive
from target import adsp_preflight as pre, poweroff, usb_entry
from target.adsp_route import EXTRA
from target.fixture import merged_board
from target.interfaces import compare, inventory, kernel_exports
from target.phy import MODULES, PROVIDERS, SUPPLIERS, CONTROLLER
from target.stages import measured_plan, plan
from target.usb_entry import record


def schedule(first, early):
    base = tuple(early)+EXTRA
    require(len(first) == 34 and len(set(first)) == 34 and set(first) <= set(base)
            and list(first) == record("adsp-preflight")["order"], "unexpected first stage")
    shared = tuple(k for k in CONTROLLER if k in base)
    require(shared == CONTROLLER[:2] == ("buildvariant", "oplus_bsp_boot_projectinfo")
            and CONTROLLER[9:] == ("oplus_chg_v2", "wcd_usbss_i2c", "dwc3-msm"),
            "changed controller stages")
    transport = tuple(k for k in base if k not in first)
    names = tuple(first)+transport+CONTROLLER[2:]
    require(len(transport) == 47 and len(names) == len(set(k.replace("-", "_") for k in names)) == 91
            and names[80] == "adsp_loader_dlkm" and "qcom_q6v5_pas" in transport, "duplicate or missing driver")
    return names


def verify(log, names, mode):
    poweroff.check_start(log)
    require(all(log.count(k) == 1 for k in ("Machine model: linux,dummy-virt", " as init process",
            "Load bootconfig: 232 bytes")) and not any(k in log for k in ("Kernel panic", "Oops:", "BUG:",
            "WARNING:", "Unknown symbol", "disagrees about version", "CFI failure", "module verification failed")),
            "invalid guest startup")
    count, result = {"guard": (34, "suppliers missing"), "channel": (81, "channel missing"),
                     "register": (91, "registered unbound")}[mode]
    events = [s for s in log.splitlines() if s.startswith(("PHY ", "VXUSB "))]
    require(events == ["PHY /lib/modules/"+x+".ko errno=0" for x in names[:count]]+["VXUSB "+result]
            and log.index("Run /velox-init") < log.index(events[0]) < log.index(events[-1]) <
            log.index("reboot: Power down") and ("find 60 oplus chg module" in log) == (count == 91),
            "wrong registration boundary")
    return dict(loaded=count, outcome=result, feedback_null="feedback: cmd pointer is null" in log,
                btf_mismatch="BTF mismatch" in log,
                bpf_type_warnings=log.count("BPF: Type tags don't precede modifiers"))


def manifest(names, *, observer=False):
    paths = ["/lib/modules/"+k+".ko" for k in names[:81]]
    if observer:
        from target.loader_lab import modules
        require(paths == modules(), "inconsistent diagnostic transport sequence")
        paths = modules(True)
    return (pre.header(names[:34])+"static const char *const transport_files[] = {"+
            ", ".join(map(json.dumps, paths[34:]))+"};\n")


def run():
    profile = record("strict-target")
    ram = Path("/target/normal.initrd").read_bytes()
    require(digest(ram) == profile["external_initrd_sha256"] and
            digest(Path("/target/Image").read_bytes()) == profile["kernel_sha256"], "wrong strict build")
    modules, _ = inventory(Path("/vendor_boot.img").read_bytes())
    core = kernel_exports(Path("/target/vmlinux.symvers").read_text())
    pre.validate_tree(merged_board(record("boot-path")))
    early = measured_plan(plan(MODULES, PROVIDERS, SUPPLIERS, CONTROLLER), record("usb-suppliers"))
    first, _ = pre.sequence(core, modules, early)
    names = schedule(first, early)
    loaded = set()
    for name in names:
        loaded.add(name.replace("-", "_"))
        refs = compare(core, modules, loaded)
        require(not refs["errors"], "unresolved dependencies at "+name)
    usb_entry.generate(Path("."))
    Path("combined.h").write_text(manifest(names))
    subprocess.run(["gcc", "-I/board", "-I/proof", "-Os", "-static", "-s", "-Wall", "-Wextra", "-Werror",
                    str(Path(__file__).with_suffix(".c")), "-o", "probe"], check=True)
    Path("test.initrd").write_bytes(archive(Path("probe").read_bytes(), overlay=True)+ram)
    cases = {}
    for mode in ("guard", "channel", "register"):
        path = Path(mode+".log")
        result = poweroff.observe(poweroff.command()+["-kernel", "/target/Image", "-initrd", "test.initrd",
            "-append", "console=ttyAMA0 ro panic=1 CASE="+mode, "-serial", "file:"+str(path)])
        cases[mode] = dict(result, **verify(path.read_text(errors="replace"), names, mode))
    report = dict(order=names, references=refs["matching_references"], cases=cases,
                  virtual_hardware=True, physical_binding_verified=False, adsp_started=False,
                  usb_verified=False, native_boot_verified=False)
    Path("report.json").write_text(json.dumps(report, indent=2)+"\n")


if __name__ == "__main__":
    run()
