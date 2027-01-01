# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the embedded PID 1 without a test overlay or USB emulation."""
import json
from pathlib import Path
import secrets

from boot_identity import properties
from builtin.check import digest
from layout import aligned
from ram.start import bootconfig, compress
from ram.verify import require
from target import poweroff
from target.cmdline import vendor_args
from target.direct import addresses, boot_tree, STUB, trampoline
from target.fixture import merged_board, config_for
from target.measured_initrd import fixture
from target.modified_replay import archive
from target.placement_replay import expand_tree
from target.usb_entry import record


def evidence(log, token, expected, modules):
    poweroff.check_start(log)
    loads = [f"PHY /lib/modules/{m}.ko errno=0" for m in modules]
    status = "root-ro worker-ready" if expected == "board checks complete" else expected
    markers = [f"VELOX07 waffle pid1 {status} run={token}", f"VELOX07 {expected}"]
    events = [line[line.index("VELOX07 "):] if "VELOX07 " in line else line
              for line in log.splitlines() if "PHY " in line or "VELOX07 " in line]
    require(events == loads + markers and log.index(markers[-1]) < log.index("reboot: Power down"),
            "unexpected USB entry sequence")
    require(not any(x in log for x in ("Kernel panic", "BUG:", "Oops:", "WARNING:", "VXUART ",
                                       "VXUSB ", "dummy_hcd", "oplus_chg_modules_init",
                                       "kernel_fw_update_init")), "fault or unexpected late driver")


def exercise(mode, vendor, ram, expected):
    token = secrets.token_hex(16)
    other = ("1" if token[0] == "0" else "0") + token[1:]
    args = vendor_args(vendor) + f" VELOX_RUN={token} loglevel=7 init=/init ro panic=0 console=ttyAMA0"
    if mode not in ("baseline", "missing-usb"):
        args += " VELOX_USB=" + (other if mode == "wrong-usb" else token)
    if mode != "baseline":
        args += " VELOX_RETURN=" + (other if mode == "wrong-return" else token)
    config = config_for("wrong-slot" if mode == "wrong-slot" else "board",
                        bootconfig(vendor), record("boot-path"))
    window, data, _ = fixture(record("window"), record("initrd-range"), ram, config)
    Path("test.initrd").write_bytes(data)
    kernel, dtb, start, end = addresses(window)
    tree = expand_tree(boot_tree(args, start, end, properties()), record("boot-placement")["fdt_bytes"])
    require(kernel + Path("Image").stat().st_size <= dtb and dtb + len(tree) <= start, "overlap")
    Path("board.dtb").write_bytes(tree)
    Path("entry.bin").write_bytes(trampoline(kernel, dtb))
    log = Path(f"entry-{mode}.log")
    cmd = poweroff.command() + ["-serial", "file:" + str(log)]
    if mode == "storage":
        cmd += ["-blockdev", "driver=null-co,node-name=sentinel,size=16777216,read-only=on",
                "-device", "nvme,drive=sentinel,serial=velox-test"]
    for name, addr in (("Image", kernel), ("board.dtb", dtb), ("test.initrd", start), ("entry.bin", STUB)):
        cpu = ",cpu-num=0" if addr == STUB else ""
        cmd += ["-device", f"loader,file={name},addr={addr:#x},force-raw=on{cpu}"]
    result = poweroff.observe(cmd)
    modules = record("phy")["early_order"] + ["nvmem_qcom-spmi-sdam", "eud"] if mode == "board" else []
    evidence(log.read_text(errors="replace"), token, expected, modules)
    return dict(result, modules=len(modules), outcome=expected)


def run():
    report = json.loads(Path("report.json").read_text())
    vendor = Path("/vendor_boot.img").read_bytes()
    binary = Path("velox-init").read_bytes()
    require(digest(vendor) == record("receipt")["partitions"]["vendor_boot"]["sha256"]
            and digest(Path("Image").read_bytes()) == report["kernel_sha256"]
            and digest(binary) == report["init_sha256"] and b"reject USB suppliers" in binary
            and b"dummy_udc.0" not in binary and b"VXUART" not in binary, "wrong entry inputs")
    poweroff.prepare(merged_board(record("boot-path")))
    size = int.from_bytes(vendor[24:28], "little")
    generic = compress(archive(record("modified-init")["init_bytes"]))
    capacity = aligned(record("modified-init")["header"]["ramdisk_bytes"])
    require(len(generic) <= capacity, "init too large")
    ram = vendor[4096:4096+size] + generic.ljust(capacity, b"\0")
    cases = {"board": "reject USB suppliers", "baseline": "board checks complete",
             "missing-usb": "reject USB request", "wrong-usb": "reject USB request",
             "wrong-return": "reject USB request", "wrong-slot": "reject slot", "storage": "reject storage"}
    proof = {k: report[k] for k in ("kernel_sha256", "kernel_bytes", "init_sha256", "config_sha256")}
    proof.update(native_boot_verified=False, physical_usb_verified=False,
                 cases={k: exercise(k, vendor, ram, v) for k, v in cases.items()})
    Path("usb-entry.json").write_text(json.dumps(proof, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    run()
