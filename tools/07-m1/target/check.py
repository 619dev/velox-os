"""Offline target-kernel proof. No bootloader commands or physical disks."""
import gzip
import json
from pathlib import Path
import subprocess

from builtin.check import digest, verify_archive
from builtin.config import settings
from ram.start import bootconfig
from ram.verify import require
from target.fixture import COMMAND, exercise

RELEASE = "6.1.174-velox-target"
STOCK_RAM = "f7abb1b455badc8f8f1750cc103fd36c54e5103293230e3c675441d88af1eb56"


def kernel_inputs(image, config, cpio, executable, compressed):
    require(image[56:60] == b"ARM\x64" and b"Linux version " + RELEASE.encode() + b" " in image,
            "unexpected kernel or architecture")
    raw = image.split(b"IKCFG_ST", 1)[1].split(b"IKCFG_ED", 1)[0]
    require(gzip.decompress(raw) == config, "embedded configuration differs")
    verify_archive(cpio, executable, diagnostic=True)
    require(compressed in image and gzip.decompress(compressed) == cpio, "wrong embedded ramdisk")
    values = settings(config.decode())
    for key in ("MODVERSIONS", "MODULE_SIG", "MODULE_SIG_PROTECT", "CFI_CLANG",
                "PSTORE_RAM", "DEBUG_INFO_BTF_MODULES", "RD_LZ4", "CMDLINE_EXTEND"):
        require(values.get("CONFIG_" + key) == "y", "target feature missing: " + key)
    require(values.get("CONFIG_SCSI_UFS_QCOM") == values.get("CONFIG_USB_DWC3_MSM") == "m",
            "early drivers no longer modular")
    require("CONFIG_INITRAMFS_FORCE" not in values and "CONFIG_MODULE_FORCE_LOAD" not in values,
            "unexpected force configuration")


def evidence(log, configured):
    status = "pid1 split bootconfig root-ro tmpfs worker-ready" if configured else "reject split inputs"
    msgs = ["Linux version " + RELEASE + " ", "Machine model: linux,dummy-virt",
            "Load bootconfig: 232 bytes" if configured else "no bootconfig found",
            "rdinit=/velox-init", "Run /velox-init as init process",
            "VELOX07 " + status, "reboot: Power down"]
    require(all(log.count(m) == 1 for m in msgs), "incomplete kernel or entry evidence")
    require(log.count(" as init process") == log.count("rdinit=") == log.count("VELOX07 ") == 1,
            "ambiguous boot markers")
    require(not any(m in log for m in ("Kernel panic", "Oops:", "BUG:", "Decoding failed")),
            "kernel failure")
    require(max(log.index(m) for m in msgs[:4]) < log.index(msgs[4]) <
            log.index(msgs[5]) < log.index(msgs[6]), "boot order")
    return status


def run():
    from target.interfaces import audit
    kernel = Path("Image").read_bytes()
    executable = Path("velox-init").read_bytes()
    config = Path("derived.config").read_bytes()
    kernel_inputs(kernel, config, Path("initramfs_data.cpio").read_bytes(), executable,
                  Path("initramfs_inc_data").read_bytes())
    vendor = Path("/vendor_boot.img").read_bytes()
    init = Path("/init_boot.img").read_bytes()
    partitions = json.loads(Path("/record/receipt.json").read_text())["partitions"]
    require(digest(init) == partitions["init_boot"]["sha256"] and
            digest(vendor) == partitions["vendor_boot"]["sha256"], "OTA inputs changed")
    original = (vendor[4096:4096+int.from_bytes(vendor[24:28], "little")] +
                init[4096:4096+int.from_bytes(init[12:16], "little")])
    stock = original + bootconfig(vendor)
    require(digest(stock) == STOCK_RAM, "different external ramdisk")
    args = vendor[28:2076].split(b"\0", 1)[0].decode("ascii") + " console=ttyAMA0 ro panic=1"
    require("init=" not in args, "entry must come from kernel")
    cases = {}
    for name, payload in (("normal", stock), ("no-config", original)):
        Path(name + ".initrd").write_bytes(payload)
        log = Path(name + ".log")
        subprocess.run(COMMAND + ["-kernel", "Image", "-initrd", name + ".initrd",
                                  "-serial", "file:" + str(log), "-append", args],
                       timeout=90, check=True)
        cases[name] = evidence(log.read_text(errors="replace"), name == "normal")
    board_cases = exercise(vendor, original, args)
    interface = audit(vendor, Path("vmlinux.symvers").read_text())
    Path("interfaces.json").write_text(json.dumps(interface, indent=2, sort_keys=True) + "\n")
    groups = {key: {k: v for k, v in group.items() if k != "errors"}
              for key, group in interface["groups"].items()}
    report = dict(release=RELEASE, kernel_sha256=digest(kernel), kernel_bytes=len(kernel),
                  config_sha256=digest(config), init_sha256=digest(executable),
                  external_initrd_sha256=STOCK_RAM, cases=cases, simulated_board=board_cases, version_checks=groups,
                  driver_load_verified=False, native_boot_verified=False)
    result = json.dumps(report, indent=2, sort_keys=True)
    Path("report.json").write_text(result + "\n")
    print(result)


if __name__ == "__main__":
    run()
