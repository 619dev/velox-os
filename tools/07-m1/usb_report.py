"""Compare read-only Android USB observations with the pinned crDroid ramdisk."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess

from device import adb, check, require, usb_shell
from layout import layout
from rehearse import record

USB = {"dwc3_msm", "phy_msm_snps_eusb2", "phy_msm_ssusb_qmp", "repeater_qti_pmic_eusb2"}
CONFIG = ("BLK_DEV_INITRD", "RD_LZ4", "DEVTMPFS", "CONFIGFS_FS", "USB_CONFIGFS",
          "USB_CONFIGFS_ACM", "USB_DWC3_MSM", "USB_F_FS", "SCSI_UFS_QCOM")


def module(name):
    require(re.fullmatch(r"(?:/?lib/modules/)?[a-zA-Z0-9_-]+(?:\.ko)?", name), "bad module name")
    return name.split("/")[-1].removesuffix(".ko").replace("-", "_")


def dependencies(lines, roots):
    graph = {}
    for line in lines:
        item, sep, deps = line.partition(":")
        name = module(item)
        require(sep and name not in graph, "invalid modules.dep")
        graph[name] = {module(dep) for dep in deps.split()}
    seen, active = set(), set()

    def visit(name):
        if name in seen:
            return
        require(name in graph and name not in active, "missing or cyclic dependency " + name)
        active.add(name)
        for dep in graph[name]:
            visit(dep)
        active.remove(name)
        seen.add(name)

    for name in roots:
        visit(name)
    return seen


def kernel_settings(kernel, release):
    require(kernel[56:60] == b"ARM\x64" and b"Linux version " + release.encode() + b" " in kernel,
            "kernel architecture or release mismatch")
    _, marker, body = kernel.partition(b"IKCFG_ST")
    data, end, _ = body.partition(b"IKCFG_ED")
    require(marker and end, "no embedded kernel configuration")
    config = gzip.decompress(data)
    lines = set(config.decode().splitlines())
    flags = {}
    for key in CONFIG:
        values = [v for v in ("y", "m") if f"CONFIG_{key}={v}" in lines]
        if f"# CONFIG_{key} is not set" in lines:
            values.append("n")
        require(len(values) == 1, "ambiguous configuration " + key)
        flags[key] = values[0]
    return hashlib.sha256(config).hexdigest(), flags


def analyze(data, images):
    props = check(data)
    receipt = record("receipt")
    require(receipt["slot"] == props["ro.boot.slot_suffix"] and receipt["build"] == props["ro.build.fingerprint"],
            "wrong build or slot")
    headers = layout(receipt, images)
    with (images / "boot.img").open("rb") as src:
        src.seek(4096)
        digest, flags = kernel_settings(src.read(headers["boot"]["kernel_bytes"]), data["kernel"])
    with (images / "vendor_boot.img").open("rb") as src:
        src.seek(4096)
        raw = subprocess.check_output(["lz4", "-dc"], input=src.read(headers["vendor_boot"]["ramdisk_bytes"]))
    files = subprocess.check_output(["bsdtar", "-tf", "-"], input=raw).decode().splitlines()

    def lines(name):
        path = "lib/modules/" + name
        require(files.count(path) == 1, "missing or repeated " + path)
        return subprocess.check_output(["bsdtar", "-xOf", "-", path], input=raw).decode().splitlines()

    required = dependencies(lines("modules.dep"), USB)
    available = {module(f) for f in files if f.startswith("lib/modules/") and f.endswith(".ko")}
    require(required <= available, "vendor modules missing")
    normal = {module(n) for n in lines("modules.load")}
    recovery = {module(n) for n in lines("modules.load.recovery")}
    return dict(kernel=data["kernel"], config_sha256=digest, config=flags, usb_roots=sorted(USB),
                dependency_count_including_roots=len(required), vendor_usb_set=sorted(required),
                missing_from_normal_list=sorted(required - normal),
                missing_from_recovery_list=sorted(required - recovery),
                ufs_in_usb_dependencies=sorted(n for n in required if n.startswith("ufs") or "_ufs" in n),
                recovery_list_includes_ufs="ufs_qcom" in recovery,
                temporary_boot_verified=False, storage_isolation_verified=False)


def observe(data, report, run=adb):
    shell = usb_shell(run)
    for key in ("ro.product.model", "ro.crdroid.device", "ro.boot.slot_suffix", "ro.crdroid.display.version",
                "ro.build.fingerprint", "ro.build.date.utc"):
        require(shell("getprop", key) == data["properties"][key], "live mismatch " + key)
    require(shell("getprop", "sys.boot_completed") == "1" and shell("getprop", "ro.bootmode") == "normal",
            "expected normal Android boot")
    require(shell("uname", "-r") == report["kernel"], "kernel changed")
    digest = shell("zcat /proc/config.gz | sha256sum").split()
    require(digest and digest[0] == report["config_sha256"], "live configuration mismatch")
    loaded = set(shell("ls", "-1", "/sys/module").splitlines())
    require(USB <= loaded, "USB modules not visible")
    return dict(report, live_config_matches=True, boot_mode="normal", boot_completed=True,
                usb_set_not_in_sys_module=sorted(set(report["vendor_usb_set"]) - loaded))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("images", type=Path)
    parser.add_argument("--live", action="store_true")
    args = parser.parse_args()
    inventory = json.loads(args.inventory.read_text())
    result = analyze(inventory, args.images)
    if args.live:
        result = observe(inventory, result)
    print(json.dumps(result, sort_keys=True, indent=2))
