# SPDX-License-Identifier: AGPL-3.0-only
"""Check the local B-slot backup in memory. Emit counts only, never files or hashes."""
import json
from pathlib import Path
import stat
import sys

from boot_backup import OTA, capacity, digest, private_file, read_manifest
from device import require
from layout import parse
from modified_init import decode, entries
from rehearse import record
from target.entry_ram import DEVICES, DIRS


def audit(generic, vendor, sample, modules, *, panel=False):
    meta = {}
    files = entries(generic, metadata=meta)
    vendor_meta = {}
    supplied = entries(vendor, metadata=vendor_meta)
    common = files.keys() & supplied.keys()
    require(all(stat.S_ISDIR(files[k][0]) and files[k] == supplied[k]
                and meta[k][:2] == vendor_meta[k][:2] for k in common),
            "incompatible vendor and generic entries")
    require(not any(k.split(b"/")[0] in (b"velox-init", b"run") for k in files.keys() | supplied.keys())
            and not any(k.split(b"/")[0] == b"lib" for k in files), "reserved startup path occupied")
    require(set(DIRS) | set(DEVICES) | {b"init"} <= files.keys(), "missing generic entries")
    require({b"lib", b"lib/modules", b"lib/modules/modules.load"} <= supplied.keys(), "missing vendor entries")
    for name in DIRS:
        require(files[name][:2] == (stat.S_IFDIR | 0o755, 0) and meta[name][:2] == (0, 0),
                "wrong mount directory")
    for name, dev in DEVICES.items():
        require(files[name][:2] == (stat.S_IFCHR | 0o755, 0) and meta[name] == (0, 0, 1, *dev),
                "wrong device node")
    require(files[b"init"][:2] == (stat.S_IFREG | 0o755, sample["init_bytes"])
            and meta[b"init"][:3] == (0, 0, 1), "unexpected init")
    require(all(stat.S_ISDIR(supplied[k][0]) for k in (b"lib", b"lib/modules"))
            and supplied[b"lib/modules/modules.load"][:2] == (stat.S_IFREG | 0o644, 1652),
            "unexpected module layout")
    if panel:
        from target.iris import FILES
        from usb_report import module as normalize
        reserved = {b"panel.ko", b"iris_probe.ko", b"vkms.ko", b"card"}
        reserved.update(b"lib/firmware/" + name.encode("ascii") for name in FILES)
        for path in files.keys() | supplied.keys():
            require(not any(path == root or path.startswith(root+b"/") for root in reserved),
                    "embedded panel path occupied")
        for path in (b"lib", b"lib/firmware"):
            if path in supplied:
                require(supplied[path][:2] == (stat.S_IFDIR | 0o755, 0)
                        and vendor_meta[path][:2] == (0, 0), "unexpected firmware directory")
        order = record("panel-suppliers")["load_order"]
        require(len(set(order)) == len(order) == 65 and order[-1] == "msm_drm", "panel order drift")
        for key in order[:-1]:
            matches = [p for p in supplied if p.startswith(b"lib/modules/") and p.endswith(b".ko")
                       and normalize(p.decode("ascii")) == key]
            require(len(matches) == 1 and stat.S_ISREG(supplied[matches[0]][0])
                    and supplied[matches[0]][1] > 0, "missing or ambiguous panel supplier")
    for module in modules:
        mode, size, _ = supplied.get(b"lib/modules/" + module.encode("ascii") + b".ko", (0, 0, None))
        require(stat.S_ISREG(mode) and size > 0, "missing staged driver")
    return dict(generic_entries=len(files), vendor_entries=len(supplied), shared_directories=len(common),
                generic_unpacked_bytes=len(generic), matched_devices=len(DEVICES),
                staged_modules=len(modules), external_init_executed=False, native_boot_verified=False)


def check(folder, *, panel=False):
    manifest = read_manifest(folder)
    sample = record("modified-init")

    def read(name, expected):
        path = folder / (name + ".img")
        size = private_file(path)
        capacity(name, size)
        entry = manifest["images"][name]
        require(size == entry["size"] and digest(path) == entry["sha256"], "backup changed")
        require((entry["sha256"] == OTA[name]["sha256"]) == (name == "vendor_boot"),
                "expected stock vendor and modified generic image")
        with path.open("rb") as f:
            require(parse(name, f.read(4096), size) == expected, "header changed")
            data = f.read(expected["ramdisk_bytes"])
        require(len(data) == expected["ramdisk_bytes"], "short ramdisk")
        return data

    generic = read("init_boot", sample["header"])
    vendor = read("vendor_boot", record("layout")["vendor_boot"])
    require(int.from_bytes(generic[4:8], "little") == len(generic)-8, "not a single block")
    kind, raw = decode(generic)
    require(kind == sample["compression"] == "legacy-lz4", "unexpected generic format")
    phy = record("phy")
    modules = phy["early_order"] + ["nvmem_qcom-spmi-sdam", "eud"] + phy["controller_modules"]
    require(len(set(modules)) == len(modules) == 77, "changed module plan")
    result = audit(raw, decode(vendor, limit=64 << 20)[1], sample, modules, panel=panel)
    return dict(result, generic_compressed_bytes=len(generic), generic_blocks=1)


if __name__ == "__main__":
    if sys.argv[2:] == ["--panel"]:
        require(check(Path(sys.argv[1]), panel=True) == record("boot-overlay"), "different backup layout")
        print("Panel overlay paths checked")
    else:
        require(len(sys.argv) == 2, "unexpected overlay option")
        print(json.dumps(check(Path(sys.argv[1])), indent=2, sort_keys=True))
