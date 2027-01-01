# SPDX-License-Identifier: AGPL-3.0-only
"""Verify the embedded Recovery v4 candidate using an IPv4 loopback SDK endpoint only."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from images import OUT, digest, record, require, word
from embedded_input import prepare
from fastboot_loopback import CLIENT, capture
from layout import aligned
from target import download
from target.image_v4 import arm64, decode, encode
from target.placement import bounds, fallback


def geometry(footprint, vendor_size, generic_size, config_size, dt_size, spans):
    require(all(type(v) is int and v > 0 for v in (vendor_size, generic_size, config_size, dt_size)),
            "invalid external layout")
    return {name: bounds(offset, limit, footprint, vendor_size + aligned(generic_size),
                         config_size, dt_size) for name, (offset, limit) in spans.items()}


def check_config(kernel):
    config = gzip.decompress(kernel.split(b"IKCFG_ST", 1)[1].split(b"IKCFG_ED", 1)[0])
    lines = config.splitlines()
    require(b"CONFIG_INITRAMFS_FORCE=y" in lines and b"CONFIG_RD_ZSTD=y" in lines and
            b'CONFIG_INITRAMFS_SOURCE="/work/recovery.cpio.zst"' in lines and
            b"rdinit=" not in config, "unexpected built-in configuration")


def audit(base, folder, abl):
    require(folder.parent == OUT and folder.name.startswith("embedded."), "private build required")
    inputs = json.loads((folder/"input.json").read_text())
    require(inputs["virtual_adjustment"] is False, "simulation build cannot be packaged")
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        prepare(base, Path(tmp), False)
        expected = (Path(tmp)/"recovery.cpio.zst").read_bytes()
    kernel = (folder/"Image").read_bytes()
    require(kernel.count(expected) == 1, "different embedded archive")
    check_config(kernel)
    boot = (base/"boot.img").read_bytes()
    vendor = (base/"vendor_boot.img").read_bytes()
    firmware = abl.read_bytes()
    payload = encode(kernel, word(boot, 16))
    fast = record("fastboot")
    checked = download.check(firmware, payload, fast)
    require(decode(payload, boot[:4096], hashlib.sha256(kernel).hexdigest(),
                   checked["recorded_download_limit"]) == kernel, "v4 mismatch")
    profile = record("boot-placement")
    modified = record("modified-init")
    length = modified["header"]["ramdisk_bytes"]
    tail = modified["remaining_bytes_after_vendor_and_generic"]
    require(word(vendor, 24) + aligned(length) + tail == profile["chosen"]["initrd_bytes"],
            "unexpected B-slot footprint")
    window = record("window")
    span = int(window["window_end_exclusive"], 16) - int(window["kernel_base"], 16)
    margins = geometry(arm64(kernel), word(vendor, 24), length, tail, profile["fdt_bytes"],
                       {"dynamic": (0, span), "fallback": fallback(firmware)})
    version = subprocess.check_output([CLIENT, "--version"], text=True).splitlines()[0]
    require(version == record("fastboot-loopback")["client"], "unreviewed SDK")
    outcomes = {}
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        image = Path(tmp)/"boot.img"
        image.write_bytes(payload)
        for event in ("accepted", "download_failed", "boot_failed", "boot_disconnected"):
            data, status = capture(image, len(payload), "", event)
            require(data == payload and status == int(event != "accepted"), "SDK result mismatch")
            outcomes[event] = status
        image.replace(folder/"boot.ENGINEERING-NOT-FOR-INSTALL.img")
    return dict(payload_bytes=len(payload), runtime_bytes=arm64(kernel), sdk_loopback=outcomes,
                kernel_margins={name: plan["kernel_headroom_bytes"] for name, plan in margins.items()},
                external_copy_modeled=True, external_init_required=False, partition_flash_required=False,
                bootloader_writes_possible=True, real_boot_verified=False, installable=False)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("base", "folder", "abl"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    result = audit(args.base, args.folder.resolve(), args.abl)
    (args.folder/"transport.json").write_text(json.dumps(result, indent=2)+"\n")
    print(json.dumps(result, indent=2))
