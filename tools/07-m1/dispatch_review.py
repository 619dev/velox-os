# SPDX-License-Identifier: AGPL-3.0-only
"""Compare the reviewed stock, strict and panel Image entry points offline."""
import json
from pathlib import Path
import sys

from boot_selection import application
from builtin.check import digest
from device import require
from rehearse import record
from target import dispatch, late_size
from target.image_v4 import PAGE, original_payload
from target.placement import DT_GAP


def run(abl, stock, strict, panel):
    firmware = abl.read_bytes()
    pe = application(firmware)
    dispatch.review(pe)
    late_size.review(pe)
    boot = stock.read_bytes()
    require(digest(boot) == record("receipt")["partitions"]["boot"]["sha256"], "wrong stock")
    original_payload(boot)
    length = PAGE + int.from_bytes(boot[8:12], "little")
    images = {"stock": boot[PAGE:length], "strict": strict.read_bytes()}
    report = record("panel-rebind-candidate")
    payload = panel.read_bytes()
    require(digest(payload) == report["transport"]["untagged_sha256"], "wrong panel payload")
    images["panel"] = payload[PAGE:PAGE+report["kernel_bytes"]]
    for name, expected in (("strict", record("strict-target")), ("panel", report)):
        require(digest(images[name]) == expected["kernel_sha256"], "wrong kernel")
    window = record("window")
    kernel = int(window["kernel_base"], 16)
    start = int(window["ota"]["ramdisk_start"], 16) + record("initrd-range")["start_delta_bytes"]
    dtb = start - DT_GAP
    entries = {n: dispatch.entry(data, kernel, dtb) for n, data in images.items()}
    return dict(images=entries, late_size=late_size.compare(firmware, window["window_bytes"], entries),
                checked_words=sum(map(len, dispatch.SITES.values())), kernel_register="x20",
                dtb_register="x0", zeroed=["x1", "x2", "x3"], conditional_on_raw_image_path=True,
                physical_placement_verified=False, native_boot_verified=False, flash_ready=False)


if __name__ == "__main__":
    require(len(sys.argv) == 5, "expected ABL, stock boot, strict Image, untagged panel payload")
    print(json.dumps(run(*map(Path, sys.argv[1:])), indent=2, sort_keys=True))
