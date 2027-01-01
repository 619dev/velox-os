# SPDX-License-Identifier: AGPL-3.0-only
"""Replay selected live PJD110 inputs on diskless virt with the original B kernel."""
import hashlib
import struct
from pathlib import Path

from boot_identity import LIVE_COMPAT, LIVE_IDS, properties
from early_args import EXPECTED
from layout import aligned
from ram.start import bootconfig
from ram.verify import require
from ram.warm import reserve
from target import direct, poweroff, quiet
from target.fixture import config_for
from target.image_v4 import arm64
from target.init_boot import padded_ramdisk
from target.placement import DT_GAP, PAGE
from target.placement_replay import expand_tree


def layout(window, chosen, modified, footprint, combined, config):
    base = int(window["kernel_base"], 16)
    limit = int(window["window_end_exclusive"], 16)
    require(base + footprint == int(window["ota"]["kernel_end_exclusive"], 16)
            and 0x70240000 <= base < limit <= 0xc0000000, "wrong stock kernel span")
    tail = modified["remaining_bytes_after_vendor_and_generic"]
    old = int(window["ota"]["ramdisk_start"], 16) + chosen["start_delta_bytes"]
    require(old + chosen["initrd_bytes"] + chosen["end_margin_bytes"] == limit
            and old % PAGE == 0 and chosen["slot"] == "b", "unexpected measured range")
    vendor = chosen["initrd_bytes"] - aligned(modified["header"]["ramdisk_bytes"]) - tail
    require(0 < vendor < combined and (combined-vendor) % PAGE == 0 and
            0 < config <= tail and aligned(vendor)+PAGE-vendor-tail == chosen["end_margin_bytes"],
            "inconsistent bootconfig allowance")
    ram = limit-aligned(combined)-PAGE
    dtb = ram-DT_GAP
    require(base+footprint <= dtb and ram+combined+tail <= limit, "overlapping boot components")
    return dict(kernel=base, dtb=dtb, ram=ram, end=ram+combined+tail, zero_fill=tail-config,
                kernel_gap=dtb-base-footprint, end_margin=limit-ram-combined-tail)


def command(vendor, early):
    require(early["properties"] == EXPECTED and early["init"] == "/init" and
            early["rdinit_present"] is False and early["console"] == "ttynull" and
            early["loglevel"] == 6 and early["bootconfig_flags"] == 2 and
            early["panic"]["cmdline_seconds"] is None, "unknown boot arguments")
    args = vendor[28:2076].split(b"\0", 1)[0].decode("ascii")
    require(args == "sysctl.kernel.firmware_config.force_sysfs_fallback=1 bootconfig", "vendor arguments")
    return args+" init=/init loglevel=6"


def full_config(config, observed):
    # Synthetic unknown fields only. The kernel renders key=value as key = "value".
    raw = config[:-20]
    require(config[-20:] == struct.pack("<II", len(raw), sum(raw))+b"#BOOTCONFIG\n"
            and len(raw) == 331 and len(raw.splitlines()) == 11, "unexpected base config")
    fields = []
    for i in range(28):
        key = b"veloxlab.field%02d=" % i
        size = 36 if i < 10 else 35
        fields.append(key + b"x"*(size-len(key)-1) + b"\n")
    # Keep the selected overlay and slot at the end of the larger configuration.
    at = raw.index(b"androidboot.dtb_idx=")
    raw = raw[:at]+b"".join(fields)+raw[at:]
    lines = raw.splitlines()
    require(len(lines) == observed["lines"] and len(raw)+4*len(lines) == observed["rendered_bytes"]
            and max(map(len, lines))+4 == observed["longest_line_bytes"], "different bootconfig shape")
    raw += b"#lab\n"
    return raw + struct.pack("<II", len(raw), sum(raw)) + b"#BOOTCONFIG\n"


def replay(record, merged, board, kernel, boot, vendor, image, fragment, ram):
    observed = record("boot-identity")
    require(observed["live_pair_matches"] and observed["compatible"] == list(LIVE_COMPAT)
            and observed["msm_cells"] == list(LIVE_IDS) and
            observed["fields"] == dict.fromkeys(EXPECTED, "match"), "unknown live identity")
    placement = record("boot-placement")
    args = command(vendor, record("early-args"))
    poweroff.prepare(merged)
    Path("Image").write_bytes(kernel)
    runs = {}
    for mode in ("board", "storage", "wrong-slot"):
        config = config_for("board" if mode == "storage" else mode, bootconfig(vendor), board)
        config = full_config(config, observed)
        combined, _ = padded_ramdisk(boot, image, fragment+ram, config)
        pos = layout(record("window"), placement["chosen"], record("modified-init"),
                     arm64(kernel), len(combined), len(config))
        require(pos["zero_fill"] == 0 and pos["end"]-pos["ram"] == len(combined)+len(config),
                "initrd length")
        Path("test.initrd").write_bytes(combined+config)
        tree = direct.boot_tree(args, pos["ram"], pos["end"], properties())
        raw = expand_tree(reserve(tree), placement["fdt_bytes"])
        require(pos["dtb"]+len(raw) <= pos["ram"], "tree overlaps ramdisk")
        Path("direct.dtb").write_bytes(raw)
        Path("entry.bin").write_bytes(direct.trampoline(pos["kernel"], pos["dtb"]))
        load = direct.loaders(pos["kernel"], pos["dtb"], pos["ram"], storage=mode == "storage")
        console, shutdown = quiet.capture_console(load, smc=True)
        result = quiet.evidence(console, mode)
        require(result["marker_count"] == int(mode == "board"), "unexpected readiness")
        runs[mode] = dict(result, poweroff=shutdown)
    return dict(image_sha256=hashlib.sha256(image).hexdigest(), selected_args=args.split()[-2:],
                serial=False, live_identity_projected=True, tree_bytes=len(raw),
                initrd_bytes=pos["end"]-pos["ram"], synthetic_fill_bytes=pos["zero_fill"],
                kernel_gap_bytes=pos["kernel_gap"], end_margin_bytes=pos["end_margin"],
                synthetic_fields=28, config_bytes=len(config), cases=runs, virtual_hardware=True, physical_placement_verified=False,
                device_boot_verified=False)
