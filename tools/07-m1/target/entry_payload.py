# SPDX-License-Identifier: AGPL-3.0-only
"""Offline v4 transport and RAM checks for the embedded diagnostic entry."""
from builtin.check import digest
from ram.verify import require
from target.image_v4 import PAGE, arm64, decode, encode, original_payload, trial_args, trial_payload


def pack(boot, image, report, fast, stock):
    require(len(boot) == stock["size"] == int(fast["partition-size:boot_b"], 0)
            and digest(boot) == stock["sha256"] and fast["product"] == "pineapple"
            and fast["current-slot"] == "b" and fast["unlocked"] == "yes"
            and fast["is-userspace"] == "no", "unexpected stock partition or fastboot record")
    version, _, _ = original_payload(boot)
    payload = encode(image, version)
    limit = min(len(boot), int(fast["max-download-size"], 0))
    kernel = decode(payload, boot[:PAGE], report["kernel_sha256"], limit)
    require(len(kernel) == report["kernel_bytes"], "wrong diagnostic kernel length")
    return payload, dict(payload_bytes=len(payload), untagged_sha256=digest(payload),
                         runtime_bytes=arm64(kernel), limit_bytes=limit,
                         physical_forwarding_verified=False, bootloader_acceptance_verified=False)


def extract(payload, token, prefix, suffix, usb, request, *, panel=None):
    fields = dict(usb_id=usb, return_id=request, panel_id=panel)
    tagged = trial_payload(payload, token, **fields)
    args = trial_args(tagged, payload, token, prefix, suffix, **fields)
    require(tagged[1579] == 0 and not any(tagged[1580:PAGE]), "invalid header tail")
    size = int.from_bytes(tagged[8:12], "little")
    return tagged[PAGE:PAGE+size], args


def headroom(base, runtime, dtb, tree_bytes, start):
    require(0 < runtime and base + runtime <= dtb and 0 < tree_bytes <= start - dtb,
            "runtime kernel or tree overlaps next region")
    return dict(kernel_headroom_bytes=dtb-base-runtime, dtb_headroom_bytes=start-dtb-tree_bytes)


def check_command(log, builtin, args):
    commands = [line.partition("Kernel command line: ")[2] for line in log.splitlines()
                if "Kernel command line: " in line]
    require(commands == [builtin + " " + args] and "VELOX_" not in builtin
            and [x for x in commands[0].split() if x.startswith(("rdinit=", "init=", "panic="))]
            == ["rdinit=/velox-init", "init=/init", "panic=1"], "guest command mismatch")
