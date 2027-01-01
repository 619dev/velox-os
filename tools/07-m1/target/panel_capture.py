# SPDX-License-Identifier: AGPL-3.0-only
"""Replay the exact locally captured Fastboot request. No device transport here."""
import json
from pathlib import Path
import sys

from builtin.check import digest
from device import require
from target.cmdline import vendor_args
from target.image_v4 import PAGE, trial_args
from target.panel_candidate import key_check, profile, replay_check
from target.panel_lab import options, sample, synthetic_primary
from target.panel_split import replay
from target.panel_witness import rehearse
from target.usb_entry import record


def unpack(token, captured, report, prefix):
    transport = report["transport"]
    require(len(captured) == transport["payload_bytes"] and len(captured) >= PAGE,
            "different capture length")
    plain = captured[:44] + bytes(1536) + captured[1580:]
    require(digest(plain) == transport["untagged_sha256"], "different panel binary")
    command = trial_args(captured, plain, token, prefix, panel_id=token)
    image = captured[PAGE:PAGE+report["kernel_bytes"]]
    require(digest(image) == report["kernel_sha256"], "different panel kernel")
    return token, image, command


def run():
    require(sys.argv[1:] in ([], ["--synthetic"], ["--rebind"], ["--rebind-memory"], ["--local-init-boot"], ["--retained-local"]), "unknown replay mode")
    retained = sys.argv[1:] == ["--retained-local"]
    private = retained or sys.argv[1:] == ["--local-init-boot"]
    memory = private or sys.argv[1:] == ["--rebind-memory"]
    rebind = memory or sys.argv[1:] == ["--rebind"]
    base, _ = profile(True, rebind, retained)
    report = record(base+"-candidate")
    key_check(report)
    replay_check(report, record("panel-board"))
    require(digest(Path("/strict/derived.config").read_bytes()) == record("strict-target")["config_sha256"],
            "different kernel configuration")
    token = sys.stdin.buffer.read(32).decode("ascii")
    captured = sys.stdin.buffer.read(report["transport"]["payload_bytes"]+(0 if private else 1))
    vendor = Path("/vendor_boot.img").read_bytes()
    request = unpack(token, captured, report, vendor_args(vendor))
    block = None
    if private:
        from target.generic_lab import receive
        block = receive(sys.stdin.buffer, request[1], Path("/strict/derived.config").read_text(),
                        record("boot-overlay")["generic_compressed_bytes"])
    primary, secondary = sample(record("panel-modes"), board=True)
    selectors = options(synthetic_primary(primary), secondary)
    position = record("panel-position") if sys.argv[1:] != ["--synthetic"] else None
    result, _ = replay(None, selectors, vendor, board=True, capture=request, position=position, memory=memory, generic=block)
    if not private:
        result["visual_rehearsal"] = rehearse(token, request[2])
        result["synthetic_rebind"] = rehearse(token, request[2], rebind=True)
    result["crdroid_position_used"] = position is not None
    require(result["transport"] == report["transport"] and result["external_bytes"] == report["external_bytes"],
            "different candidate transport or initrd")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    run()
