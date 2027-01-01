# SPDX-License-Identifier: AGPL-3.0-only
"""Offline guest runner for an SDK loopback capture. No phone or external init."""
import json
from pathlib import Path
import sys

from builtin.check import digest
from ram.verify import require
from target import poweroff
from target.cmdline import vendor_args
from target.entry_check import boot, ramdisk
from target.fixture import merged_board
from target.image_v4 import PAGE, arm64, trial_args, trial_payload
from target.usb_entry import record


def receive(stream, report):
    token = stream.read(32).decode("ascii")
    size = report["transport"]["payload_bytes"]
    captured = stream.read(size+1)
    require(len(captured) == size, "short or long boot capture")
    plain = captured[:44] + bytes(1536) + captured[1580:]
    require(digest(plain) == report["transport"]["untagged_sha256"], "unexpected v4 payload")
    require(captured == trial_payload(plain, token, usb_id=token, return_id=token),
            "unexpected diagnostic command line")
    image = captured[PAGE:PAGE+report["kernel_bytes"]]
    require(digest(image) == report["kernel_sha256"] and
            arm64(image) == report["transport"]["runtime_bytes"], "unexpected captured kernel")
    return token, captured, plain, image


def run():
    report = record("usb-entry")
    token, captured, plain, image = receive(sys.stdin.buffer, report)
    vendor = Path("/vendor_boot.img").read_bytes()
    config = Path("/derived.config").read_bytes()
    require(digest(vendor) == record("receipt")["partitions"]["vendor_boot"]["sha256"]
            and digest(config) == report["config_sha256"], "wrong replay inputs")
    builtin, = [json.loads(line.split("=", 1)[1]) for line in config.decode().splitlines()
                if line.startswith("CONFIG_CMDLINE=")]
    poweroff.prepare(merged_board(record("boot-path")))
    results = {}
    for mode, suffix in (("board", "loglevel=7 init=/init ro panic=1 console=ttyAMA0"),
                         ("silent", "loglevel=6 init=/init ro panic=1")):
        args = trial_args(captured, plain, token, vendor_args(vendor), suffix, usb_id=token, return_id=token)
        expected = report["cases"][mode]
        result = boot(mode, vendor, ramdisk(vendor, mode), expected["outcome"], image, args, token,
                      builtin, report["transport"])
        require(result == expected, "different guest outcome")
        results[mode] = result
    print(json.dumps(results))


if __name__ == "__main__":
    run()
