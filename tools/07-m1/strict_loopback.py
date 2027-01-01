# SPDX-License-Identifier: AGPL-3.0-only
"""Offline private backup checks and SDK loopback for a module-free diagnostic."""
import argparse
import json
from pathlib import Path
import secrets
import subprocess
import tempfile

import boot_backup
import boot_overlay
from builtin.check import digest
from device import require
from fastboot_loopback import capture, simulate, CLIENT
from rehearse import record
from target import download
from target.entry_payload import pack
from target.strict_capture import request, unpack


def prepare(target, images):
    report = record("strict-target")
    require(boot_backup.rehearse(images) == record("boot-backup") and
            boot_overlay.check(images) == record("boot-overlay"), "unexpected backup or overlay")
    for name, field in (("velox-init", "init_sha256"), ("derived.config", "config_sha256")):
        require(digest((target/name).read_bytes()) == report[field], "different build")
    plain, info = pack((images/"boot.img").read_bytes(), (target/"Image").read_bytes(),
                       report, record("fastboot"), record("receipt")["partitions"]["boot"])
    require(info["untagged_sha256"] == record("strict-v4")["payload_sha256"], "different v4 image")
    return plain


def run(target, images, abl, *, warm=False):
    version = subprocess.check_output([CLIENT, "--version"], text=True, timeout=5).splitlines()[0]
    require(version == record("fastboot-loopback")["client"], "different Fastboot client")
    plain = prepare(target, images)
    token = secrets.token_hex(16)
    tagged = request(plain, token, warm=warm)
    line = tagged[44:1580].split(b"\0", 1)[0].decode("ascii")
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder)/"plain.img"
        path.write_bytes(plain)
        captured, code = capture(path, len(plain), line, "accepted")
    require(code == 0 and captured == tagged, "SDK changed the strict request")
    unpack(token, captured, record("strict-target"), record("strict-v4"), warm=warm)
    checked = download.check(abl.read_bytes(), captured, record("fastboot"))
    result = simulate(token, captured, target, images, strict=True, warm=warm)
    return dict(client=version, payload_bytes=len(captured), virtual_boot=result,
                slot_metadata_update_possible=checked["slot_metadata_update_possible"],
                device_restore_verified=False, persistent_write_ruled_out=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("target", "images", "abl"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--warm", action="store_true", help="capture a reboot=w request on localhost only")
    args = parser.parse_args()
    print(json.dumps(run(args.target, args.images, args.abl, warm=args.warm), indent=2, sort_keys=True))
