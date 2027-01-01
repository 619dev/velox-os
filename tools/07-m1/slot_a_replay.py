# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise boot_a replacement and rollback on a private sparse disk over localhost."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from boot_backup import private_file, read_manifest, rehearse
from boot_restore_loopback import CLIENT, exercise
from device import require
from gpt_backup import load, replay_unit
from rehearse import record
from restore_geometry import BLOCK, checksum, geometry, read_at, receive
from slot_extents import OLDER, read_manifest as ota_manifest
from target.image_v4 import decode, encode


def outside(disk, span, total):
    start, size = span
    require(disk.seek(0, 2) == total and 0 < start < start+size < total, "model bounds changed")
    return checksum(disk, 0, start), checksum(disk, start+size, total-start-size)


def cycle(disk, span, total, sources, *, target=("boot", "a")):
    require(target in (("boot", "a"), ("init_boot", "b")), "unreviewed test target")
    part, slot = target
    start, size = span
    original = sources[1][1]["sha256"]
    require(checksum(disk, start, size) == original, "wrong initial partition")
    guards = outside(disk, span, total)
    for folder, entry in sources:
        for interrupt in (True, False):
            tail = read_at(disk, start+size-BLOCK, BLOCK)
            calls = []

            def write(name, payload):
                require(not calls and name == part, "unexpected write")
                calls.append(name)
                return receive(disk, span, entry["sha256"], payload, interrupt=interrupt)

            exercise(folder, part, entry, slot=slot, receiver=write, expect_failure=interrupt)
            require(calls == [part] and outside(disk, span, total) == guards, "outside target changed")
            if interrupt:
                require(read_at(disk, start+size-BLOCK, BLOCK) == tail, "unwritten sector changed")
    require(checksum(disk, start, size) == original, "rollback failed")


def run(a, b, gpt, older, kernel, *, slot_a_lab=False):
    version = subprocess.check_output([CLIENT, "--version"], timeout=5, text=True).splitlines()[0]
    require(version == record("fastboot-loopback")["client"], "unexpected SDK")
    snapshots = load(gpt)
    manifest = read_manifest(b)
    require(rehearse(b) == record("boot-backup"), "unexpected B backup")
    b_start, size = geometry(snapshots, manifest)["boot"]
    unit = snapshots[4]
    index, _, length = replay_unit(**unit)["boot_a"]
    first, last = struct.unpack_from("<QQ", unit["chunks"][2], (index-1)*128+32)
    stock = ota_manifest(older, OLDER)["boot"]
    require((last-first+1)*BLOCK == size == length == stock["size"] and
            record("slot-extents")["pairs"]["boot"] == dict(a="11.7", b="12.11", equal=False, bytes=size),
            "unverified A extent")
    total = (unit["last"]+1)*BLOCK
    start = first*BLOCK
    with tempfile.TemporaryFile() as disk, tempfile.TemporaryDirectory() as scratch:
        disk.truncate(total)
        for lba, data in unit["chunks"].items():
            disk.seek(lba*BLOCK)
            require(disk.write(data) == len(data), "short metadata write")
        for folder, pos, source in ((a, start, stock), (b, b_start, manifest["images"]["boot"])):
            path = folder/"boot.img"
            require(private_file(path) == size, "unexpected boot file")
            disk.seek(pos)
            with path.open("rb") as stream:
                while chunk := stream.read(1 << 20):
                    require(disk.write(chunk) == len(chunk), "short model write")
            require(checksum(disk, pos, size) == source["sha256"], "wrong boot source")
        page = read_at(disk, start, BLOCK)
        payload = encode(kernel.read_bytes(), int.from_bytes(page[16:20], "little"))
        profile = "slot-a-lab" if slot_a_lab else "strict-target"
        proof = record(profile)
        if slot_a_lab:
            require(proof["slot"] == "a" and proof["payload_bytes"] == len(payload)
                    and proof["simulated_identity"] == dict(reported_base=2, reported_overlay=5, reported_project=22825)
                    and proof["cases"]["b-index"] == "reject overlay"
                    and proof["cases"]["board"] == "board checks complete"
                    and proof["cases"]["wrong-slot"] == "reject slot", "unverified lab profile")
        decode(payload, page, proof["kernel_sha256"], size)
        # Transport fixture only. No stock AVB footer or deployable output.
        trial = Path(scratch)/"boot.img"
        trial.touch(mode=0o600)
        with trial.open("r+b") as stream:
            stream.write(payload)
            stream.truncate(size)
            candidate = dict(size=size, sha256=checksum(stream, 0, size))
        cycle(disk, (start, size), total, [(trial.parent, candidate), (a, stock)])
    return dict(client=version, profile=profile, target="boot_a", partition_bytes=size, payload_bytes=len(payload),
                interrupted_writes_rejected=2, full_writes_verified=2, original_restored=True,
                model_outside_target_unchanged=True, phone_contacted=False,
                device_restore_verified=False, boot_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--slot-a-lab", action="store_true")
    for key in ("a", "b", "gpt", "older", "kernel"):
        parser.add_argument(key, type=Path)
    print(json.dumps(run(**vars(parser.parse_args())), indent=2))
