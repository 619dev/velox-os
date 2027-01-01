# SPDX-License-Identifier: AGPL-3.0-only
"""Rehearse the unsigned init_boot_b round trip on localhost, without a USB target."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from boot_backup import private_file, read_manifest, rehearse
from boot_restore_loopback import CLIENT
from device import require
from gpt_backup import load
from rehearse import record
from restore_geometry import BLOCK, geometry, read_at
from slot_a_replay import cycle
from target.generic_entry import SIZE


def generic_profile(trial, proof):
    profile = "generic-lab"
    if trial["sha256"] != proof["image_sha256"]:
        profile = "envelope-lab"
        wrapped = record(profile)
        require(wrapped.get("envelope_verified") is True and wrapped["cases"] == proof["cases"] and
                wrapped["image_sha256"] == record("init-envelope")["image_sha256"], "wrong envelope lab")
        proof = wrapped
    require(trial["sha256"] == proof["image_sha256"] and
            proof["cases"]["board"] == "board checks complete" and proof["entry"] == "/init"
            and proof["rdinit_override"] is False, "unverified candidate")
    return profile


def run(backup, gpt, image, *, panel=None, route=None):
    require(panel is None or route is None, "ambiguous image type")
    version = subprocess.check_output([CLIENT, "--version"], timeout=5, text=True).splitlines()[0]
    require(version == record("fastboot-loopback")["client"], "unexpected SDK")
    manifest = read_manifest(backup)
    require(rehearse(backup) == record("boot-backup") and manifest == read_manifest(backup),
            "unverified B backup")
    snapshots = load(gpt)
    start, size = geometry(snapshots, manifest)["init_boot"]
    unit = snapshots[4]
    total = (unit["last"]+1)*BLOCK
    original = manifest["images"]["init_boot"]
    source = backup/"init_boot.img"
    proof = record("generic-lab")
    require(size == SIZE == private_file(source) == image.stat().st_size == proof["image_bytes"],
            "different init_boot size")
    raw = image.read_bytes()
    trial = dict(size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    require(trial["sha256"] != original["sha256"], "unchanged candidate")
    if route is not None:
        from route_envelope import verified
        verified(raw, *route)
        profile = "route-envelope-lab"
    elif panel is None:
        profile = generic_profile(trial, proof)
    else:
        from panel_envelope import verified
        verified(raw, *panel)
        profile = "panel-envelope-lab"
    with tempfile.TemporaryFile() as disk, tempfile.TemporaryDirectory() as scratch:
        disk.truncate(total)
        for lba, data in unit["chunks"].items():
            disk.seek(lba*BLOCK)
            require(disk.write(data) == len(data), "short metadata write")
        disk.seek(start)
        initial = source.read_bytes()
        require(hashlib.sha256(initial).hexdigest() == original["sha256"] and disk.write(initial) == size,
                "different or incomplete backup")
        path = Path(scratch)/"init_boot.img"
        path.touch(mode=0o600)
        require(path.write_bytes(raw) == size, "short candidate write")
        cycle(disk, (start, size), total, [(path.parent, trial), (backup, original)],
              target=("init_boot", "b"))
        require(read_at(disk, start, size) == initial, "restored bytes changed")
    return dict(client=version, target="init_boot_b", partition_bytes=size, profile=profile,
                interrupted_writes_rejected=2, full_writes_verified=2, original_restored=True,
                model_outside_target_unchanged=True, phone_contacted=False, device_restore_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("backup", "gpt", "image"):
        parser.add_argument(name, type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--route", nargs=3, type=Path, metavar=("BUILD", "REPLAY", "STOCK_INIT"))
    group.add_argument("--panel", nargs=2, type=Path, metavar=("BUILD", "REPLAY"))
    args = parser.parse_args()
    print(json.dumps(run(args.backup.resolve(), args.gpt.resolve(), args.image, panel=args.panel, route=args.route), indent=2))
