# SPDX-License-Identifier: AGPL-3.0-only
"""Local SDK only. Compare both whole-partition states and exercise false success."""
import argparse
import json
from pathlib import Path
import tempfile

from boot_restore_loopback import exercise
from device import require
from init_repack import manifest_for, repack, verify
from init_rescue import source
from init_restore import QUERIES, SIZE
from init_restore_session import acknowledged, device_profile, original_roundtrip
from rehearse import record
from rescue_visit import prepare
from restore_geometry import BLOCK, geometry, read_at
from slot_a_replay import outside


def cycle(disk, span, total, original, candidate, images):
    start, size = span
    guards = outside(disk, span, total)
    profile = device_profile()
    require(size == SIZE and read_at(disk, start, size) == original, "unexpected initial bytes")
    # Unlike the old failure fixture, these two images have identical final sectors.
    # Stop before the last different page to ensure independent readback matters.
    cut = max(i for i in range(0, size, BLOCK) if original[i:i+BLOCK] != candidate[i:i+BLOCK])
    require(0 < cut < size-BLOCK, "unexpected changed pages")
    for data, entry in ((candidate, manifest_for(images, candidate)["init_boot"]),
                        (original, images["init_boot"])):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"init_boot.img"
            path.touch(mode=0o600)
            require(path.write_bytes(data) == size, "short staging")
            for complete in (False, True):
                def write(name, payload):
                    require(name == "init_boot" and payload == data, "different SDK payload")
                    disk.seek(start)
                    count = size if complete else cut
                    require(disk.write(payload[:count]) == count, "short modeled transfer")
                    disk.flush()
                    return True
                trace, status = exercise(path.parent, "init_boot", entry, receiver=write, receipt=True,
                                         missing=tuple(profile["missing"]))
                require(trace == ["getvar:"+key for key in QUERIES] and acknowledged(status),
                        "different SDK response")
                require((read_at(disk, start, size) == data) == complete and
                        guards == outside(disk, span, total), "incorrect independent readback")
    return dict(incomplete_writes_detected=2, exact_full_readbacks=2, outside_unchanged=True)


def run(backup, gpt):
    original_roundtrip(record("init-original-device"))
    old, images = prepare(backup, gpt)
    original, entry = source(backup)
    require(entry == images["init_boot"], "backup changed")
    candidate = repack(original)
    require(repack(original) == candidate, "unstable recompression")
    report = verify(original, candidate)
    span = geometry(old, dict(images=images))["init_boot"]
    unit = old[4]
    total = (unit["last"]+1)*BLOCK
    with tempfile.TemporaryFile() as disk:
        disk.truncate(total)
        for lba, chunk in unit["chunks"].items():
            disk.seek(lba*BLOCK)
            require(disk.write(chunk) == len(chunk), "short model metadata")
        disk.seek(span[0])
        require(disk.write(original) == SIZE, "short initial write")
        checks = cycle(disk, span, total, original, candidate, images)
    require(prepare(backup, gpt) == (old, images), "baseline changed")
    return dict(report, **checks, reproducible=True, phone_contacted=False, physical_restore_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", type=Path)
    parser.add_argument("gpt", type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.backup.resolve(), args.gpt.resolve()), indent=2))
