# SPDX-License-Identifier: AGPL-3.0-only
"""Assemble a standalone Recovery initramfs from public 12.11 components only."""
import argparse
import json
import os
from pathlib import Path
import subprocess

from images import OUT, digest, record, require, word
from modified_init import decode
from recovery_check import NAME, RECOVERY, read_partition, recovery_key
from target.recovery_service import adjusted


def prepare(base, dest, virtual):
    def original(name):
        path = base/(name + ".img")
        require(digest(path) == record("receipt")["partitions"][name]["sha256"], "wrong " + name)
        return path.read_bytes()

    original("boot")
    original("dtbo")
    generic = original("init_boot")
    vendor = original("vendor_boot")
    candidate = (OUT / RECOVERY).read_bytes()
    require(candidate == read_partition(OUT/NAME, "recovery", 100 << 20), "different Recovery")
    recovery_key(candidate)
    raw = []
    for image, offset in ((vendor, 24), (candidate, 12), (generic, 12)):
        archive = decode(image[4096:4096+word(image, offset)], limit=64 << 20)[1]
        require(len(archive) % 4 == 0, "unaligned newc component")
        raw.append(archive)
    if virtual:
        raw[0] = adjusted(raw[0])
    combined = b"".join(raw)
    packed = subprocess.check_output(["zstd", "-q", "-17", "-T2", "--zstd=wlog=22", "-c"],
                                     input=combined)
    require(subprocess.check_output(["zstd", "-qdc"], input=packed) == combined, "compression mismatch")
    (dest/"recovery.cpio.zst").write_bytes(packed)
    report = dict(virtual_adjustment=virtual, embedded_bytes=len(packed), archive_bytes=len(combined),
                  generic="12.11 original", private_backup_used=False)
    (dest/"input.json").write_text(json.dumps(report, indent=2)+"\n")
    return report


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("dest", type=Path)
    parser.add_argument("--virtual", action="store_true")
    args = parser.parse_args()
    print(prepare(args.base, args.dest, args.virtual))
