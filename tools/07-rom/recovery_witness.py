# SPDX-License-Identifier: AGPL-3.0-only
"""Distinguish a temporary Velox Recovery from a stock fallback before touching its menu."""
import argparse
import hashlib
import io
import json
import re

from recovery_check import OUT, NAME, RECOVERY, read_partition, require
from recovery_image import CERTS, contents, ramdisk
from recovery_config import check_bundle
from audit import recovery_certs
from device import adb
from early_args import EXPECTED
from images import digest, record

RELEASE = "6.1.174-velox-target"


def expected_bundle(original):
    require(digest(original) == record("receipt")["partitions"]["recovery"]["sha256"],
            "wrong reference Recovery")
    stock, = recovery_certs(original)
    candidate = read_partition(OUT / NAME, "recovery", 100 << 20)
    require(candidate == (OUT / RECOVERY).read_bytes(), "unpaired Recovery")
    bundle = dict(contents(ramdisk(candidate)))[CERTS]
    check_bundle(io.BytesIO(bundle), [stock, (OUT/"keys/ota.crt").read_bytes()])
    return hashlib.sha256(bundle).hexdigest()


def identify(expected, run=adb):
    def transport():
        rows = [r.split() for r in run("devices", "-l").splitlines() if "usb:" in r]
        require(len(rows) == 1 and rows[0][1:2] == ["recovery"], "need one authorized USB Recovery")
        ids = [s[13:] for s in rows[0] if re.fullmatch(r"transport_id:[0-9]+", s)]
        require(len(ids) == 1, "ambiguous Recovery transport")
        return ids[0]

    pinned = transport()

    def shell(*args):
        return run("-t", pinned, "shell", *args).strip()

    for key, value in EXPECTED.items():
        require(shell("getprop", "ro.boot."+key) == value, "wrong board or slot")
    require(shell("uname", "-r") == RELEASE, "unexpected kernel release")
    path = "/" + CERTS.decode()
    require(shell("sha256sum", path).split() == [expected, path], "different Recovery certificate archive")
    require(transport() == pinned, "Recovery transport changed")
    return dict(board_and_slot_match=True, kernel_release_match=True,
                packaged_certificate_archive_match=True, install_verified=False)


if __name__ == "__main__":
    from pathlib import Path
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("--check-connected-recovery", action="store_true")
    args = parser.parse_args()
    expected = expected_bundle(args.original)
    print(json.dumps(identify(expected) if args.check_connected_recovery else
                     dict(package_and_signers_match=True, device_checked=False), indent=2))
