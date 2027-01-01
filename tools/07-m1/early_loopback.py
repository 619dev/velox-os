# SPDX-License-Identifier: AGPL-3.0-only
"""Check the exact early diagnostic against local backups and localhost SDK traffic."""
import argparse
import json
from pathlib import Path
import secrets
import subprocess
import tempfile

import boot_backup
import boot_overlay
import gpt_backup
import vendor_backup
from device import require
from fastboot_loopback import CLIENT, capture
from rehearse import record
from target import download
from target.early_replay import tagged
from target.entry_payload import pack


def prepare(target, images):
    report = record("early-off")
    require(report["flashable"] is False and report["native_boot_verified"] is False
            and report["virtual_hardware"] is True, "unexpected diagnostic profile")
    require(boot_backup.rehearse(images) == record("boot-backup") and
            boot_overlay.check(images) == record("boot-overlay"), "unexpected backup or overlay")
    plain, info = pack((images/"boot.img").read_bytes(), (target/"Image").read_bytes(),
                       report, record("fastboot"), record("receipt")["partitions"]["boot"])
    require(info == report["transport"], "different early v4 image")
    return plain


def run(target, images, gpt, vendor_block, abl):
    version = subprocess.check_output([CLIENT, "--version"], text=True, timeout=5).splitlines()[0]
    require(version == record("fastboot-loopback")["client"], "unexpected SDK version")
    plain = prepare(target, images)
    tables = gpt_backup.replay(gpt)
    block = vendor_backup.rehearse(vendor_block)
    require(tables["units"] == 6 and tables["primary_and_backup_verified"] and tables["local_replay_verified"]
            and block["backup_verified"] and block["local_restore_verified"] and
            not block["historical_rollback_allowed"], "incomplete private recovery set")
    token = secrets.token_hex(16)
    payload = tagged(plain, token)
    line = f"VELOX_RUN={token} VELOX_EARLY={token}"
    with tempfile.TemporaryDirectory(dir=target) as folder:
        path = Path(folder)/"plain.img"
        path.touch(mode=0o600, exist_ok=False)
        path.write_bytes(plain)
        for response in ("download_failed", "boot_failed", "accepted"):
            received, code = capture(path, len(plain), line, response)
            require(received == payload and (code == 0) == (response == "accepted"),
                    "unexpected SDK transport or result")
    info = download.check(abl.read_bytes(), payload, record("fastboot"))
    return dict(client=version, loopback_cases=3, payload_bytes=len(payload),
                slot_metadata_update_possible=info["slot_metadata_update_possible"],
                backup_files_replayed=6, gpt_units_replayed=6, vendor_backup_replayed=True,
                historical_rollback_allowed=False, persistent_write_ruled_out=False,
                device_restore_verified=False, phone_contacted=False,
                native_boot_verified=False, flashable=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("target", "images", "gpt", "vendor_block", "abl"):
        parser.add_argument(name, type=lambda value: Path(value).absolute())
    args = parser.parse_args()
    print(json.dumps(run(**vars(args)), indent=2, sort_keys=True))
