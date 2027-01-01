# SPDX-License-Identifier: AGPL-3.0-only
"""Model init_boot_b rescue without Android, USB or the candidate file."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from boot_backup import read_manifest, rehearse
from boot_restore_loopback import CLIENT, exercise
from device import require
from rehearse import record
from restore_geometry import BLOCK, checksum, receive

PART = "init_boot"
SIZE = 8 << 20
QUERIES = ("has-slot:init_boot_b", "max-download-size", "is-logical:init_boot_b",
           "is-logical:init_boot_b", "partition-size:init_boot_b")
PROFILES = ((), ("has-slot",), ("is-logical",), ("has-slot", "is-logical"))


def limits(state, entry):
    require(state["current-slot"] == "b" and state["unlocked"] == "yes" and
            state["is-userspace"] == "no" and state["product"] == "pineapple" and
            int(state["partition-size:init_boot_b"], 0) == entry["size"] == SIZE and
            int(state["max-download-size"], 0) >= SIZE, "unsupported restore geometry")


def replay(folder, entry, missing, sdk=exercise):
    # No candidate or Android session is required. Deliberately make every
    # sector different, including the last (often zero-padded) sector.
    require(missing in PROFILES, "unknown variable profile")
    size = entry["size"]
    span = (BLOCK, size)
    with tempfile.TemporaryFile() as disk:
        disk.write(bytes(BLOCK))
        original = (folder/"init_boot.img").read_bytes()
        require(len(original) == size, "wrong backup length")
        disk.write(original.translate(bytes(reversed(range(256)))))
        disk.write(bytes(BLOCK))
        outcomes = []
        for mode in ("fail", "false_ok", "complete"):
            calls = []

            def write(name, payload):
                require(not calls and name == PART, "unexpected restore target")
                calls.append(name)
                matched = receive(disk, span, entry["sha256"], payload, interrupt=mode != "complete")
                return mode == "false_ok" or matched

            trace = sdk(folder, PART, entry, receiver=write, expect_failure=mode == "fail",
                        slot="b", missing=missing)
            require(calls == [PART] and trace == ["getvar:"+key for key in QUERIES],
                    "unexpected SDK profile")
            exact = checksum(disk, *span) == entry["sha256"]
            require(exact == (mode == "complete"), "unexpected independent readback")
            outcomes.append(exact)
        return outcomes


def run(folder):
    version = subprocess.check_output([CLIENT, "--version"], timeout=5, text=True).splitlines()[0]
    require(version == record("fastboot-loopback")["client"], "unexpected SDK")
    manifest = read_manifest(folder)
    require(rehearse(folder) == record("boot-backup") and manifest == read_manifest(folder),
            "unverified B backup")
    entry = manifest["images"][PART]
    limits(record("fastboot"), entry)
    for missing in PROFILES:
        require(replay(folder, entry, missing) == [False, False, True], "incorrect restore")
    return dict(client=version, target="init_boot_b", bytes=SIZE, queries=QUERIES,
                simulated_missing=PROFILES, explicit_failures=len(PROFILES),
                false_successes_detected=len(PROFILES), full_restores_verified=len(PROFILES),
                device_restore_verified=False, phone_contacted=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", type=Path)
    print(json.dumps(run(parser.parse_args().backup.resolve()), indent=2))
