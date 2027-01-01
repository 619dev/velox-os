# SPDX-License-Identifier: AGPL-3.0-only
"""Read only the common OTA extents of ten fixed partition pairs."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import zipfile

import boot_backup
import gpt_backup
from boot_selection import OTA_EXTENTS
from device import require
from kit import targets
from rehearse import record
from slot_compare import PARTS, inventory, layout

# Pinned comparison sample only. Never use this older package for installation.
OLDER = "7efba26149890d722db8af10ad644f93f717d8bc77261a88fc100175f6eef1fa"


def read_manifest(path, expected):
    with path.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == expected, "unexpected OTA")
        with zipfile.ZipFile(stream) as archive, archive.open("payload.bin") as payload:
            magic, version, length, signatures = struct.unpack(">4sQQI", payload.read(24))
            require(magic == b"CrAU" and version == 2 and 0 < length <= 64 << 20 and
                    24 + length + signatures < archive.getinfo("payload.bin").file_size, "invalid header")
            return targets(payload.read(length))


def plan(current, older, geometry):
    pinned = dict(record("receipt")["partitions"])
    for name, (length, sha) in OTA_EXTENTS.items():
        pinned[name] = dict(size=length, sha256=sha)
    pinned["xbl"] = dict(size=1118208, sha256="9a960f524fcc8dd1a52fa3880b4774d0f9fb2e9a636b6c933b211087ff54abf2")
    result = {}
    for part in PARTS:
        require(current.get(part) == pinned[part] and part in older, "unexpected target: "+part)
        size = current[part]["size"]
        require(size == older[part]["size"] and size % 4096 == 0 and
                all(size <= geometry[part+"_"+s][2] for s in "ab"), "inconsistent extents")
        refs = {current[part]["sha256"]: "12.11", older[part]["sha256"]: "11.7"}
        require(len(refs) == 2 and all(re.fullmatch("[a-f0-9]{64}", h) for h in refs), "ambiguous samples")
        result[part] = size, refs
    return result


def compare(shell, geometry, samples):
    nodes = inventory(shell, geometry)
    pairs = {}
    for part in PARTS:
        length, refs = samples[part]
        hashes = {}
        for slot in "ab":
            node = nodes[part+"_"+slot]
            cmd = f"set -o pipefail; dd if={node} bs=4096 count={length//4096} 2>/dev/null | sha256sum"
            response = boot_backup.root(shell, cmd)
            require(re.fullmatch(r"[0-9a-f]{64}\s+-", response), "unexpected checksum response")
            hashes[slot] = response.split()[0]
        pairs[part] = dict(bytes=length, equal=hashes["a"] == hashes["b"],
                           **{slot: refs.get(h, "neither") for slot, h in hashes.items()})
    require(inventory(shell, geometry) == nodes, "mapping changed")
    return dict(active_slot="b", pairs=pairs, slot_a_boot_verified=False, restore_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--read-extents", action="store_true", required=True)
    for key in ("gpt", "current", "older"):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    geometry = layout({u: gpt_backup.replay_unit(**s) for u, s in gpt_backup.load(args.gpt.resolve()).items()})
    samples = plan(read_manifest(args.current, record("receipt")["zip_sha256"]),
                   read_manifest(args.older, OLDER), geometry)
    shell, _ = boot_backup.connect()
    print(json.dumps(compare(shell, geometry, samples), indent=2))
