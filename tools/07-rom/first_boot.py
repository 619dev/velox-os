# SPDX-License-Identifier: AGPL-3.0-only
"""Rehearse the B-slot metadata pairing in private scratch space. No device transport."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from images import CHAIN, TOOL, OUT, digest, extent, matches, metadata, require
from boot_backup import rehearse
from recovery_check import RECOVERY, NAME, placement, read_partition, recovery_key


def check_binding(parent, candidate, init, vendor, length):
    _, _, flags, chain, hashes = metadata(parent)
    require(flags == 0 and set(chain) == set(CHAIN), "unexpected verification policy")
    require(chain["recovery"] == recovery_key(candidate), "unpaired Recovery")
    require(set(hashes) == {"init_boot", "vendor_boot"} and hashes["init_boot"][0] == length,
            "incorrect generic coverage")
    require(matches(init, hashes["init_boot"]) and matches(vendor, hashes["vendor_boot"]),
            "boot image changed")
    return chain


def model(backup, tool, work, gpt):
    require(digest(tool) == TOOL, "unknown avbtool")
    tool = tool.resolve()
    key = OUT / "keys/avb.pem"
    require(key.is_file(), "missing local signing identity")

    def avb(*args):
        subprocess.run([sys.executable, "-I", tool, *args], cwd=work,
                       stdout=subprocess.DEVNULL, check=True)

    parts = rehearse(backup)["partitions"]
    require({n for n, v in parts.items() if not v["ota_range_matches"]} == {"init_boot"} and
            parts["vbmeta"]["extra_zero"], "unexpected B-slot firmware")
    base = (backup / "vbmeta.img").read_bytes()
    old_key, rollback, original_flags, chain, hashes = metadata(base)
    require(set(chain) == set(CHAIN) and original_flags == 3 and
            set(hashes) == {"vendor_boot", "init_boot"}, "unknown baseline")
    init = backup / "init_boot.img"
    vendor = backup / "vendor_boot.img"
    raw = init.read_bytes()
    length = extent(raw)
    magic, major, minor, original, offset, size = struct.unpack_from(">4sIIQQQ", raw, len(raw)-64)
    require((magic, major, minor, original, offset) == (b"AVBf", 1, 0, length, length)
            and 256 <= size <= len(raw)-offset-64, "unknown modified init layout")
    require(hashes["init_boot"][0] < length and not matches(init, hashes["init_boot"])
            and matches(vendor, hashes["vendor_boot"]), "unexpected B-slot hashes")
    candidate = (OUT / RECOVERY).read_bytes()
    require(candidate == read_partition(OUT / NAME, "recovery", len(candidate)), "unpaired package")
    require(chain["recovery"] == recovery_key((backup / "recovery.img").read_bytes()) and
            chain["recovery"] != recovery_key(candidate), "unexpected original chain")
    (work / "recovery.img").write_bytes(candidate)
    avb("verify_image", "--image", work / "recovery.img", "--key", key)
    # Use a scratch copy of the declared image extent. Never re-sign or edit the backup.
    prefix = work / "prefix.img"
    prefix.write_bytes(raw[:length])
    descriptor = work / "descriptor.img"
    avb("add_hash_footer", "--image", prefix, "--partition_size", str(len(raw)),
        "--partition_name", "init_boot", "--hash_algorithm", "sha256",
        "--do_not_append_vbmeta_image", "--output_vbmeta_image", descriptor)
    (work / "vendor_boot.img").symlink_to(vendor)
    (work / "init_boot.img").symlink_to(init)
    expected = dict(chain, recovery=recovery_key(candidate))
    create, verify = [], []
    for name, location in CHAIN.items():
        pub = work / (name + ".pub")
        pub.write_bytes(expected[name])
        spec = f"{name}:{location}:{pub}"
        create.extend(["--chain_partition", spec])
        verify.extend(["--expected_chain_partition", spec])
    root = work / "vbmeta.img"
    avb("make_vbmeta_image", "--output", root, "--algorithm", "SHA256_RSA4096",
        "--key", key, "--rollback_index", str(rollback), "--padding_size", str(len(base)),
        "--include_descriptors_from_image", descriptor, "--include_descriptors_from_image", vendor,
        *create)
    avb("verify_image", "--image", root, "--key", key, *verify)
    paired = root.read_bytes()
    new_key, index, _, _, new_hashes = metadata(paired)
    require(len(paired) == len(base) and index == rollback and new_key != old_key and
            new_hashes["vendor_boot"] == hashes["vendor_boot"], "unexpected metadata")
    require(check_binding(paired, candidate, init, vendor, length) == expected, "changed chain")
    from pair_replay import replay
    result = replay(backup, gpt, candidate, paired)
    return dict(pair_model=result, slot="b", backup_verified=True, modified_entry_preserved=True,
                original_entry_descriptor_matches=False, paired_direct_hashes_verified=True,
                paired_recovery_verified=True, unchanged_child_keys=4, verification_flags=0,
                root_key_changed=True, root_trust_verified=False, physical_boot_verified=False,
                modeled_margins=placement(candidate, raw), phone_contacted=False, installable=False)


def run(backup, tool, gpt):
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        return model(backup.resolve(), tool, Path(tmp), gpt.resolve())


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", type=Path)
    parser.add_argument("avbtool", type=Path)
    parser.add_argument("gpt", type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.backup, args.avbtool, args.gpt), indent=2))
