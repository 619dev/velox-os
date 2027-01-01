# SPDX-License-Identifier: AGPL-3.0-only
"""Compare Recovery block-device allow rules with backup coverage. No USB or writes."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import zipfile

from boot_backup import PARTS
from controller.ramdisk_scope import entries
from device import require
from kit import targets
from layout import parse
from merged_policy import av_rules, type_sets
from rehearse import record

POLICY = "82903294f28d9fdf3fe2862cf2514b578a65c73d371833da5740411ce86cd5d2"
SUBJECTS = {"shell": 1535, "recovery": 1160, "fastbootd": 325}
TARGETS = {"boot_block_device": 295, "recovery_block_device": 294,
           "vendor_custom_ab_block_device": 2811, "vendor_reserve_partition": 3857}
PERMISSIONS = {"open": 19, "read": 2, "write": 3}
LABELS = {"boot": "boot_block_device", "init_boot": "boot_block_device",
          "vendor_boot": "boot_block_device", "recovery": "recovery_block_device",
          "dtbo": "vendor_custom_ab_block_device", "vbmeta": "vendor_custom_ab_block_device",
          "oplusreserve1": "vendor_reserve_partition"}


def access(rules, memberships):
    # Attribute grants can supply individual bits across multiple records.
    masks = {(s, t): 0 for s in SUBJECTS for t in TARGETS}
    for src, dst, kind, spec, bits in rules:
        if kind != 12 or spec != 1:
            continue
        for subject, sid in SUBJECTS.items():
            if src in memberships[sid]:
                for target, tid in TARGETS.items():
                    if dst in memberships[tid]:
                        masks[subject, target] |= bits
    return {s: {t: [name for name, bit in PERMISSIONS.items()
                    if masks[s, t] & (1 << (bit-1))] for t in TARGETS} for s in SUBJECTS}


def policy(data):
    require(hashlib.sha256(data).hexdigest() == POLICY and data[8:16] == b"SE Linux"
            and struct.unpack_from("<I", data, 16) == (30,), "unreviewed Recovery policy")
    for name, ident in (SUBJECTS | TARGETS).items():
        symbol = struct.pack("<4I", len(name), ident, 1, 0) + name.encode()
        require(data.count(symbol) == 1, "unexpected policy symbol")
    require(data.startswith(struct.pack("<4I", 4, 2, 25, 25)+b"file", 0x1d7) and
            data.startswith(struct.pack("<6I", 8, 4, 12, 25, 0, 4)+b"blk_filefile", 0x9f7d),
            "different block class")
    for name, bit in PERMISSIONS.items():
        require(struct.pack("<II", len(name), bit)+name.encode() in data[0x1eb:0x370],
                "different file permissions")
    count, = struct.unpack_from("<I", data, 0x38aee)
    require(count == 100014 and struct.unpack_from("<I", data, 0x169bc2) == (0,),
            "different AV table or conditional rules")
    return access(av_rules(data[:0x169bc2], 0x38af2, count, limit=100014),
                  type_sets(data, 0x17ed02, 4042))


def labels(contexts):
    require(set(LABELS) == set(PARTS) | {"oplusreserve1"}, "different recovery scope")
    rows = [line.split() for line in contexts.decode().splitlines()]
    result = {}
    for name, label in LABELS.items():
        suffix = (r"1d84000\.ufshc/by-name/oplusreserve[1-5]" if name == "oplusreserve1"
                  else "1d84000.ufshc/by-name/"+name+"_[ab]")
        pattern = "/dev/block/platform/soc/"+suffix
        require([r for r in rows if r and r[0] == pattern] == [[pattern, "u:object_r:"+label+":s0"]],
                "different packaged context for "+name)
        result[name if name == "oplusreserve1" else name+"_b"] = label
    return result


def evidence(image):
    profile = record("receipt")["partitions"]["recovery"]
    require(len(image) == profile["size"] and hashlib.sha256(image).hexdigest() == profile["sha256"]
            and record("boot-backup")["partitions"]["recovery"]["ota_range_matches"] is True,
            "unmatched Recovery image")
    info = parse("recovery", image[:4096], len(image))
    raw = subprocess.check_output(["lz4", "-dc"], input=image[4096:4096+info["ramdisk_bytes"]])
    files = {}
    for name, content in entries(raw):
        require(name not in files, "duplicate ramdisk entry")
        files[name] = content
    props = files[b"prop.default"].splitlines()
    require(b"ro.secure=1" in props and b"ro.debuggable=0" in props and
            b"system/bin/dd" in files, "different Recovery configuration")
    visit = record("recovery-visit")["recovery"]
    require(visit["mode"] == "recovery" and visit["shell_uid"] == 2000 and
            visit["selinux"] == "Enforcing", "review prior Recovery session")
    return dict(packaged_labels=labels(files[b"vendor_file_contexts"]),
                unconditional_block_allows=policy(files[b"sepolicy"]),
                prior_shell_uid=visit["shell_uid"], prior_selinux=visit["selinux"],
                live_domain_and_labels_verified=False, device_restore_verified=False,
                independent_recovery_verified=False, temporary_boot_verified=False)


def coverage(parts):
    profile = record("receipt")["partitions"]
    require(all(parts.get(name) == profile[name] for name in PARTS), "different boot targets")
    return dict(targets=len(parts), all_six_boot_targets=True,
                vendor_partition_target=any(name.lower() in {"oplusreserve1", "oplusreserve1_a",
                                                            "oplusreserve1_b"} for name in parts),
                installed_init_boot_matches_ota=record("boot-backup")["partitions"]["init_boot"]["ota_range_matches"])


def ota(path):
    with path.open("rb") as source:
        require(hashlib.file_digest(source, "sha256").hexdigest() == record("receipt")["zip_sha256"],
                "different OTA")
        source.seek(0)
        with zipfile.ZipFile(source) as archive, archive.open("payload.bin") as stream:
            magic, version, length, _ = struct.unpack(">4sQQI", stream.read(24))
            require(magic == b"CrAU" and version == 2 and 0 < length <= 64 << 20, "bad OTA header")
            manifest = stream.read(length)
            require(len(manifest) == length, "short OTA manifest")
            return coverage(targets(manifest))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("recovery", type=Path)
    parser.add_argument("ota", type=Path)
    args = parser.parse_args()
    print(json.dumps(evidence(args.recovery.read_bytes()) | {"ota": ota(args.ota)},
                     indent=2, sort_keys=True))
