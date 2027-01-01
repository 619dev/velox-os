# SPDX-License-Identifier: AGPL-3.0-only
"""Offline Fastboot variable provenance for the pinned OnePlus 12 ABL."""
import argparse
import json
from pathlib import Path

from boot_selection import application, review
from device import require
from rehearse import record
from slot_fallback import walk
from slot_origin import count_guard, local
from slot_snapshot import evidence as enumeration
from slot_tables import SITES, targets
from target.handoff import address, word

FIELDS = ("slot-successful", "slot-unbootable", "slot-retry-count")
PUBLISH = {0x27300, 0x273c8, 0x27450}
RESET = {0x26fc0, 0x26fe4, 0x27000}


def values(byte):
    require(type(byte) is int and 0 <= byte <= 255, "invalid attribute byte")
    return ("yes" if byte & 64 else "no", "yes" if byte & 128 else "no", (byte >> 3) & 7)


def compare(attrs, baseline, queries):
    require(queries["query_rounds"] == 2 and queries["slot"] == baseline["current-slot"] == "b",
            "unexpected sampling scope")
    observed = {}
    for source in (baseline, queries["variables"]):
        for key, value in source.items():
            if key.partition(":")[0] in FIELDS:
                require(key not in observed or value == observed[key], "conflicting observations")
                observed[key] = value
    differences = []
    for slot in "ab":
        for field, expected, default in zip(FIELDS, values(attrs["boot_"+slot]), ("no", "no", 7)):
            key = field + ":" + slot
            require(type(observed.get(key)) is type(expected) and observed[key] == expected,
                    "missing or different " + key)
            if expected != default:
                differences.append(key)
    return dict(matches=6, differs_from_default=differences, simultaneous_samples=False)


def verify_layout(pe):
    # Same count as the suffix scan. The second pass visits names at +56
    # and reads the attribute doubleword at +48 of each 132-byte record.
    checks = {
        0x13b34: (0x90000569, 0x9400133c, 0xb9459528, 0xf0000429, 0xb9000008),
        0x26f70: (0x97ffb2ee, 0xd0000548, 0xd000055d, 0x39576108, 0x36000508),
        0x27064: (0x54000662,), 0x2717c: (0x910073e0, 0xb9001fff, 0x97ffb269),
        0x271ac: (0x9100e115, 0xb9401fe8, 0xb945e7a9, 0xeb08035f, 0xfa493362, 0x54001862),
        0x2745c: (0x9100075a, 0x910212b5, 0x17ffff53),
        0x27278: (0x297f22a9,), 0x2728c: (0xaa088128,), 0x27298: (0xf24a011f, 0x9a800138),
        0x27340: (0x297f22a9,), 0x27350: (0xaa088128,), 0x2735c: (0xf249011f, 0x9a800138),
        0x27400: (0xb85fc2a9,), 0x27418: (0x53135523, 0x97ff78e2),
        0x272fc: (0x91018d01, 0x97fffee0), 0x273c4: (0x91019d01, 0x97fffeae),
        0x2744c: (0x9101ad01, 0x97fffe8c),
        # Existing records: value offsets 99, 103 and 107, stride 111.
        0x26f88: (0x52800c79, 0x940006b1, 0xd000055a, 0x94000616),
        0x26f98: (0xb945e7a8, 0xeb08031f, 0x54002ec2),
        0x26fb8: (0x8b190360, 0x52800081, 0x9400057d),
        0x26fd8: (0x8b190368, 0x52800081, 0x91001100, 0x94000574),
        0x26ff0: (0xaa1603e2, 0x528000e3, 0x8b190108, 0x91002100, 0x97ff79e9,
                  0x91000718, 0x9101bf39),
        0x285b4: (0xaa1303e2, 0xaa1703e3, 0x17ff6c27),
    }
    require(all(word(pe, pc + 4*i) == op for pc, ops in checks.items()
                for i, op in enumerate(ops)), "different slot publication")
    require(address(pe, 0x27188, 0x271a0, 8) == 0xa2d48 and
            pe[0xd05d8] == 0 and pe[0xd05e4:0xd05e8] == bytes(4), "different initial state")
    for pc, reg, text in ((0x27248, 22, FIELDS[0]+":"), (0x2730c, 20, FIELDS[1]+":"),
                          (0x271a4, 28, FIELDS[2]+":"), (0x28a50, 19, "no"), (0x287f8, 22, "%d"),
                          (0x2727c, 0, "yes"), (0x27290, 9, "no"), (0x27344, 0, "yes"),
                          (0x27354, 9, "no"), (0x27408, 2, "%llu")):
        start = address(pe, pc, pc+4, reg)
        require(pe[start:start+len(text)+1] == text.encode()+b"\0", "different field or format")


def evidence(image):
    pe = application(image)
    review(pe)
    enumeration(pe)
    count_guard(pe)
    verify_layout(pe)
    for fresh, sites in ((True, PUBLISH), (False, RESET)):
        seen = local(pe, 0x26f3c, 0x275f4, {0x26f80: fresh}, {}, {0x27578, 0x275a8})
        require(seen & (PUBLISH | RESET) == sites, "different variable paths")
    tables = {pc: targets(pe, pc, *spec) for pc, spec in SITES.items()}
    # Allow both cache states. Stop before normal load or after current-slot.
    for table_empty, cache_empty, expected in (
            (False, False, PUBLISH | RESET), (True, False, RESET), (True, True, set())):
        choices = {0xe5c8: True}
        if table_empty:
            choices.update({0x27064: True, 0x271c0: True})
        if cache_empty:
            choices[0x26fa0] = True
        seen, _ = walk(pe, 0xe3b8, choices, tables=tables, stops={0xea94, 0x27528})
        require({0x22f2c, 0x271c0, 0x27524} <= seen and not seen & {0x13c20, 0x24af8}
                and seen & (PUBLISH | RESET) == expected,
                "unexpected error path")
    sample = compare(record("installed-firmware")["gpt"]["attribute_bytes"],
                     record("recovery-entry"), record("firmware-vars"))
    return dict(observations=sample, empty_table_and_cache_publish_fields=False,
                empty_table_allows_cached_defaults=True,
                runtime_source_verified=False, persistent_write_ruled_out=False,
                native_boot_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("abl", type=Path)
    print(json.dumps(evidence(parser.parse_args().abl.read_bytes()), indent=2, sort_keys=True))
