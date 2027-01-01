# SPDX-License-Identifier: AGPL-3.0-only
"""Check snapshot ordering and the current-slot count guard in the pinned PJD110 ABL."""
import argparse
import json
from pathlib import Path

from boot_selection import application, review
from device import require
from slot_fallback import walk, walk_text
from slot_snapshot import evidence as enumeration
from slot_tables import SITES, targets
from target.handoff import address, word


def local(pe, root, end, choices, tables, stops=()):
    # A BL returns to this routine. Never splice in another caller's continuation.
    seen, indirect = walk_text(pe, root, choices, end=end, tables=tables, stops=stops,
                               nonreturn={0x147c}, follow_calls=False)
    require(min(seen) >= root and all(word(pe, pc) & 0xfffffc1f == 0xd63f0000
                                     for pc in indirect), "unreviewed local transfer")
    return seen


def scan_enabled(names):
    # SUB w8,w19,#1 then CMN w8,#2 and B.CC. The first match carries.
    flag = 0
    for name in names:
        if name[:6] in ("boot_a", "boot_b"):
            previous = (flag - 1) & 0xffffffff
            flag = 1
            if previous + 2 < 1 << 32:
                return True
    return False


def count_guard(pe):
    # Enumeration resets and increments the same count read by the suffix loop.
    checks = {
        0x13c44: (0x9000057d,), 0x13c6c: (0xb90597bf,),
        0x13d10: (0xb94597a8, 0x11000508, 0xb90597a8),
        0x274e0: (0x97ffb025,),
        0x13594: (0x9400000f, 0x72001c1f, 0x540000e0, 0x910003e0, 0x94000038),
        0x135b8: (0xaa1f03e0,),
        0x135f0: (0xaa1f03f7, 0x2a1f03f3),
        0x13600: (0x90000579, 0xf0000476, 0x913602d6, 0xb9459728, 0xeb0802ff, 0x54000222),
        0x13618: (0x94001538, 0xb5000180, 0x78757ac8, 0x71017d1f, 0x54000121,
                  0x78787ac8, 0x51018508, 0x7100051f, 0x540000a8),
        0x1363c: (0x51000668, 0x52800033, 0x3100091f, 0x540000a3),
        0x1364c: (0x910006f7, 0x910212d6, 0x17ffffee, 0x2a1f03f3),
        0x13664: (0x2a1303e0,),
    }
    require(all(word(pe, pc+4*i) == op for pc, ops in checks.items() for i, op in enumerate(ops)),
            "different count guard")
    name = address(pe, 0x13580, 0x13584, 0)
    require(pe[name:name+10] == "boot\0".encode("utf-16le") and
            pe[0xbf594:0xbf598] == bytes(4), "different initial count or name")
    threshold = next(n for n in range(3) if scan_enabled(["boot_a"] * n))
    require(threshold == 2, "different suffix threshold")
    return dict(image_count=0, minimum_matching_entries_for_scan=threshold,
                distinct_suffixes_proven=False, runtime_count_verified=False)


def evidence(image):
    pe = application(image)
    review(pe)
    enumeration(pe)
    checks = {0xe5b8: 0xd63f0100, 0xe5c8: 0xb7f80280, 0xe630: 0x97fffac7,
              0xe634: 0x940003fa, 0xf61c: 0xaa0003f6, 0xe63c: 0xb4001556,
              0xe684: 0xb7f82600, 0xe688: 0x94001566, 0xeef0: 0x9400680a,
              0xea94: 0x94008fac, 0x13e48: 0xd65f03c0, 0x18954: 0xf940b108,
              0x18958: 0xd61f0100}
    require(all(word(pe, p) == op for p, op in checks.items()), "different ABL entry")
    full = local(pe, 0x13c20, 0x13e50, {}, {})
    cut = local(pe, 0x13c20, 0x13e50, {}, {}, {0x13e18})
    require({p for p in full if word(pe, p) == 0xd65f03c0} == {0x13e48}
            and 0x13e48 not in cut and 0x13e18 in cut, "snapshot call no longer required")
    tables = {0xed9c: targets(pe, 0xed9c, 0xed7c, 0xed80, 0xed84, 13)}
    paths = {}
    for key, decisions, expected in (
            ("lookup_nonerror", {0xe5c8: False}, (True, True, False)),
            ("lookup_error_helper_zero", {0xe5c8: True, 0xe63c: True}, (False, True, True)),
            ("lookup_error_helper_nonzero", {0xe5c8: True, 0xe63c: False}, (False, False, False))):
        seen = local(pe, 0xe3b8, 0xf5d0, decisions, tables)
        blocked = local(pe, 0xe3b8, 0xf5d0, decisions, tables, {0xe688})
        require(0xe5c8 in seen and (0xe688 in seen) == expected[0] and
                all((p in seen, p in blocked) == expected[1:] for p in (0xeef0, 0xea94)),
                "unexpected entry ordering")
        paths[key] = dict(enumeration=0xe688 in seen, fastboot=0xeef0 in seen,
                          fastboot_without_enumeration=0xeef0 in blocked,
                          normal_load_without_enumeration=0xea94 in blocked)
    # Also follow direct callees on the error arm, stopping before normal load
    # or current-slot publication. Check the other known enumeration call.
    tables.update({pc: targets(pe, pc, *spec) for pc, spec in SITES.items()})
    seen, unresolved = walk(pe, 0xe3b8, {0xe5c8: True}, tables=tables, stops={0xea94, 0x274e0})
    require(0x274e0 in seen and not seen & {0xe688, 0x24ac8, 0x13c20}
            and word(pe, 0x24ac8) == 0x97ffbc56, "different error arm")
    return dict(paths=paths, current_slot=count_guard(pe), snapshot_call_before_return=True,
                error_arm_unresolved_sites=len(unresolved),
                copy_success_verified=False, runtime_path_verified=False,
                persistent_write_ruled_out=False, native_boot_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("abl", type=Path)
    print(json.dumps(evidence(parser.parse_args().abl.read_bytes()), indent=2, sort_keys=True))
