# SPDX-License-Identifier: AGPL-3.0-only
"""Model explicit Fastboot slot changes in memory. Never issue a device command."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct

from boot_selection import application
from device import require
from gpt_backup import load, replay_unit
from rehearse import record
from slot_extents import OLDER, read_manifest
from slot_scan import scan
from slot_return_loopback import check
from target.handoff import address, word
from target.slot_score import applications


def review(pe, old):
    # Only the two applications pinned by applications() and application().
    delta = 0 if old else 0x450
    entry, handler, request, final, setter = (
        (0x98530, 0x2010c, 0x203d0, 0x20514, 0xd7d0) if old else
        (0x9a7c8, 0x21988, 0x21c4c, 0x21d90, 0xd6c4))
    name, function = struct.unpack_from("<QQ", pe, entry)
    require(function == handler and pe.startswith(b"set_active\0", name), "different command")

    def branch(pc, target, link=True):
        op = (0x94000000 if link else 0x14000000) | (((target-pc)//4) & 0x3ffffff)
        require(word(pe, pc) == op, "different update branch")

    require(word(pe, request) == 0x52800021 and word(pe, final) == 0x52800060, "different request")
    branch(request+4, 0x15a84+delta)
    branch(final+4, 0x13bac+delta)
    # Forced activation clears successful/unbootable, sets priority, active and all retries.
    # The peer retains bits 3..7 and gets priority 2 with active cleared.
    checks = {
        0x15af0: (0x2a0103f6,),
        0x15bdc: (0x29c62408, 0xaa098108, 0x12001ec9, 0xf24a011f, 0x9248f908, 0x7a401924,
                  0xb2501508, 0x9248f509, 0x9a890108, 0xd360fd09, 0x29002408, 0xaa1503e0,
                  0x97ffff0c, 0xb4000920, 0x29c62408, 0xd3607d29, 0x924df129, 0xb24f0129, 0x94000ab1),
        0x186e8: (0xd360fd29, 0x29002408, 0x52800020),
        0x16078: (0x52800202,), 0x1608c: (0x52800202,), 0x160a0: (0x52800202,),
        0x16104: (0x9400099c,), 0x16138: (0xb4000c00,), 0x16158: (0x94000926, 0xb5000d40),
        0x161a4: (0x52800028, 0x14000056),
        0x162fc: (0x52800048, 0xb90017e8, 0x910053e0, 0x2a1f03e1),
        0x16310: (0x52800040, 0x97fff626, 0xf94007e0, 0x94000071, 0xaa1f03f4),
        0x16550: (0x924df94a,), 0x16570: (0x320e014a,), 0x16584: (0x52800020,),
    }
    for pc, ops in checks.items():
        require(all(word(pe, pc+delta+i*4) == op for i, op in enumerate(ops)), f"changed path {pc:x}")
    for pc in (0x186f4, 0x16594):
        branch(pc+delta, 0x13bac+delta, False)
    for pc, slot in ((0x16128, "b"), (0x185f4, "a")):
        require(pe.startswith(("_"+slot+"\0").encode("utf-16le"), address(pe, pc+delta, pc+delta+4, 1)),
                "different slot comparison")
    branch(0x1630c+delta, setter)
    branch(0x18778+delta, setter, False)
    require(struct.unpack_from("<3I", pe, setter+0x1cc) == (0xf9400c08, 0xb9400261, 0xd63f0100),
            "different UFS callback")


def baseline(snapshots):
    # Track type equality, not GUID values. Duplicate unsuffixed names across units are allowed.
    entries = {}
    for unit, item in snapshots.items():
        for name, (idx, flags, _) in replay_unit(**item).items():
            value = (flags >> 48) & 255
            require(bool(value & 4) == name.endswith("_b"), "unexpected active bits")
            if not name.endswith(("_a", "_b")):
                continue
            require(name not in entries, "ambiguous slot entry")
            start = (idx-1)*128
            entries[name] = unit, value, item["chunks"][2][start:start+16]
    require(len(entries) == 84 and all(k[:-2]+"_a" in entries and k[:-2]+"_b" in entries
                                      for k in entries), "incomplete pairs")
    require(all(entries[n][1] == v for n, v in record("installed-firmware")["gpt"]["attribute_bytes"].items()),
            "different backup flags")
    return {k: (u, value, k[-1] if kind != entries[k[:-1]+"a"][2] else "a")
            for k, (u, value, kind) in entries.items()}


def selected(rows):
    return scan(rows["boot_a"][1], rows["boot_b"][1])


def change(rows, lun, target, *, setter_ok=True):
    require(target in ("a", "b") and (selected(rows), lun, target) in (("a", 1, "b"), ("b", 2, "a")),
            "not a consistent opposite-slot transition")
    peer = "b" if target == "a" else "a"
    work = rows.copy()
    for suffix in (target, peer):
        key = "boot_"+suffix
        unit, flags, kind = rows[key]
        work[key] = unit, 0x3f if suffix == target else (flags & 0xf8) | 2, kind
    require(selected(work) == target, "boot entry selection failed")
    # Successful complete passes only. Each checkpoint models a possible stop between calls.
    yield "boot_flags", work.copy(), lun
    if setter_ok:
        lun = 1 if target == "a" else 2
    yield "ufs", work.copy(), lun
    for name, (unit, flags, _) in rows.items():
        other = name[:-1]+("b" if name.endswith("_a") else "a")
        work[name] = unit, work[name][1], rows[other][2]
    yield "types", work.copy(), lun
    for name, (unit, flags, kind) in work.items():
        work[name] = unit, (flags & ~4) | (4 if name[-1] == target else 0), kind
    yield "active", work, lun


def checkpoint(original, rows, lun):
    slot = selected(rows)
    require(slot in ("a", "b"), "ambiguous boot flags")
    different = Counter()
    for k, (unit, flags, kind) in rows.items():
        expected = k[:-1]+("a" if k.endswith("_b") else "b") if slot == "a" else k
        if kind != original[expected][2]:
            different["types"] += 1
        if bool(flags & 4) != (k[-1] == slot):
            different["active"] += 1
    return dict(slot=slot, lun_matches=lun == (1 if slot == "a" else 2),
                active_mismatches=different["active"], type_mismatches=different["types"])


def simulate(original):
    require(selected(original) == "b" and original["boot_b"][1] & 0xc0 == 0x40, "not successful B")
    state, lun = original, 2
    report = {}
    for slot in "ab":
        report[slot] = {}
        # The next instruction sets the mode argument, overwriting the setter status.
        # Model a failed callback that leaves the old boot LUN unchanged.
        _, failed, unchanged = list(change(state, lun, slot, setter_ok=False))[-1]
        for phase, state, lun in change(state, lun, slot):
            report[slot][phase] = checkpoint(original, state, lun)
        require(failed == state and unchanged != lun, "failure not distinguishable by boot LUN")
        report[slot]["setter_failed"] = checkpoint(original, failed, unchanged)
        require(report[slot]["active"] == dict(slot=slot, lun_matches=True, active_mismatches=0,
                                               type_mismatches=0), "inconsistent final selection")
    changed = sorted(k for k in original if original[k] != state[k])
    require(changed == ["boot_a", "boot_b"], "unexpected residual differences")
    # Counterfactual states at the manual Fastboot return, before automatic fallback.
    # Do not predict the number of physical attempts the firmware permits.
    for retries in range(8):
        _, alternate, alt_lun = list(change(original, 2, "a"))[-1]
        unit, flags, kind = alternate["boot_a"]
        alternate["boot_a"] = unit, (flags & ~0x38) | retries << 3, kind
        _, restored, boot_lun = list(change(alternate, alt_lun, "b"))[-1]
        require(boot_lun == 2 and restored["boot_b"] == state["boot_b"] and
                restored["boot_a"][1] == (retries << 3 | 2), "unexpected retry dependence")
    return dict(pairs=len(original)//2, phases=report, changed_after_return=changed,
                synthetic_a_retry_states=8, setter_failure_can_leave_same_gpt=True,
                returned_b_successful=bool(state["boot_b"][1] & 64),
                returned_b_retries=(state["boot_b"][1] >> 3) & 7,
                returned_a_unbootable=bool(state["boot_a"][1] & 128),
                assumes_complete_pair_swaps=True, assumes_successful_callbacks=True,
                automatic_fallback_verified=False, phone_contacted=False, device_restore_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("older", "current_abl", "gpt"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    review(applications(args.older, read_manifest(args.older, OLDER))[0], True)
    review(application(args.current_abl.read_bytes()), False)
    require(record("ufs-snapshot")["boot_lun_enabled"] == 2, "different boot LUN")
    result = simulate(baseline(load(args.gpt.resolve())))
    result["sdk_loopback"] = check()
    print(json.dumps(result, indent=2))
