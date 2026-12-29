"""Offline checks of the pinned ABL's mode-1 table update. No block device I/O."""
from itertools import product

from device import require
from slot_scan import scan


def review_update(pe):
    from target.handoff import address, word

    # The enumeration snapshot, comparison and both per-entry cursors must
    # refer to the same pair of RAM tables.
    working = address(pe, 0x14024, 0x14028, 0)
    reference = address(pe, 0x14034, 0x14038, 1)
    require(working == address(pe, 0x13e10, 0x13e14, 1) == address(pe, 0x141bc, 0x141c0, 26)
            and reference == address(pe, 0x13e04, 0x13e08, 0) == address(pe, 0x141b4, 0x141b8, 29)
            and working + 0x8400 <= reference, "different table snapshot or cursors")
    checks = {
        # Enumeration copies 128 bytes per successful lookup, appends LUN,
        # then snapshots all 256 in-memory records via the same copy service.
        0x13d2c: 0x52801002, 0x13d30: 0x94001309, 0x13dd8: 0xb9008374,
        0x13e0c: 0x52908002, 0x13e18: 0x940012cf, 0x18954: 0xf940b108,
        0x18958: 0xd61f0100, 0x18b40: 0x52800020, 0x1401c: 0xb90083e0,
        # Read each copy and reset the no-change flag on each pass.
        0x14150: 0x2a1f03fc, 0x14174: 0x71000b9f, 0x14178: 0x54002260,
        0x1418c: 0xf9400f4a, 0x141a0: 0xd63f0140, 0x141a4: 0xb7f82320,
        0x141e4: 0x52800028, 0x141ec: 0xb90063e8, 0x14200: 0x34000968,
        0x1422c: 0xb9408348, 0x14238: 0x54000f88, 0x1423c: 0x54000ea1,
        # Mode 1 skips type replacement. Nonzero media type prefix requires
        # a matching 16-byte type before the 64-bit attribute comparison.
        0x1426c: 0x36080228, 0x142b4: 0x36000ac8, 0x142b8: 0xb9400308,
        0x142bc: 0x34000628, 0x142c0: 0x940011e7, 0x142c4: 0xb40005e0,
        0x18a64: 0x52800202, 0x18a68: 0x14000059, 0x1439c: 0x2946274a,
        0x143b0: 0xeb08017f, 0x143b4: 0x540002c0, 0x143c0: 0xb90063ff,
        0x14408: 0x290623a9, 0x1440c: 0x91020318, 0x14414: 0x9102135a,
        0x14418: 0x910213bd, 0x14430: 0xb94063e8, 0x14434: 0x350008c8,
        # Entry array size, two CRC results, Block I/O write, loop and flush.
        0x14474: 0x9bb87f28, 0x14478: 0xf140211f, 0x1447c: 0x54001128,
        0x1449c: 0x94001155, 0x144a0: 0xb5000d80, 0x144e4: 0x94001143,
        0x144e8: 0xb5000b40, 0x14518: 0xf9401348, 0x14540: 0xd63f0100,
        0x14548: 0xb7f80d60, 0x14550: 0x1100079c, 0x14568: 0x17ffff03,
        0x145c4: 0xf9401748, 0x145cc: 0xd63f0100,
    }
    require(all(word(pe, pc) == op for pc, op in checks.items()), "different table update path")


def write_candidates(working, reference, selected, primary, backup):
    """Synthetic populated entries on one LUN, already paired by position.

    Tuples contain only (type GUID, attributes). Assume valid headers and
    successful services. Reject ambiguous alignment instead of inferring safety.
    """
    count = len(working)
    require(type(selected) is int and 0 <= selected < count <= 256, "invalid selected entry")
    for table in (working, reference, primary, backup):
        require(len(table) == count, "unequal entry counts")
        for guid, flags in table:
            require(type(guid) is bytes and len(guid) == 16 and any(guid[:4])
                    and type(flags) is int and 0 <= flags < 1 << 64, "unsupported entry")
    desired = list(working)
    guid, flags = desired[selected]
    desired[selected] = guid, flags & ~(1 << 55)
    if desired == list(reference):
        return dict(comparison_exit=True, write_candidates=[], flush_reached=False)
    candidates = []
    for name, table in (("primary", primary), ("backup", backup)):
        require(all(a[0] == b[0] for a, b in zip(desired, table)), "unpaired partition types")
        if any(a[1] != b[1] for a, b in zip(desired, table)):
            candidates.append(name)
    return dict(comparison_exit=False, write_candidates=candidates, flush_reached=True)


def update_evidence(pe, fast):
    review_update(pe)
    require(fast["slot-successful:a"] == fast["slot-unbootable:a"] == "yes"
            and fast["slot-successful:b"] == "yes" and fast["slot-unbootable:b"] == "no"
            and fast["current-slot"] == "b", "changed Fastboot constraints")
    # Only the attribute byte varies. All other bytes are held equal.
    matched = 0
    for a, b in product(range(192, 256), range(64, 128)):
        if scan(a, b) != "b":
            continue
        entries = [(b"A"*16, a << 48), (b"B"*16, b << 48)]
        require(write_candidates(entries, entries, 1, entries, entries)["comparison_exit"],
                "fresh snapshot diverged")
        matched += 1
    # Hold boot_b fixed. An unrelated entry differs from the RAM snapshot.
    entries = [(b"A"*16, 0xc0 << 48), (b"B"*16, 0x47 << 48)]
    current = entries + [(b"C"*16, 1)]
    prior = entries + [(b"C"*16, 0)]
    cases = {}
    for key, first, second in (("neither", current, current), ("primary", prior, current),
                               ("backup", current, prior), ("both", prior, prior)):
        cases[key] = write_candidates(current, prior, 1, first, second)
    return dict(mode=1, snapshot_bytes=33792, fresh_snapshot_equal_exits=matched,
                unrelated_attribute_drift=cases, live_media_observed=False,
                snapshot_freshness_verified=False, physical_write_verified=False)
