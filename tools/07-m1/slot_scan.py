"""Read-only model of the pinned OTA's active boot entry scan. No device I/O."""
from collections import Counter
from itertools import product

from device import require


def review_scan(pe):
    from target.handoff import address, word
    # Both the current-slot publisher and CmdBoot's ClearUnbootable path
    # call the scan at 0x13684. The latter enters via a tail branch.
    anchors = {
        0x274e0: 0x97ffb025, 0x13594: 0x9400000f, 0x1359c: 0x540000e0,
        0x135a4: 0x94000038, 0x27504: 0x97ff6ac4, 0x27524: 0x97fffe57,
        0x25bc0: 0x94000a9a, 0x170a8: 0x940005e4, 0x170ac: 0xb4000260,
        0x18854: 0x17ffeb8c,
        # Two 6-byte UTF-16 suffixes, boot_a / boot_b lookup, offset 48.
        0x13698: 0x9400147e, 0x188b4: 0x52800c4b, 0x136a0: 0xb90013eb,
        0x136a4: 0xf90007e9, 0x136b0: 0xaa1f03f6, 0x136b4: 0xaa1f03f5,
        0x136bc: 0xf10032df, 0x136c0: 0x54000500, 0x136cc: 0x94000970,
        0x136d0: 0xb4000fc0, 0x136d4: 0x29462009, 0x136d8: 0xaa088129,
        0x15cb0: 0xb4000300, 0x15cc8: 0xb40002a0, 0x15d24: 0x97fff84b,
        # Bit 50 gates the unsigned 2-bit priority comparison. Ties skip.
        0x136dc: 0xb6900189, 0x136e0: 0xd3504518, 0x136e4: 0xeb15031f,
        0x136e8: 0x54000129, 0x13700: 0x97ffbdef, 0x13704: 0xaa1803f5,
        0x13708: 0xb50010c0, 0x1370c: 0x91001ad6, 0x13710: 0x17ffffeb,
        # Empty result: test A, conditionally store 0x3f at byte 54,
        # then call the same table updater after a successful suffix copy.
        0x137b4: 0x9400097b, 0x15dbc: 0x1a9f17e0, 0x137c0: 0x54000ac1,
        0x137c8: 0x94000931, 0x137d0: 0x29465c08, 0x137d8: 0xd2e00889,
        0x137e0: 0xd35046f6, 0x137e4: 0xea09011f, 0x137e8: 0x54000c41,
        0x137ec: 0x92490108, 0x137f0: 0xaa160108, 0x137f4: 0xb5000be8,
        0x1383c: 0x528007e8, 0x13844: 0x3900daa8, 0x13878: 0x97ffbd91,
        0x13880: 0xb4000f20, 0x13a64: 0x52800020, 0x13a6c: 0x94000164,
        # Entry name starts at +56. Load the attribute high word at +52,
        # extract bits 19..21 (attribute bits 51..53), format and publish.
        0x27400: 0xb85fc2a9, 0x27418: 0x53135523, 0x2741c: 0x97ff78e2, 0x27450: 0x97fffe8c,
        # Fastboot's yes/no values for successful and unbootable.
        0x27278: 0x297f22a9, 0x27298: 0xf24a011f, 0x2729c: 0x9a800138,
        0x27340: 0x297f22a9, 0x2735c: 0xf249011f, 0x27360: 0x9a800138,
    }
    require(all(word(pe, pc) == op for pc, op in anchors.items()), "different active slot scan")
    for pc, reg, text in ((0x13580, 0, "boot"), (0x28628, 0, "boot"),
                          (0x18890, 9, "_a\0_b"), (0x15d10, 0, "boot_a"), (0x15d1c, 0, "boot_b")):
        require(pe.startswith((text + "\0").encode("utf-16le"), address(pe, pc, pc+4, reg)),
                "unexpected slot lookup")
    for pc, reg, name in ((0x271a4, 28, b"slot-retry-count:"), (0x27408, 2, b"%llu"),
                          (0x2750c, 0, b"current-slot"), (0x27248, 22, b"slot-successful:"),
                          (0x2730c, 20, b"slot-unbootable:"), (0x2727c, 0, b"yes"),
                          (0x27290, 9, b"no"), (0x27344, 0, b"yes"), (0x27354, 9, b"no")):
        require(pe.startswith(name + b"\0", address(pe, pc, pc+4, reg)), "unexpected slot property")


def scan(a, b):
    """Attribute bits 48..55 only. Assume both lookups and suffix copies succeed."""
    require(all(type(x) is int and 0 <= x <= 255 for x in (a, b)), "invalid attribute byte")
    selected, best = None, 0
    for slot, flags in (("a", a), ("b", b)):
        priority = flags & 3
        if flags & 4 and priority > best:
            selected, best = slot, priority
    if selected is None:
        return "initialize-a" if (a & 0xc7) == 0 else "no-candidate"
    return selected


def observed_scan(fast):
    # Only project the two recorded booleans. The current-slot observation
    # is a separate constraint, never a read of the live partition table.
    def values(slot):
        high = 0
        for field, mask in (("successful", 64), ("unbootable", 128)):
            value = fast[f"slot-{field}:{slot}"]
            require(value in ("yes", "no"), "missing slot flags")
            if value == "yes":
                high |= mask
        return range(high, high + 64)

    counts = Counter(scan(a, b) for a, b in product(values("a"), values("b")))
    require(fast["current-slot"] == "b" and counts["b"] > 0, "inconsistent current slot")
    return dict(attribute_byte_offset=54, shared_selector=True, synthetic_pairs=sum(counts.values()),
                outcomes={key: counts[key] for key in ("a", "b", "no-candidate", "initialize-a")},
                matching_current_slot=counts["b"], unchanged_table_since_query_verified=False)
