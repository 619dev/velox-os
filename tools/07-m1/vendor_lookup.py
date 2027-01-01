# SPDX-License-Identifier: AGPL-3.0-only
"""Static partition lookup and pre-dispatch checks inside the pinned ABL."""
from command_registry import lookup
from device import require
from slot_fallback import branch_target, walk_text
from target.handoff import word


def before_chunks(pe, choices):
    seen, indirect = walk_text(pe, 0x20698, choices, end=0x21734, stops={0x20e88, 0x211d4},
                               nonreturn={0x147c}, follow_calls=False)
    require(min(seen) >= 0x20698 and not indirect, "unexpected pre-dispatch transfer")
    return seen


def review_lookup(pe, entries):
    erase = lookup(entries, b"erase:oplusreserve1")
    require(erase and erase[:2] == (0x25560, b"oplusreserve1"), "different erase handler")
    checks = {
        # Select one unit or iterate. Each unit has a count at +0x1800.
        0x20474: (0xa9000be1, 0xaa0003f3, 0x94002105, 0x97ffcd8e,),
        0x20498: (0x5283011c,),
        0x204b0: (0x7100011f, 0x1a9f113a, 0x1a89041b, 0x6b3a237f, 0x54000609,),
        0x204d0: (0xaa1f03f4, 0x9bbc6135, 0x52830009, 0x9bbc6108, 0x8b09011d, 0xb94003a8, 0xeb08029f, 0x54000202,),
        # Protocol lookup, compare at +0x38, step 24 bytes or return both pointers.
        0x204f0: (0xf9400328, 0x910043e2, 0xf94002a0, 0xaa1703e1, 0x94002112, 0xb7f800e0, 0xf9400be8,),
        0x20510: (0xaa1303e0, 0x9100e101, 0x97ff85f5, 0xb40000c0, 0x91000694, 0x910062b5, 0x17ffffef, 0x1100075a, 0x17ffffe3,),
        0x20534: (0xf94006a8, 0xf94003e9, 0xf9000128, 0xf94002a8, 0xf94007e9, 0xf9000128,),
        0x20580: (0xd28001d6, 0xf2f00016,),
        0x28948: (0xf9404d08, 0xd61f0100,),
        # Full UTF-16 comparison, including the terminating code unit.
        0x1cfc: (0xaa0103f3, 0xaa0003f4,),
        0x1d48: (0x6b08013f, 0x540000e1, 0x91000a94, 0x91000a73, 0x79400289, 0x79400268, 0x35ffff49, 0xaa1f03e9,),
        0x1d74: (0xcb080120,),
        # Sparse caller checks status, block interface, handle and capacity.
        0x20728: (0x9100c3e9,),
        0x20738: (0x9100c121, 0x9100e122, 0xaa0003f6, 0xf90023e8, 0x97ffff43, 0xaa0003f9, 0xb40001c0,),
        0x20788: (0xf94033f4,),
        0x20794: (0xb4000394, 0xf94037f5, 0xb4000595, 0xaa1403e0, 0x97ffcdce, 0xf9002fe0, 0xb4005a60, 0xf1006eff, 0x54000768,),
        # Capacity is (last block + 1) * block size, with overflow checks.
        0x13ef0: (0xf9400408, 0xf9400d09, 0xb100053f, 0x540004e0, 0xb9400d08, 0x91000529, 0x9bc87d2a, 0xb400072a,),
        0x13ff0: (0x9b087d20,),
        0x208a0: (0x2941a668, 0xaa0003f6, 0x9ba97d09, 0xeb00013f, 0x54000269,),
    }
    require(all(word(pe, pc+4*i) == op for pc, seq in checks.items()
                for i, op in enumerate(seq)), "different partition lookup")
    # Protocol failure or a nonmatching name cannot deliver the output pair.
    for pc, take in ((0x20504, True), (0x2051c, False)):
        seen, _ = walk_text(pe, 0x20454, {pc: take}, end=0x205d4,
                            nonreturn={0x147c}, follow_calls=False)
        require({pc, 0x20580} <= seen and 0x20534 not in seen, "lookup bypass")

    seen = before_chunks(pe, {})
    require({0x20748, 0x207a4, 0x20e88} <= seen, "missing sparse lookup")
    failures = {"lookup_error": (0x20750, False), "null_block_io": (0x20794, True),
                "null_handle": (0x2079c, True), "zero_capacity": (0x207ac, True),
                "oversized_image": (0x208b0, False)}
    for pc, take in failures.values():
        failed = before_chunks(pe, {pc: take})
        require({pc, 0x20784} <= failed and failed.isdisjoint({0x20e88, 0x211d4}), "failed lookup reached chunks")

    check_direct_edges(pe, seen, erase[0])
    return dict(name_comparison="exact_utf16", blocked_before_chunks=sorted(failures),
                direct_erase_handler_before_chunks=False, live_handle_verified=False)


def check_direct_edges(pe, seen, handler):
    # Only direct edges in this routine. Helpers and the host are out of scope.
    targets = {branch_target(pc, word(pe, pc), 26, 0) for pc in seen
               if word(pe, pc) & 0x7c000000 == 0x14000000}
    require(handler not in targets, "direct erase before chunks")
