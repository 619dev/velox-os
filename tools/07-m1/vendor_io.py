# SPDX-License-Identifier: AGPL-3.0-only
"""Trace vendor block I/O before the OnePlus 12 kernel handoff. Offline only."""
import argparse
import json
from pathlib import Path

from boot_selection import application, review
from device import require
from slot_fallback import decisions, walk
from slot_origin import local
from slot_tables import SITES, targets
from target.handoff import address, word
from vendor_buffer import evidence as buffer_evidence
from vendor_faults import evidence as fault_evidence


def review_io(pe):
    # The same partition, buffer and block selector are passed to both calls.
    checks = {
        0x1b174: (0x910023f4,), 0x1b180: (0x94000350, 0x9a880133, 0x910023e0,
                                       0xaa1303e1, 0x94000341, 0xb4000240),
        0x1bec0: (0x52809148, 0x72001c1f, 0x528467c9),
        0x1be94: (0x52800022, 0x2a1f03e4, 0x17fffbdc),
        0x1b1dc: (0x91003a94,), 0x1b290: (0xaa1403e0, 0x52800181, 0x2a1f03e2, 0x97ffae1f),
        0x1b2a8: (0x910023e0, 0x528001c2, 0x97ffa3d2),
        0x1b2bc: (0x910023e0, 0xaa1303e1, 0x52800022, 0x52800024, 0x97fffed0),
        # w4 selects the I/O operation, w2 supplies the number of media blocks.
        0x1ae20: (0x2a0203f5, 0xaa0103f4, 0xaa0003f3), 0x1ae3c: (0x2a0403f6,),
        0x1ae60: (0x97ffbf21, 0xb4000460),
        0x1ae6c: (0x72001edf, 0x5280040a, 0x5280030b, 0x9a8a016a, 0xaa1403e2,
                  0xaa1303e4, 0xf9400408, 0xb9400d09, 0xb9400101, 0xf86a6808,
                  0x1b157d23, 0xd63f0100),
        0x1aef8: (0x7100051f, 0x54fffb60, 0x350002a8),
    }
    require(all(word(pe, pc+4*i) == op for pc, ops in checks.items() for i, op in enumerate(ops)),
            "different vendor block operations")
    part = address(pe, 0x1becc, 0x1bed0, 3)
    require(part == address(pe, 0x1b2b4, 0x1b2b8, 3) and
            pe.startswith("oplusreserve1\0".encode("utf-16le"), part), "different vendor partition")
    require(pe.startswith(b"abl oplusreserve1 write error", address(pe, 0x1b30c, 0x1b310, 1)),
            "different write diagnostic")


def read_outcomes(pe):
    outcomes = {}
    for name, zero in (("success", True), ("nonzero", False)):
        choices = {0x1b194: zero}
        def path(*stops):
            return local(pe, 0x1b15c, 0x1b348, choices, {}, stops)

        seen = path()
        require({0x1b190, 0x1b194, 0x1b290, 0x1b2cc, 0x1b340} <= seen and
                (0x1b1d0 in seen) == (not zero) and
                0x1b2cc not in path(0x1b190) and 0x1b340 not in path(0x1b2cc),
                "different read/write ordering")
        outcomes[name] = dict(write_helper_reachable=True, return_without_write_helper=False)
    return outcomes


def dispatch(pe):
    # A call to the helper is not proof that a media callback ran.
    result = {}
    for name, choices, expected in (
            ("zero_matches", {0x1ae64: True, 0x1aefc: False, 0x1af00: False}, False),
            ("one_match", {0x1ae64: True, 0x1aefc: True}, True),
            ("multiple_matches", {0x1ae64: True, 0x1aefc: False, 0x1af00: True}, False),
            ("lookup_nonzero", {0x1ae64: False}, True)):
        seen = local(pe, 0x1ae0c, 0x1afc8, choices, {})
        require(0x1afc0 in seen and (0x1ae98 in seen) == expected, "different media dispatch")
        result[name] = 0x1ae98 in seen
    return result


def evidence(image):
    pe = application(image)
    review(pe)
    review_io(pe)
    anchors = {0x25c8c: 0x97ff840e, 0xee4c: 0x97ffdf9e, 0x819c: 0x94002299,
               0x8a64: 0x9400fd9f, 0x124dc: 0x9400f7a6, 0x1257c: 0xf9006100,
               0x12e54: 0xaa1f03f5, 0x5039c: 0x97fffbb6, 0x503a0: 0x97ff2b6f}
    require(all(word(pe, pc) == op for pc, op in anchors.items()), "different handoff")
    tables = {pc: targets(pe, pc, *spec) for pc, spec in SITES.items()}
    # Cut one call at a time. Keep early exits, including error returns.
    for root, end, call, later in ((0x6cc4, 0x8ef0, 0x819c, {0x8a64}),
                                   (0x10c00, 0x1319c, 0x124dc, {0x1257c, 0x12e54})):
        full = local(pe, root, end, {}, tables)
        cut = local(pe, root, end, {}, tables, {call})
        require(later <= full and call in cut and not later & cut, "different argument preparation")
    choices = decisions(251, 119)
    for stop in (None, 0x25c8c, 0x819c, 0x124dc, 0x503a0):
        seen, _ = walk(pe, 0x25afc, choices, tables=tables, stops=() if stop is None else (stop,))
        require((stop is None or stop in seen) and (0x1b2cc in seen) == (stop is None)
                and (stop is not None or 0x1ae98 in seen), "different temporary boot path")
    calls = dispatch(pe)
    return dict(partition="oplusreserve1", requested_blocks=1, shared_handoff=True,
                buffer_model=buffer_evidence(pe),
                read_result=read_outcomes(pe), media_call_reachable=calls,
                paired_io=fault_evidence(pe, calls),
                write_helper_before_argument_copy=True,
                actual_write_verified=False, persistent_write_ruled_out=False,
                native_boot_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("abl", type=Path)
    print(json.dumps(evidence(parser.parse_args().abl.read_bytes()), indent=2, sort_keys=True))
