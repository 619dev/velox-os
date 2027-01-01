# SPDX-License-Identifier: AGPL-3.0-only
"""Offline offset checks for the pinned OnePlus 12 ABL. No image generation or device I/O."""
import argparse
import json
from pathlib import Path

from boot_selection import application
from command_registry import lookup, registration
from device import require
from slot_fallback import walk_text
from slot_origin import local
from slot_tables import ordered_targets
from target.handoff import word
from vendor_buffer import UFS_BLOCK


def placement(media, chunk, skipped, capacity):
    """Model a leading skip and one data block. Accept only the backed-up range."""
    require(all(type(x) is int for x in (media, chunk, skipped, capacity))
            and media in (512, 4096) and 0 < chunk < 2**32 and chunk % media == 0
            and 0 < skipped < 2**32-1 and 0 < capacity < 2**50 and capacity % media == 0,
            "invalid geometry")
    require((skipped+1)*chunk <= capacity, "range outside partition")
    first = skipped * (chunk // media)
    require(first == UFS_BLOCK and chunk == media, "range differs from backup")
    return first * media


def review_paths(pe):
    entries = registration(pe)
    for commands in (entries[:22], entries):
        match = lookup(commands, b"flash:oplusreserve1")
        require(match and match[:2] == (0x23e10, b"oplusreserve1"), "unexpected handler")
    # The ordinary and sparse paths separate at the magic comparison. Stop
    # before the shared completion path, without resolving protocol callbacks.
    for ordinary, call in ((True, 0x2476c), (False, 0x24a30)):
        seen, _ = walk_text(pe, 0x23e10, {0x241bc: ordinary}, end=0x9a000,
                            stops={0x25330}, nonreturn={0x147c}, follow_calls=False)
        require(seen & {0x2476c, 0x24a30} == {call}, "different format dispatch")
    for start, end, call, setup in ((0x2796c, 0x27c20, 0x27a4c, 0x27a40),
                                    (0xba24, 0xbacc, 0xba3c, 0xba38),
                                    (0xb66c, 0xba24, 0xb7f0, 0xb7e4)):
        full = local(pe, start, end, {}, {})
        cut = local(pe, start, end, {}, {}, {setup})
        require(call in full and setup in cut and call not in cut, "unexpected writer argument path")
    cases = ordered_targets(pe, 0x20e88, 0x20e6c, 0x20e70, 0x20e74, 4)
    require(cases == [0x20e8c, 0x20ee8, 0x20f50, 0x20f6c], "different chunk dispatch")
    for case, writes in ((cases[2], set()), (cases[0], {0x20ec4}), (cases[1], {0x2107c})):
        seen = local(pe, 0x20698, 0x21734, {}, {0x20e88: {case}})
        require({case, 0x2116c, 0x211d4} <= seen and seen & {0x20ec4, 0x2107c} == writes,
                "different write or flush path")


def evidence(image):
    pe = application(image)
    review_paths(pe)
    checks = {
        # Non-sparse fallback: x2 is zero through the wrapper.
        0x241a0: (0x529fe755,), 0x241a8: (0x72bda4d5,),
        0x241b4: (0xb9400288, 0x6b15011f, 0x54000d61),
        0x2476c: (0x94000c80,), 0x27a40: (0xaa1f03e2, 0xaa1503e3, 0xaa1903e4, 0x97ff8ff6),
        0xba38: (0x94000214, 0x97ffff0c), 0xc288: (0x91002108, 0xf9400108, 0xf90007e8, 0xd65f03c0),
        # Zero cursor, expanded size bound and media blocks per sparse block.
        0x24a30: (0x97ffef1a,), 0x206b8: (0x6f00e400,), 0x206cc: (0xad0183e0,),
        0x208a0: (0x2941a668, 0xaa0003f6, 0x9ba97d09, 0xeb00013f, 0x54000269),
        0x2090c: (0xf9400689, 0xb9400d29, 0x1ac90917, 0x1b09a2e8, 0x34000708),
        0x20c88: (0xb94037f8, 0x2a1f03e9, 0x2a1803fa),
        0x20e30: (0xb94007a9, 0x2a1a03e8, 0xb9400e60, 0x2a1a03fc, 0x8b08012a,
                  0x9ba07d3a, 0x9b007d49, 0xeb16013f, 0xf9001ffa, 0x54002788),
        0x20e60: (0x794003a9, 0x1299580a, 0x0b0a0129),
        # Skip advances w24. Data passes cursor * ratio in x2 and byte count in x3.
        0x20f50: (0xb94007a8, 0x2b1c011f, 0x54003142, 0x0b1c0118, 0x2a1803fa,
                  0xb90037f8, 0x1400007e),
        0x20eb0: (0x9ba87ee2, 0xaa1403e0, 0xaa1503e1, 0xaa1a03e3, 0xf90027e2, 0x97ffa9ea),
        0x20edc: (0x0b1c0118, 0x8b1a0084, 0x1400001f),
        0x21160: (0xb94027e9, 0xaa0403fd, 0x11000529, 0x17fffeca),
        0x211c0: (0xb9401268, 0x6b08031f, 0x54001081, 0xf9401688, 0xaa1403e0, 0xd63f0100),
        # Aligned block writer, first iteration.
        0xb6a4: (0xaa0303f4, 0xaa0003f6, 0xaa0203f5),
        0xb7d4: (0xf94012c9, 0x9a9d3399, 0xcb1c0304, 0xaa1603e0, 0xaa1503e2,
                 0xaa1903e3, 0xb9400101, 0xd63f0120),
    }
    require(all(word(pe, pc+4*i) == op for pc, ops in checks.items() for i, op in enumerate(ops)),
            "unexpected block placement")
    offsets = {str(size): placement(size, size, UFS_BLOCK, (UFS_BLOCK+1)*size)
               for size in (512, 4096)}
    return dict(ordinary_first_block=0, modeled_sparse_byte_offsets=offsets,
                skip_reaches_block_writer=False, partition_accepted_verified=False,
                other_writes_excluded=False, device_restore_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("abl", type=Path)
    print(json.dumps(evidence(parser.parse_args().abl.read_bytes()), sort_keys=True, indent=2))
