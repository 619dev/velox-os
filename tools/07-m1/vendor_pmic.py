# SPDX-License-Identifier: AGPL-3.0-only
"""Bound successful PmicDxe string updates to the UFS candidate. No hardware access."""
import argparse
import json
from pathlib import Path

from device import require
from slot_fallback import walk_text
from target.handoff import address, word
from target.reset_reason import module, PMIC
from vendor_buffer import PREFIX, UFS_BLOCK


def bounds(records):
    covered = set()
    for block, start, length in records:
        require(all(type(v) is int for v in (block, start, length)) and block >= 0
                and start >= 0 and length > 0 and start+length <= 4096, "invalid PMIC range")
        if block == UFS_BLOCK:
            covered.update(range(start, start+length))
    return dict(prefix_bytes=len(covered & set(range(len(PREFIX)))),
                tail_bytes=len(covered - set(range(len(PREFIX)))))


def review(pe):
    checks = {
        # Same block callback wrapper. w4 selects read (+24) or write (+32).
        0x8dc8: (0x2a0203f5, 0xaa0103f4, 0xaa0003f3),
        0x8de8: (0x2a0403f6,),
        0x8e00: (0x72001edf, 0x52800409, 0x5280030a, 0x9a890149, 0xaa1403e2, 0xaa1303e4),
        0x8e18: (0xf9400408, 0xf8696809, 0xb9400d0a, 0xb9400101, 0x1b157d43, 0xd63f0120),
        # Bounded string copy rejects length >= capacity, then copies through NUL.
        0xd25c: (0xeb01007f, 0x540000a3, 0xeb01015f, 0x54000063, 0x91000d08, 0x14000019),
        0xd274: (0xeb03015f, 0x9a833148),
        0xd2b0: (0xb40000e8, 0x39400049, 0x340000a9, 0x91000442, 0xf1000508),
        0xd2c4: (0x38001409, 0x54ffff61, 0xaa1f03e8, 0x3900001f, 0xaa0803e0),
        # KPOC flag. The block pointer is sp+8 in both calls.
        0x8ee4: (0x940006c2,),
        0x8eec: (0x2a0003f4,),
        0x8f6c: (0x72001e9f, 0x52809148, 0x528467c9, 0xb0000143, 0x9a880133, 0x91078863),
        0x8f84: (0x910023e0, 0xaa1303e1, 0x52800022, 0x2a1f03e4, 0x910023f4, 0x97ffff85, 0xb4000460),
        0x902c: (0x91003a80, 0x9115dc42, 0x52800181, 0x52800183, 0x94001068),
        0x9044: (0x910023e0, 0x91078863, 0xaa1303e1, 0x52800022, 0x52800024, 0x52800034, 0x97ffff54),
        # Battery information uses a different pair of block numbers.
        0x90c0: (0x910023f5,),
        0x90d0: (0x94000647, 0x5280a348, 0x72001c1f, 0x5284dc49, 0x90000143, 0x9a880134),
        0x90ec: (0x910023e0, 0xaa1403e1, 0x52800022, 0x2a1f03e4, 0x97ffff2c, 0xb40000a0),
        0x9114: (0x910c3aa0, 0x52800801, 0xaa1303e2, 0x52800803, 0x9400102e),
        0x912c: (0x910023e0, 0x91078863, 0xaa1403e1, 0x52800022, 0x52800024, 0x97ffff1b),
        # High temperature flag.
        0x9218: (0x910023f5,),
        0x9228: (0x940005f1,),
        0x9230: (0x2a0003f3,),
        0x9240: (0x72001e7f, 0x52809148, 0x528467c9, 0x90000143, 0x9a880134, 0x91078863),
        0x9258: (0x910023e0, 0xaa1403e1, 0x52800022, 0x2a1f03e4, 0x97fffed1, 0xb40000a0),
        0x9280: (0x52800141, 0xf0000122, 0x910892a0, 0x911b5042, 0xaa0103e3, 0x94000fd2),
        0x929c: (0x910023e0, 0x91078863, 0xaa1403e1, 0x52800022, 0x52800024, 0x97fffebf),
    }
    require(all(word(pe, pc+4*i) == op for pc, seq in checks.items()
                for i, op in enumerate(seq)), "unreviewed PMIC operations")
    for page, add, value in ((0x9028, 0x9030, b"allow_kpoc\0"), (0x9284, 0x928c, b"xbl_temp\0")):
        require(pe.startswith(value, address(pe, page, add, 2)), "different PMIC flag")
    records = []
    for read, write, branch, copy, ret, selector, offset, size_pc in (
            (0x8f98, 0x905c, 0x8f9c, 0x903c, 0x9024, 0x8f70, 0x902c, 0x9034),
            (0x90fc, 0x9140, 0x9100, 0x9124, 0x9188, 0x90d4, 0x9114, 0x9118),
            (0x9268, 0x92b0, 0x926c, 0x9294, 0x92f8, 0x9244, 0x9288, 0x9280)):
        for success in (True, False):
            seen, _ = walk_text(pe, read, {branch: success}, end=0x30000,
                                follow_calls=False, nonreturn={0x10d0})
            require(ret in seen and seen & {copy, write} == ({copy, write} if success else set()),
                    "unexpected PMIC read failure handling")
        block = (word(pe, selector) >> 5) & 0xffff
        start = (word(pe, offset) >> 10) & 0xfff
        # Use destination capacity as a conservative bound, including NUL.
        limit = (word(pe, size_pc) >> 5) & 0xffff
        records.append((block, start, limit))
    for page in (0x8f78, 0x9040, 0x90e0, 0x9128, 0x924c, 0x9298):
        require(pe.startswith("oplusreserve1\0".encode("utf-16le"), address(pe, page, page+8, 3)),
                "different PMIC partition")
    return dict(nonzero_storage_selector=records, candidate_bounds=bounds(records),
                full_stable_reads_assumed=True, failed_read_reaches_write=False,
                runtime_execution_verified=False, all_writers_identified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("volume", type=Path, help="first decompressed UEFI volume")
    volume = parser.parse_args().volume.read_bytes()
    print(json.dumps(review(module(volume, 0x1e90c0, 0x43000, "PmicDxe", PMIC)),
                     sort_keys=True, indent=2))
