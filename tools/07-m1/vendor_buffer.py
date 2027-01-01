# SPDX-License-Identifier: AGPL-3.0-only
"""Bound the vendor write buffer on the reviewed ABL, without executing firmware."""
from device import require
from target.handoff import address, word

UFS_BLOCK = 1162
PREFIX = b"oplus_charge\0O" + bytes(12)


def replay(size, supplied):
    """Synthetic contiguous read, including a callback leaving the buffer untouched."""
    require(type(size) is int and size in (512, 4096) and type(supplied) is bytes
            and len(supplied) <= size, "unsupported synthetic block")
    buffer = bytearray(4096)
    buffer[:len(supplied)] = supplied
    # Two 8-byte stores starting at the beginning and ending at the end
    # of each short range. The overlap is intentional.
    for start, data in ((14, bytes(12)), (0, PREFIX[:14])):
        end = start + len(data)
        buffer[start:start+8] = data[:8]
        buffer[end-8:end] = data[-8:]
    return bytes(buffer[:size])


def evidence(pe):
    # Called after vendor_io.review_io checks both calls and the block selector.
    checks = {
        # Storage enum 1 is the UFS string match. CSEL picks w8 for nonzero.
        0xc90c: (0x9400060d, 0xb40005c0), 0xc9c8: (0x52800033, 0x1400000a),
        0xc9f4: (0xb9014eb3, 0xb9414ea0), 0xe140: (0xaa1303e0, 0xaa1403e2, 0x17ffd0fd),
        0x1afe0: (0x97ffc621,), 0x1afec: (0x7100041f, 0x1a9f17e0),
        0x1b170: (0x9400033f, 0x910023f4, 0x94000337, 0x97ffff93),
        # Before the read, zero 4096 bytes starting at SP+8.
        0x1be70: (0x910023e0, 0x2a1f03e1, 0x52820002, 0xd65f03c0),
        0x1be60: (0x14016595,), 0x754c0: (0xaa1f03e8,),
        0x754d0: (0xeb08005f, 0x54000080, 0x38286801, 0x91000508, 0x17fffffc),
        # The 12-byte fill and 14-byte copy take the short scalar paths.
        0x6b98: (0x17fff01d,),
        0x2c0c: (0x4e010c40, 0x8b010004, 0x4e083c02, 0xf101803f, 0x540003c8,
                 0xf100403f, 0x540001e2, 0x361800a1, 0xf9000002, 0xf81f8082),
        0x42ac: (0x1400006c,), 0x445c: (0xcb010003, 0xf101805f, 0xfa428062, 0x54fff442),
        0x42f4: (0x8b020024, 0x8b020005, 0xf100405f, 0x54000209),
        0x4340: (0xf100205f, 0x540000e3, 0xf9400026, 0xf85f8087, 0xf9000006, 0xf81f80a7),
    }
    require(all(word(pe, pc+4*i) == op for pc, ops in checks.items() for i, op in enumerate(ops)),
            "different vendor buffer preparation")
    source = address(pe, 0x1b2a0, 0x1b2a4, 1)
    require(pe.startswith(b"UFS\0", address(pe, 0xc904, 0xc908, 1)) and
            (word(pe, 0x1bec0) >> 5) & 0xffff == UFS_BLOCK and
            pe[source:source+14] + bytes(12) == PREFIX, "different UFS prefix or selector")
    cases = {}
    for size in (512, 4096):
        current = PREFIX + bytes([0xa5]) * (size-len(PREFIX))
        require(replay(size, current) == current, "full read changed matching bytes")
        empty = replay(size, b"")
        cases[str(size)] = dict(full_read_matching_prefix_changes=0,
                                untouched_buffer_changes=sum(a != b for a, b in zip(current, empty)))
    return dict(ufs_candidate_block=UFS_BLOCK, fixed_prefix_bytes=len(PREFIX),
                synthetic_nonzero_tail=cases, runtime_buffer_verified=False)
