# SPDX-License-Identifier: AGPL-3.0-only
"""Pair independent vendor partition lookups on the pinned ABL. No device access."""
from itertools import product

from device import require
from slot_origin import local
from target.handoff import word
from vendor_buffer import PREFIX, replay


def lookup_paths(pe):
    # The caller supplies space for two 24-byte records at SP+40. The first
    # record's interface at +8 is consumed at SP+48. The count is reset per call.
    checks = {
        0x1ae38: (0x9100a3e2,), 0x1ae48: (0x52800048,),
        0x1ae5c: (0xb9000068, 0x97ffbf21, 0xb4000460, 0xf9401be0),
        0xab18: (0xaa0303f4,), 0xab34: (0xaa0203f5,),
        0xab78: (0xd63f0100, 0xb40002e0, 0xaa0003f7),
        0xabd0: (0xaa1703f3, 0x14000125), 0xabec: (0x290423ff,),
        0xac28: (0xaa0003fd, 0xb5001f60),
        0xadfc: (0xa944abe0, 0x52800308, 0xb94023eb, 0xf8767809, 0x9ba85568,
                 0x1100056b, 0xb90023eb, 0xa9002909, 0xf900091d, 0xb9400288,
                 0x6b08017f, 0x54000943, 0x1400009c),
        0xb000: (0xb94023e8, 0xb9000288), 0xb010: (0xaa1f03f3,),
        0xb064: (0xaa1d03f3,), 0xb078: (0xaa1303e0,),
        0xb09c: (0xb94023e8, 0xb9000288, 0x17ffffda),
        0x1ae9c: (0xaa0003f3, 0xb40007e0), 0x1af04: (0xd2800193, 0xf2f00013),
        0x1af98: (0xb24107f3,), 0x1afac: (0xaa1303e0,),
    }
    require(all(word(pe, pc+4*i) == op for pc, ops in checks.items() for i, op in enumerate(ops)),
            "different lookup or callback status")
    early = local(pe, 0xaae4, 0xb0ac, {0xab14: False, 0xab1c: False, 0xab7c: False}, {})
    require({0xab78, 0xabd0, 0xb078, 0xb098} <= early and not early & {0xae18, 0xb004, 0xb0a0},
            "different enumeration error")
    normal = local(pe, 0xaae4, 0xb0ac, {0xab7c: True}, {})
    require({0xae18, 0xb004, 0xb0a0, 0xb010, 0xb064} <= normal, "missing lookup exits")


def return_paths(pe):
    # w21 is set from the earlier comparison. Normal returns use it even
    # when the write reports an error. Helpers are assumed to preserve w21.
    checks = {0x1b1f0: 0x97ff9cd3, 0x1b1f4: 0x94000343, 0x1bf00: 0xaa0003f5,
              0x1b1fc: 0xb4000235, 0x1b228: 0x2a1f03f5, 0x1b284: 0x2a1f03f5,
              0x1b268: 0x52800035, 0x1b28c: 0x52800035, 0x1b2d0: 0xb4000240,
              0x1b328: 0x2a1503e0, 0x1b340: 0xd65f03c0, 0x503a4: 0x2a0003f5}
    require(all(word(pe, pc) == op for pc, op in checks.items()), "different vendor result")
    flags = ({0x1b228, 0x1b284}, {0x1b268, 0x1b28c})
    for read_ok, equal, write_ok in product((False, True), repeat=3):
        choices = {0x1b194: read_ok, 0x1b1fc: equal, 0x1b2d0: write_ok}

        def path(stops=()):
            return local(pe, 0x1b15c, 0x1b348, choices, {}, stops)

        seen = path()
        require({0x1b190, 0x1b2cc, 0x1b328, 0x1b340} <= seen and
                (0x1b30c in seen) != write_ok and
                seen & (flags[0] | flags[1]) == flags[equal] and
                0x1b2cc not in path(flags[equal]) and 0x1b340 not in path({0x1b328}),
                "different vendor return path")


def simulate(size, read_matches, write_matches, supplied):
    """Successful lookups only. Counts saturate at two. No real media bytes."""
    require(type(size) is int and size in (512, 4096), "unsupported block size")
    require(all(type(n) is int and n in (0, 1, 2) for n in (read_matches, write_matches)),
            "invalid match count")
    require(type(supplied) is int and 0 <= supplied <= size and (read_matches == 1 or not supplied),
            "invalid read length")
    original = PREFIX + bytes([0xa5]) * (size-len(PREFIX))
    prepared = replay(size, original[:supplied])
    return dict(read_callback=read_matches == 1, write_callback=write_matches == 1,
                changed_if_write_succeeds=sum(a != b for a, b in zip(original, prepared))
                if write_matches == 1 else None)


def evidence(pe, dispatch):
    lookup_paths(pe)
    return_paths(pe)
    require(dispatch == dict(zero_matches=False, one_match=True, multiple_matches=False,
                             lookup_nonzero=True), "different I/O dispatch")
    cases = {}
    for size in (512, 4096):
        trials = [simulate(size, r, w, length) for r, w in product(range(3), repeat=2)
                  for length in ((0, size//2, size) if r == 1 else (0,))]
        cases[str(size)] = dict(cases=len(trials), write_calls=sum(t["write_callback"] for t in trials),
                                no_read_then_write=sum(not t["read_callback"] and t["write_callback"]
                                                       for t in trials),
                                full_read=simulate(size, 1, 1, size)["changed_if_write_succeeds"],
                                half_read=simulate(size, 1, 1, size//2)["changed_if_write_succeeds"],
                                no_data=simulate(size, 1, 1, 0)["changed_if_write_succeeds"])
    return dict(synthetic_matching_prefix=cases, write_status_returned=False,
                early_lookup_error_has_confirmed_interface=False, runtime_io_verified=False)
