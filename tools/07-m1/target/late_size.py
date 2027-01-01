# SPDX-License-Identifier: AGPL-3.0-only
"""Post-placement checks on the pinned ABL. No firmware or device execution."""
from device import require
from target.handoff import address, word
from target.placement import fallback

# The early lookup tolerates failure. The later one uses a fresh buffer.
SITES = {
    0x6ce4: (0x9101e3fc,),  # x28 = sp + 120
    0x7450: (0x9000069b, 0x5280011a), 0x7468: (0x913cc37b,),
    0x7474: (0xf9400368, 0xaa0003fb),
    0x8cb8: (0xf0000668,),
    0x7488: (0x910a03e4, 0x94000b8e, 0xaa000368, 0xb40004e8),
    0xa2c4: (0xaa1903e1, 0xaa1f03e2, 0xf9402508),
    0x8cbc: (0x52800109,),
    0x8ccc: (0x9109e3e3, 0x913cc108, 0x9101c3e4, 0xf9010389,
             0xaa1f03e2, 0xf9400108, 0xf9402508, 0x910a8021, 0xd63f0100),
    0x8cf0: (0x9400054b, 0x72001c1f, 0xb400013b, 0x54ff5540),
    0xa21c: (0xaa0003fb, 0x17ffde2f),
    0x8d08: (0x54ff54e0,), 0x8d18: (0x17fff84b,), 0x6e48: (0x14000257,),
    # ExitBootServices, then x1 = kernel, x2 = late size, x5 = tree, x6 = 2 MiB.
    0x8d40: (0x94005b12, 0xb7f803c0, 0xa9468be0, 0x52a00406, 0xaa1303e7,
             0xf9405fe1, 0xa94c97e3, 0xf94023e4, 0xf90003f4, 0x94005b56),
    0x1fef4: (0x910083e0, 0x910063e2, 0x910043e3, 0x910033e4,
              0xaa1503e1, 0xf9401d08, 0xd61f0100),
    0x1fa14: (0xb7fffe20,), 0x1fa24: (0xf9407508, 0xd63f0100, 0xb6f800c0),
    0x1fa40: (0x17ffffe5,),
    # x25/x26 hold the size/base for the first cache maintenance range.
    0x1fafc: (0xaa0203f9, 0xaa0103fa),
    0x1fb60: (0xaa1a03e0, 0xaa1903e1, 0x9400849d),
    0x40dec: (0x90000002, 0x94000016, 0x912cb042, 0x97ffffde),
    0x40e30: (0xaa0103f4, 0xaa0003f3),
    0x40e48: (0xaa0003e3, 0xaa1303e0, 0xaa1403e1),
    0x40d84: (0xcb0303e9, 0xaa0303f3, 0xaa0203f4),
    0x40d90: (0x8a000135, 0x8b010016),
    0x40da4: (0xeb1602bf, 0x540000a2, 0xaa1503e0, 0xd63f0280, 0x8b1302b5, 0x17fffffb),
    0x40b2c: (0xd50b7e20, 0xd65f03c0),  # dc civac, x0
}


def review(pe):
    early = address(pe, 0x747c, 0x7480, 0)
    require(early == address(pe, 0x8cc4, 0x8cc8, 0)
            and pe.startswith("KernelSize\0".encode("utf-16le"), early), "late name")
    require(address(pe, 0x7458, 0xa26c, 25) == address(pe, 0x8cc0, 0x8ce8, 1), "late GUID")
    require(pe.startswith(b"Failed to get size of kernel region\n\0",
                          address(pe, 0x8d0c, 0x8d10, 1)), "late error")
    for pc, ops in SITES.items():
        for i, op in enumerate(ops):
            require(word(pe, pc+4*i) == op, "unexpected late dispatch")


def span(offset, window, late, runtime):
    # Relative byte ranges before line rounding. Only the zero-text-offset
    # dynamic case and the pinned fallback with the offset bit clear apply.
    require(0 <= offset < window < 1 << 64 and 0 < runtime <= window-offset,
            "bad initial window")
    if late is None:
        return dict(return_before_exit_services=True)
    require(0 < late < (1 << 64)-offset, "invalid late size")
    return dict(return_before_exit_services=False, requested_bytes=late,
                beyond_placement_bytes=max(0, offset+late-window),
                runtime_not_covered_bytes=max(0, runtime-late))


def compare(abl, window, images):
    offset, size = fallback(abl)
    runtime = max(item["runtime_bytes"] for item in images.values())
    require(window == 256 << 20, "different dynamic region")
    return dict(dynamic=span(0, window, window, runtime),
                fallback_size_missing=span(offset, size, None, runtime),
                fallback_size_available=span(offset, size, window, runtime),
                dynamic_size_missing=span(0, window, None, runtime),
                late_read_observed=False, exit_services_observed=False,
                cache_effects_verified=False)
