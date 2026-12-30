"""Conditional replay of the pinned CmdBoot image descriptor table, offline only."""
import struct
from itertools import combinations

from device import require
from target.download import sizes
from target.handoff import address, word

FIRST = 296
STRIDE = 24
COUNT = 1064
CAPACITY = (COUNT - FIRST) // STRIDE
COMPANIONS = ("dtbo", "vendor_boot", "init_boot")


def review(pe):
    # The first descriptor, loader lookup and normal BootLinux lookup all use boot.
    for pc, reg, name in ((0x25bb4, 8, "boot"), (0x347e0, 26, "boot"),
                          (0x6e70, 3, "boot"), (0x34a04, 3, "vendor_boot"),
                          (0x7000, 3, "init_boot")):
        require(pe.startswith(name.encode() + b"\0", address(pe, pc, pc+4, reg)),
                "different image lookup")
    checks = {
        # CmdBoot seeds {name, buffer, download length}, count=1; passes sp.
        0x25b10: (0x2a0203f3, 0xaa0103f4),
        0x25b7c: (0x2a1303f5,),
        0x25bbc: (0x52800029, 0x94000a9a),
        0x25bc4: (0xf9009ff5, 0xa912d3e8, 0xf90217e9),
        0x286b4: (0x910003e0,),
        0x286c4: (0x140028a0,),
        0x3296c: (0xaa0003f3,),
        # A preloaded image and nonzero count skip the ordinary boot request.
        0x33d58: (0xf9409a68,),
        0x33d6c: (0xb40002e8,),
        0x33db8: (0xf9421668, 0xb4000828, 0xf90023ff, 0x14000044),
        0x33ec0: (0x9103c3e0, 0x2a1f03e1, 0x9400064e),
        # Walk requests, advance to the next one on exhaustion or after append.
        0x34418: (0x52800319,),
        0x3442c: (0xf94023e8, 0xeb08029f, 0x54000ac0),
        0x34490: (0xf9401109, 0xeb09035f, 0x54000762),
        0x3451c: (0x97ff3808, 0xb4000080),
        0x34524: (0x9100075a, 0x9100837b, 0x17ffffd8),
        0x34530: (0xf9421668, 0xf100811f, 0x54000c42),
        0x34540: (0x9b197d08, 0x9104a26b),
        0x34550: (0xf828696a,),
        0x34558: (0xf942166a, 0x8b1b0108, 0x9b192d4b),
        0x34568: (0xf9000568,),
        0x34570: (0x91000549,),
        0x3457c: (0xf9021669, 0xf9000968, 0x91000694, 0x17ffffa9),
        0x3458c: (0xf9421674,),
        0x34594: (0xf94023e8, 0xeb08029f, 0x540002e2),
        # Lookup starts at byte 312 and returns the first matched pointer and size.
        0x8f2c: (0xaa1f03f9, 0x9104e018, 0xf94216c8),
        0x8f38: (0xeb08033f, 0x54000302, 0xf85f0317),
        0x8f58: (0x97ffe579, 0xb4000280, 0x91000739, 0x91006318),
        0x8fac: (0xf85f8308, 0xaa1f03f4, 0xf90002a8),
        0x8fb8: (0xf9400308, 0xf9000268),
        0x347ec: (0x910263e2, 0xaa1303e0, 0xaa1a03e3, 0x97ff51be),
        0x34954: (0xf9404fe8, 0xf1197d1f, 0x540004a8),
        0x34a18: (0x97ff5136, 0xb4000ba0),
        0x34c08: (0x9102a3e4,),
        0x34c10: (0x9102b3e5, 0xb9408be3, 0x52820001),
        0x34c24: (0x97ff510d, 0xb40002a0),
        # On loader success CmdBoot reads the original slot, not the total.
        0x25bfc: (0xb4000100,),
        0x25c1c: (0xf9409fe8, 0x6b13011f, 0x54000089),
        0x25c38: (0x51400508, 0xf9431d29, 0xeb08013f, 0x540001a2),
    }
    require(all(word(pe, pc+i*4) == op for pc, ops in checks.items()
                for i, op in enumerate(ops)), "different image descriptor path")


def append(download, matches):
    """Model successful matches only. Use synthetic integer IDs instead of pointers."""
    require(type(download) is int and 1632 <= download < 1 << 32, "invalid boot download")
    require(len(matches) < CAPACITY, "descriptor capacity exceeded")
    table = bytearray(COUNT + 8)
    struct.pack_into("<QQQ", table, FIRST, 1, 1, download)
    struct.pack_into("<Q", table, COUNT, 1)
    for token, length in enumerate(matches, 2):
        require(type(length) is int and 0 < length < 1 << 32, "invalid companion length")
        count, = struct.unpack_from("<Q", table, COUNT)
        struct.pack_into("<QQQ", table, FIRST + count*STRIDE, token, token, length)
        struct.pack_into("<Q", table, COUNT, count+1)
    return bytes(table)


def scenario(download, limit, companions):
    """Normal v4, split enabled, no recovery or pvmfw. Exact unique names only."""
    require(set(companions) <= set(COMPANIONS), "unexpected companion")
    table = append(download, companions.values())
    count, = struct.unpack_from("<Q", table, COUNT)
    loaded, = struct.unpack_from("<Q", table, 312)
    # The count includes the preloaded boot. Passing this test alone does
    # not establish that a subsequent named lookup will succeed.
    if count < len(COMPANIONS):
        stage = "count_shortfall"
    elif "vendor_boot" not in companions:
        stage = "vendor_lookup_missing"
    elif "init_boot" not in companions:
        stage = "split_lookup_missing_if_boot_linux_reached"
    else:
        stage = "modeled_lookups_present"
    return dict(entries=count, first_length=loaded, stage=stage,
                compared_if_loader_succeeds=sizes(download, loaded, limit))


def audit(pe, download, parts):
    review(pe)
    cases = {}
    # OTA extents stand in for companion lengths, not runtime observations.
    for n in range(len(COMPANIONS)+1):
        for subset in combinations(COMPANIONS, n):
            case = scenario(download["download_bytes"], download["recorded_download_limit"],
                            {key: parts[key]["size"] for key in subset})
            require(case["compared_if_loader_succeeds"] == download["compared_bytes_if_length_preserved"],
                    "changed boot length")
            cases["+".join(subset) or "none"] = case
    return dict(assumed_requests=list(COMPANIONS), cases=cases, descriptor_capacity=CAPACITY,
                assumes_no_other_table_mutations=True, loader_success_verified=False,
                runtime_lengths_verified=False, bootloader_acceptance_verified=False)
