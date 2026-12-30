"""Conditional split ramdisk path of the pinned OnePlus 12 ABL."""
from layout import aligned
from ram.verify import require
from target.handoff import address, word


def review(pe):
    # Match both the partition probe and the later loaded-image lookup.
    require(pe.startswith("init_boot\0".encode("utf-16le"), address(pe, 0x32ac8, 0x32acc, 1))
            and pe.startswith(b"init_boot\0", address(pe, 0x7000, 0x7004, 3)),
            "unexpected init_boot lookup")
    checks = {
        # Probe success, nonempty result, version >= 4 and nonempty ramdisk.
        0x32adc: (0x3911727f, 0x940002b3, 0xaa0003e8),
        0x32aec: (0xb50001e8, 0xb94017e8, 0x340001a8),
        0x32afc: (0x38428d09, 0x94000b7c, 0x7100111f, 0x54000123),
        0x32b10: (0x3840cd09, 0x94000b77, 0x340000a8, 0x52800028, 0x39117268),
        # Downloaded header version and split-image gate in BootLinux.
        0x33d08: (0xf9409a68,),
        0x33d18: (0xb4000048, 0x94000710),
        0x3595c: (0x38428d09,),
        0x3597c: (0xb9045a68,),
        0x6fe0: (0x39517268,),
        0x6ff0: (0x34001a08, 0xb9445a68, 0x7100111f, 0x540019a3),
        0x7014: (0x940007b7, 0xb5000c20, 0xb9418be8, 0x34000be8),
        # Check declared header and ramdisk against the loaded length.
        0x7030: (0x38414d2b,),
        0x704c: (0x6b09010a, 0x540001a3),
        0x7058: (0x3840cd6c,),
        0x7078: (0x6b08017f, 0x7a4a9162, 0x540013a9),
        # Round both lengths independently, keep split source and copy.
        0x72f4: (0x113ffd28, 0x3140053f, 0x12144d08),
        0x7300: (0x1a9f3108, 0xb9010be8, 0x34001a48),
        0x7310: (0x3840cd09, 0x94000b93),
        0x7318: (0x113ffd09, 0x3140051f, 0x12144d29),
        0x7324: (0x1a9f3128, 0xb90107e8, 0x340031a8),
        0x7a88: (0x3400008a, 0xb9445a6a, 0x71000d5f, 0x540000e8),
        0x81ac: (0x34000088, 0xb9445a68, 0x71000d1f, 0x54000048),
        0x8228: (0xf9400358, 0xb9410be8),
        0x830c: (0xb9410be9, 0xb94107e2, 0xf9402be0),
        0x831c: (0x8b090301, 0x940007cd),
        0xa254: (0xf940b108, 0xd61f0100),
    }
    require(all(word(pe, pc + i*4) == op for pc, ops in checks.items()
                for i, op in enumerate(ops)), "unexpected split ramdisk path")


def split_enabled(boot, init):
    return (len(boot) >= 44 and len(init) >= 44 and word(boot, 40) >= 4
            and word(init, 40) >= 4 and word(init, 12) != 0)


def padded_ramdisk(boot, init, ram, config):
    """Assume successful probe and lookup. Require full aligned source locally."""
    require(split_enabled(boot, init), "split ramdisk unavailable")
    header, size = word(init, 20), word(init, 12)
    require(header == 1584 and size <= len(init) - header, "invalid init_boot lengths")
    start, copied = aligned(header), aligned(size)
    require(start + copied <= len(init), "truncated aligned init_boot")
    require(len(ram) > size and ram.endswith(init[start:start+size]), "different generic ramdisk")
    tail = init[start+size:start+copied]
    require(not any(tail), "unexpected init_boot padding")
    padded = ram + tail
    available = aligned(len(padded)) + 4096 - len(padded)
    require(0 < len(config) <= available, "bootconfig exceeds aligned window")
    return padded, dict(generic_bytes=size, copy_bytes=copied, source_offset=start,
                        padding_bytes=len(tail), combined_bytes=len(padded),
                        headroom_bytes=available-len(config),
                        installed_init_boot_verified=False, physical_copy_verified=False)
