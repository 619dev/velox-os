"""Review the pinned ABL Fastboot menu without sending input to a device."""
import struct

from boot_selection import PE
from builtin.check import digest
from device import require
from target.handoff import address, word

SELECT = 0x102
THRESHOLD = 250


def confirm(previous, current, elapsed):
    """One accepted input poll, in ABL clock units since the previous change."""
    for scan in (previous, current):
        require(type(scan) is int and 0 <= scan <= 0xffff, "invalid scan code")
    require(type(elapsed) is int and 0 <= elapsed < 2**64, "invalid elapsed time")
    # A changed sample restarts the clock before the comparison. A zero sample
    # dispatches the previous scan even below the threshold.
    return previous == SELECT and (current == 0 or (current == previous and elapsed > THRESHOLD))


def advance(index, count):
    """One dispatched down event, without selecting the highlighted item."""
    require(type(count) is int and count in (4, 5) and type(index) is int
            and 0 <= index < count, "invalid Fastboot menu position")
    return (index + 1) % count


def check_menu(pe):
    items = address(pe, 0x2cc28, 0x2cc2c, 9)
    handlers = address(pe, 0x30424, 0x30428, 10)
    jumps = address(pe, 0x2fea4, 0x2fea8, 8)
    hint = address(pe, 0x2c898, 0x2c89c, 0)
    require(pe.startswith(b"Press volume key to select, and press power key to select.", hint)
            and pe.startswith(b"START\0", items) and word(pe, items+276) == 1,
            "different initial menu item")
    require(pe.startswith(b"Restart bootloader\0", items+280)
            and word(pe, items+280+276) == 3, "different second item")
    require(struct.unpack_from("<3Q", pe, handlers+6*24) == (0x30050, 0x30118, 0x2fde4)
            and 0x2fec0 + 4*pe[jumps+1] == 0x2ffc0, "different START dispatch")
    require(address(pe, 0x2fb6c, 0x2fb70, 2) == 0x2fc10, "different menu event")
    blocks = {
        # Clear 64 bytes, including selection +52 and timeout +60.
        0x2cbe4: (0xaa1303e0, 0x52800801),
        0x2cc10: (0x97ff57be,),
        0x2ba4: (0x14000018,),
        0x2c04: (0x4f00e400, 0x14000002),
        0x2c60: (0x3d800000, 0x373000e1),
        0x2c80: (0x3d800400, 0xad010000, 0xad3f0080, 0xd65f03c0),
        # Identity item map, type 6 and event context.
        0x2cc1c: (0x52800089, 0xaa1f03e8, 0x1a890537),
        0x2cc30: (0xf9000269, 0xeb0802ff, 0x540000a0, 0x8b080a69),
        0x2cc40: (0xb9000928, 0x91000508, 0x17fffffb, 0xb9403668),
        0x2cf78: (0x528000c8, 0xaa1303e0, 0xb9003277, 0xb9003a68, 0x94000ae2),
        0x2fb28: (0xaa0003f3,),
        0x2fb84: (0xf9402908, 0xaa1303e3, 0xd63f0100),
        # Zero timeout skips expiry. Read scan into the cleared local.
        0x2fc20: (0xaa0103f3, 0x940001dc, 0xb9403c28, 0xb90007ff, 0x34000328),
        0x2fc94: (0x910013e0, 0x940001e7, 0xd28000c8, 0xf2f00008, 0xeb08001f),
        0x2fca8: (0x54000060, 0xaa0003f4, 0xb50003e0),
        0x30458: (0xaa0003f3,),
        0x3069c: (0x794003e8, 0xb0000341, 0xaa1f03e3, 0xb9000268),
        # Change resets the timestamp. Dispatch uses the old scan.
        0x2fcb4: (0xd0000514, 0xb94007e9, 0xd0000515, 0xb9478288, 0x6b09011f, 0x54000060),
        0x2fccc: (0x97ff6cf8, 0xf903c6a0, 0x97ff6cf6, 0xf943c6a8, 0xcb080008),
        0x2fce0: (0xf103e91f, 0x54000068, 0xb94007e8, 0x350006c8),
        0x2fcf0: (0xb9478288, 0x7104091f, 0x54000440),
        0x2fd80: (0xb9403a68, 0x7100091f, 0x54000180, 0x940001a5, 0x91004108, 0x14000006),
        0x30420: (0x52800309,),
        0x3042c: (0x9ba92908, 0xd65f03c0),
        0x2fdac: (0xf9400108, 0xaa1303e0, 0xd63f0100, 0x97ff6cbd),
        0x2fdbc: (0xb94007e8, 0xf903c6a0, 0xb9078288, 0x94000137),
        # Scan 2 dispatches the next-item handler, wrapping at count-1.
        0x2fcfc: (0x7100091f, 0x540004c0),
        0x2fd98: (0xb9403a68, 0x7100111f, 0x540000c3, 0x9400019f, 0x91002108),
        0x30128: (0x29462009, 0xb940380a, 0x51000529, 0x6b09011f),
        0x30138: (0x1a8827e2, 0x7100195f, 0xb9003402, 0x540002a1),
        # Index the selected 280-byte record and dispatch action 1.
        0x2fe00: (0xb9403808, 0x7100251f, 0x54000608, 0xaa0003f3),
        0x2fe10: (0x52800029, 0x1ac82128, 0x721c151f, 0x540001a0),
        0x2fe20: (0x29462269, 0x6b09011f, 0x54000d02, 0x8b080a68),
        0x2fe30: (0xf9400269, 0x5280230a, 0xb9400908, 0x9baa2508, 0xb9411508),
        0x2fe44: (0x3100051f, 0x540000c1),
        0x2fe68: (0x93407d15,),
        0x2fe9c: (0xf10022bf, 0x54000948),
        0x2feb0: (0x10000089, 0x3875690a, 0x8b0a0929, 0xd61f0120),
        0x2ffc0: (0x528007c0, 0x97ffbf0c),
        0x1fc08: (0x52801fe8, 0x2a0003f3, 0x0a200114),
        0x1fc48: (0x390083f3, 0x350001f4),
        0x1fca8: (0xf9403508, 0x2a1f03e0, 0xd63f0100),
    }
    for pc, ops in blocks.items():
        require(all(word(pe, pc+4*i) == op for i, op in enumerate(ops)),
                "unexpected Fastboot menu code at " + hex(pc))


def review(pe):
    require(digest(pe) == PE, "different ABL")
    check_menu(pe)
    return dict(initial_item="START", initial_timeout=0, confirm_scan=SELECT,
                after_one_down=("START", "Restart bootloader")[advance(0, 4)],
                down_confirms=confirm(2, 0, 0),
                threshold=THRESHOLD, start_reset_argument=0x3e,
                synthetic_confirmation=dict(first=confirm(0, SELECT, 0),
                                            next_zero=confirm(SELECT, 0, 1),
                                            unchanged_at_threshold=confirm(SELECT, SELECT, 250),
                                            unchanged_above_threshold=confirm(SELECT, SELECT, 251)),
                physical_scan_verified=False, observed_exit_explained=False,
                independent_recovery_verified=False)
