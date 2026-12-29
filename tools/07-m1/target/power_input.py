"""Pinned ButtonsDxe to ABL input path. No device access or firmware execution."""
import struct

from boot_selection import PE
from builtin.check import digest
from device import require
from target.button_mode import BUTTONS
from target.fastboot_menu import SELECT, confirm
from target.handoff import address, word
from target.project_reason import second_volume
from target.reset_reason import module
from target.window import config_tree

NODE = "/soc/buttons/platform-key-maps"


def scan(power, down):
    """Fresh ButtonsDxe state, only the two inputs observed in the cold test."""
    require(type(power) is bool and type(down) is bool, "invalid keys")
    if down:
        return 8 if power else 2
    return SELECT if power else 0


def first_confirm(samples):
    """Fresh empty queue, no other keys. Successful reads reset the input.
    Each pair is (ABL clock, power, volume down). No keys assumes EFI_NOT_READY.
    Stop at the first confirmation. No transport or other input errors modeled.
    """
    previous = changed = last = 0
    for now, power, down in samples:
        require(type(now) is int and last <= now < 2**64,
                "invalid power sample")
        current = scan(power, down)
        if current != previous:
            changed = now
        if confirm(previous, current, now-changed):
            return now
        last, previous = now, current
    return None


def check_blocks(image, blocks):
    for pc, ops in blocks.items():
        require(all(word(image, pc+4*i) == op for i, op in enumerate(ops)),
                "unexpected input code at " + hex(pc))


def check_input(keys, abl):
    labels = ((0x4888, 0x4890, 2, NODE), (0x49b0, 0x49b8, 1, "key-maps"),
              (0x46f8, 0x4700, 1, "PollButtonArray: PollPowerKey failed Status = (0x%x)\r\n"))
    for page, add, reg, label in labels:
        require(keys.startswith(label.encode() + b"\0", address(keys, page, add, reg)),
                "unexpected button source")
    server = address(keys, 0x22d0, 0x22e0, 3)
    client = address(abl, 0x30454, 0x30494, 1)
    table = address(keys, 0x22b0, 0x22b8, 20)
    require(keys[server:server+16] == abl[client:client+16] and
            struct.unpack_from("<2Q", keys, table) == (0x15b8, 0x15d0),
            "different extended input interface")
    require(address(keys, 0x21e0, 0x2200, 1) == address(keys, 0x19f0, 0x1a08, 15)
            and address(keys, 0x19f4, 0x1a0c, 16) == address(keys, 0x1bcc, 0x1be4, 0),
            "different map or pressed array")
    check_blocks(keys, {
        # Read map 1, copy cells, sample power into byte zero.
        0x220c: (0x940007e2, 0xb7f80800),
        0x4250: (0xaa1503e0, 0xaa1403e1, 0x97ffff44, 0xb7f80e40),
        0x3f7c: (0x52800020, 0xaa0103f4, 0x9400021a),
        0x3fb4: (0xf94006aa, 0xb868794a, 0xb828792a),
        0x4018: (0x97fffa9d, 0xb94002a8, 0xaa1f03f4, 0x39000268),
        0x4674: (0x910073a0, 0x390073bf, 0x94000043, 0xb7f803c0, 0x394073a8),
        0x4694: (0x39000288,),
        # Volume-down sample 2 maps to key 3. It selects scan 2 or 8 before power alone.
        0x46a4: (0x910073a1, 0x2a1f03e0, 0x390073bf, 0x39000688),
        0x46b4: (0x97fffd3f, 0xb7f80300, 0x394073a8),
        0x46d4: (0x39000a88,),
        0x3e00: (0xb840460c, 0xd10005d1, 0x71000d9f, 0xfa4019c4),
        0x3e6c: (0x52800048, 0x5280002d, 0x14000003, 0x52800108, 0x2a1103ed),
        0x3ed4: (0x7100097f, 0x54000061, 0x790033ad, 0x1400000c, 0x71000d9f, 0x54fffda0),
        # Compare arrays, add changed nonzero key to pressed list.
        0x1a24: (0x386e6944, 0x386e6985, 0x6b05009f, 0x54000520),
        0x1a34: (0x390a81b1, 0x386e6945, 0xb86e79e4, 0x34000105),
        0x1a80: (0xaa1003e6, 0xaa0303e7, 0x1400000e),
        0x1ac8: (0xb82578c4, 0x11000673, 0x390000f3),
        0x1ba8: (0x97ffff88, 0x90000048, 0x394a8108, 0x7100051f, 0x54000921),
        0x1bec: (0x528000e4, 0xaa1303e5, 0xaa1403e6, 0x9400085c),
        # Search for key 1. On the power-only path, enqueue scan 0x102.
        0x3d90: (0x395482aa, 0xf2f00000, 0xb9001bbf, 0x3914913f, 0x35000d6a),
        0x3e54: (0xb940010f, 0x710005ff, 0x540000e0),
        0x3f38: (0x710005ff, 0x54000061, 0x52802048, 0x17ffffd6),
        0x3e9c: (0x790033a8, 0x1400001c),
        0x3f10: (0x39400288, 0x910063a1, 0x52800082, 0x8b0808a0, 0x97fffadb),
        0x1c34: (0x8b080a70, 0x79400611, 0x79400200),
        0x1c48: (0x790001e0,),
        # Register input, read through the queue or return EFI_NOT_READY.
        0x22f8: (0xaa1403e4, 0xaa1f03e7, 0xd63f0100),
        0x15f8: (0x97ffffbd,),
        0x1518: (0x94000186,),
        0x1534: (0xeb0a013f, 0x54000081, 0xd28000d4, 0xf2f00014, 0x14000014),
        0x1548: (0x79400129, 0x9000004a, 0x79000289),
        # Reset queue pointers, counts, both samples, pressed list and latch.
        0x15c0: (0x940001fa, 0xaa1f03e0),
        0x1dd0: (0xf9022949,),
        0x1dd8: (0xf901a109,),
        0x1df0: (0x390ae17f, 0x390af19f),
        0x1e00: (0x94000313,),
        0x1e04: (0x90000040, 0x528000e1, 0x910a5c00, 0x2a1f03e2, 0x9400030e),
        0x1e18: (0x90000040, 0x52800381, 0x910b9000, 0x2a1f03e2, 0x94000309),
        0x1e40: (0x2a1f03e0, 0x94000a62),
        0x47cc: (0xb0000028, 0x39148100, 0xd65f03c0),
    })
    # Open on the console handle, read at +8, reset at +0, then copy scan.
    check_blocks(abl, {
        0x30488: (0xf9408d0a, 0xf9401528, 0xf94002e3),
        0x30498: (0xaa0803e0, 0xd63f0140),
        0x30510: (0xf9400be0, 0x910003e1, 0xf9400408, 0xd63f0100, 0xaa0003f4, 0xb40001a0),
        0x30640: (0xf9400be0, 0x2a1f03e1, 0xf9400008, 0xd63f0100, 0xaa0003f4, 0xb4000240),
        0x3069c: (0x794003e8, 0xb0000341, 0xaa1f03e3, 0xb9000268),
    })


def review(raw, config, abl):
    require(digest(abl) == PE, "different ABL")
    tree = config_tree(config)
    mapping = tree.cells(tree.node(NODE), "key-maps")
    require(mapping == [1, 2, 3, 0, 0], "different platform key map")
    keys = module(second_volume(raw), 0x108d04, 0xb000, "ButtonsDxe", BUTTONS)
    check_input(keys, abl)
    return dict(platform_key_map=mapping, power_index=0, power_only_scan=SELECT,
                reset_after_read=True, down_index=2, down_scan=scan(False, True),
                simultaneous_scan=scan(True, True),
                synthetic_after_both={
                    name: first_confirm([(0, True, True), (50, power, down), (100, False, False)])
                    for name, power, down in (("both_up", False, False), ("power_only", True, False),
                                              ("down_only", False, True))},
                synthetic_confirm_at=dict(idle=first_confirm([(0, False, False), (300, False, False)]),
                                          next_not_ready=first_confirm([(0, True, False), (50, False, False)]),
                                          held=first_confirm([(0, True, False), (250, True, False), (300, True, False)])),
                live_console_verified=False, observed_exit_explained=False,
                independent_recovery_verified=False)
