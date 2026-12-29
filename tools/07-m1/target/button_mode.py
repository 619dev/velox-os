"""Static review of the VOL_DOWN branch in the pinned waffle ButtonsDxe."""
import struct

from device import require
from target.handoff import address
from target.project_reason import check_protocol, project_image, second_volume
from target.reset_reason import check_blocks, module

MODE = "9b015a6b63cbcea79847cd6f77cfbb285144f61fe802bc8a5130f5a28b6583c1"
BUTTONS = "444d72c9d7d6508576ae55cec821f3a17a75a89164d6676c32ccc24b495e43e7"


def pressed_reason(result):
    """Only after the pressed branch is reached. None denotes failed lookup."""
    require(result is None or (type(result) is int and 0 <= result < 2**64),
            "invalid callback result")
    return 2 if result is not None and result & 0xff else 1


def lock_reason(record):
    """Synthetic VB output only. None means VB lookup or read failed."""
    require(record is None or (type(record) is bytes and len(record) == 14),
            "invalid VB output")
    return pressed_reason(int(record is not None and record[13] != 0))


def check_callback(buttons, mode):
    client = address(buttons, 0x4498, 0x44a0, 0)
    server = address(mode, 0x1634, 0x163c, 1)
    table = address(mode, 0x1638, 0x1640, 2)
    guid = buttons[client:client+16]
    require(len(guid) == 16 and any(guid) and guid == mode[server:server+16]
            and struct.unpack_from("<2Q", mode, table) == (1, 0x14e4),
            "different lock callback")
    labels = ((0x1520, 0x1528, b"Unable to locate VB protocol"),
              (0x154c, 0x1554, b"VBRwDevice failed"),
              (0x158c, 0x1594, b"Device is unlocked."),
              (0x15a4, 0x15ac, b"Device is locked."))
    for page, add, label in labels:
        require(mode.startswith(label, address(mode, page, add, 1)),
                "different lock diagnostic")
    check_blocks(mode, {
        # Registration and VB lookup. Both failures return zero.
        0x1644: (0x910023e0, 0xf940c508, 0xaa1f03e3, 0xf940a508, 0xd63f0100),
        0x14f8: (0x90000040, 0x910003e2, 0x91022000, 0xaa1f03e1),
        0x1510: (0xf940c528, 0xf940a108, 0xd63f0100, 0xb40000a0),
        0x152c: (0x1400000b,),
        0x1558: (0x52b00000, 0x9400022f, 0x2a1f03e0),
        0x1580: (0xd65f03c0,),
        # Output starts at SP+8, length 14. Test its last byte at SP+21.
        0x1530: (0xf94003e0, 0x910023e2, 0x2a1f03e1, 0x528001c3),
        0x1540: (0xf9400408, 0xd63f0100, 0xb40001e0),
        0x1584: (0x394057e8, 0x340000e8),
        0x1598: (0x94000220, 0x52800020, 0x17fffff1),
        0x15b0: (0x9400021a, 0x17ffffeb),
    })


def check_writer(buttons, project):
    client = address(buttons, 0x4270, 0x4278, 0)
    server = address(project, 0x2148, 0x2150, 1)
    guid = buttons[client:client+16]
    require(len(guid) == 16 and any(guid) and guid == project[server:server+16]
            and address(buttons, 0x426c, 0x4274, 20) == 0x9558,
            "different ButtonsDxe project interface")
    table = address(project, 0x214c, 0x2154, 2)
    require(struct.unpack_from("<3Q", project, table+48) == (0x1578, 0x1590, 0x15d0),
            "different project reason methods")
    # Setter masks the input and stores it in the getter's shared word.
    check_blocks(project, {
        0x1578: (0xb0000048, 0x12001c09, 0xaa1f03e0, 0xf9451108, 0xb9003909, 0xd65f03c0),
    })
    labels = ((0x42dc, 0x42e0, 1, b"ButtonsInit: VOL_DOWN(%a)"),
              (0x42cc, 0x42d4, 19, b"pressed\0"),
              (0x42d0, 0x42d8, 20, b"release\0"),
              (0x4554, 0x455c, 1, b"ButtonsInit: Unable to locate oplus security protocol"),
              (0x4568, 0x4570, 1, b"ButtonsInit: OplusbootMode:"))
    for page, add, reg, label in labels:
        require(buttons.startswith(label, address(buttons, page, add, reg)),
                "different button diagnostic")
    check_blocks(buttons, {
        # Project lookup and input sample at FP-8, nonzero logged as pressed.
        0x427c: (0xaa1f03e1, 0xaa1403e2, 0xf940a108, 0xd63f0100),
        0x428c: (0xaa0003f3, 0xb7f80e60, 0xf9400288, 0xb4000e28, 0x97ffffae, 0xb7f80d20),
        0x42a4: (0xd10023a1, 0x2a1f03e0, 0x97fffe41),
        0x42c8: (0x385f83a8,),
        0x42e8: (0x7100011f, 0x9a930282),
        # Direct reset read and subsequent test of the same input byte.
        0x431c: (0xb0000035, 0x910033e0, 0xf942aea8, 0xf9402108, 0xd63f0100),
        0x4488: (0x385f83a9, 0x34000289),
        # LocateProtocol, callback +8, low-byte selection and lookup fallback.
        0x4490: (0xf9424ac8, 0xb0000034, 0xb0000020, 0x91158294, 0x91056000),
        0x44a4: (0xaa1f03e1, 0xaa1403e2, 0xf940a108, 0xd63f0100, 0xaa0003e2, 0xb7f804e0),
        0x44bc: (0xf9400288, 0xb40004a8, 0xf9400508, 0xd63f0100),
        0x44cc: (0x52800028, 0x72001c1f, 0x1a880514, 0x14000010),
        0x4558: (0x52b00000,),
        0x4560: (0x97fff87e, 0x52800034),
        # Both results skip the unrelated configuration path. W20 goes to +48.
        0x4518: (0x52801fa8, 0x0a080288, 0x7100911f, 0x54000221),
        0x456c: (0x12001e82,),
        0x457c: (0xf942aea8, 0x2a1303e0, 0xf9403108, 0xd63f0100),
        0x458c: (0xf942aea8, 0x2a1403e0, 0xf9401908, 0xd63f0100),
    })


def review(raw, abl):
    volume = second_volume(raw)
    mode = module(volume, 0x33c984, 0xb000, "OplusSecurityDxe", MODE)
    buttons = module(volume, 0x108d04, 0xb000, "ButtonsDxe", BUTTONS)
    project = project_image(raw)
    check_protocol(project, abl)
    check_writer(buttons, project)
    check_callback(buttons, mode)
    return dict(callback_module_sha256=MODE,
                synthetic_pressed_reason=dict(locked=lock_reason(bytes(14)),
                                              unlocked=lock_reason(bytes(13) + b"\x01"),
                                              vb_error=lock_reason(None)),
                module_sha256=BUTTONS, project_guid_matches=True,
                setter_offset=48, shared_reason_offset=56,
                synthetic_vol_down_pressed=dict(lookup_failure=pressed_reason(None),
                                                callback_low_zero=pressed_reason(256),
                                                callback_low_nonzero=pressed_reason(1)),
                live_callback_verified=False, final_boot_mode_verified=False,
                independent_recovery_verified=False)
