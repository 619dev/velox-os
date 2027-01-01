"""Offline EP1 IN command polling and transfer event checks for UsbfnDwc3Dxe."""
from device import require
from slot_fallback import walk_text
from target.handoff import address
from target.usb_completion import queue_offset


def start_result(polls, final):
    """StartXfer with bit 31 clear in the saved configuration, after command issue."""
    require(type(final) is int and 0 <= final < 2**32, "invalid final read")
    require(1 <= len(polls) <= 1001 and all(type(x) is int and 0 <= x < 2**32 for x in polls),
            "invalid poll history")
    require(all(x & 0x400 for x in polls[:-1]), "poll after clear")
    cleared = not polls[-1] & 0x400
    require(cleared or len(polls) == 1001, "unfinished poll")
    # 0x9da8 reloads the register base instead of testing the helper return.
    return dict(poll_reads=len(polls), poll_saw_clear=cleared,
                status_passed=not final & 0xf000, final_active=bool(final & 0x400))


def event_queue(event):
    """Normal non-control transfer-complete event at 0x4e48."""
    require(type(event) is int and 0 <= event < 2**32, "invalid event")
    physical = (event >> 1) & 31
    if event & 1 or (event >> 6) & 15 != 1 or physical < 2:
        return None
    return queue_offset((physical >> 1) | ((physical & 1) << 7))


def routes(fn):
    # EP1 IN, four bytes with nonzero remainder, ordinary data buffer.
    ordinary = {0x3140: True, 0x5c04: False, 0x5c0c: True, 0x5cac: False,
                0x5cb8: True, 0x5d44: False}
    paths = {
        "start_poll": (0x3084, ordinary | {0x9c80: False, 0x9d84: False}, {0x9da4, 0x576c}),
        "start_no_poll": (0x3084, ordinary | {0x9c80: False, 0x9d84: True}, {0x576c}),
        "update": (0x3084, ordinary | {0x9c80: True, 0x9e3c: False}, {0x9ed4, 0x576c}),
        "release": (0x3284, {}, {0xe734}),
    }
    events = {0x4eac, 0x57cc, 0x5a40}
    report = {}
    for name, (root, choices, expected) in paths.items():
        seen, pending = walk_text(fn, root, choices, end=0x10000, stops={0xbef4, 0xbff4})
        require(seen & (events | {0x9da4, 0x9ed4, 0x576c, 0xe734}) == expected,
                "different direct route: " + name)
        require(pending == ({0xa8f0} if name == "start_poll" else set()), "different indirect calls")
        report[name] = dict(command_poll=0x9da4 in seen, request_enqueue=0x576c in seen,
                            completion_builder=0x57cc in seen, indirect_sites=len(pending))
    # Positive control: the event interface reaches the same completion builder.
    seen, _ = walk_text(fn, 0x2e40, {}, end=0x10000, stops={0xbef4, 0xbff4})
    require(events | {0x633c, 0x2f04} <= seen, "missing event route")
    return report


def review(fn, blocks):
    require(fn.startswith(b"DwcSubmitURB\0", address(fn, 0x9dc0, 0x9dcc, 2))
            and b"StartXfer command failed" in fn[address(fn, 0x9dbc, 0x9dc8, 1):][:48],
            "unexpected submission diagnostics")
    blocks(fn, {
        0x9c74: (0xb8418f05, 0x710004bf, 0x7a401a64, 0x54000dc1),
        0x9c84: (0x5298e09a, 0x0b1a0100, 0x9400085f), 0x9cd4: (0x2a0003f6,),
        0x9d70: (0x97fffcdc, 0x37f80fe0, 0x52800088, 0xf9001735, 0xb9000308, 0x37f80ad6),
        0x9d88: (0xb9400288, 0x52990189, 0x0b131133, 0x5284e203, 0x52808001, 0x2a1f03e2,
                 0x0b080260, 0x940002b8, 0xb9400288, 0x0b080260, 0x94000816, 0x72140c1f, 0x54000e40),
        0x9e38: (0x710008bf, 0x540007c1), 0x9ed4: (0x97fffc83, 0x37f80440, 0x2a1f03f7),
        0x9f80: (0x52800048, 0x2a1f03f7, 0xb9000308, 0x17ffffa2),
        # Divide 10000 by ten, plus one initial read.
        0xa89c: (0x529999a8, 0x52800135, 0x72b99988, 0x2a0203f3, 0x2a0103f4),
        0xa8b4: (0x9ba87c68, 0x2a0003f6, 0x52800157, 0x72b00015, 0xd363fd08, 0x11000519),
        0xa8d0: (0x9400054e, 0x6a20029f, 0x1a9f17e8, 0x6b33011f, 0x54000100),
        0xa8f0: (0xd63f0100, 0x71000739, 0x54fffea1, 0x14000002, 0x2a1f03f5, 0x2a1503e0),
        0x4e48: (0xb94003f5, 0x370005b5),
        0x4e70: (0x530116a8, 0x530106a2, 0x4b020108, 0x721f1d1f, 0x54000580),
        0x4e88: (0xb94003e9, 0x53062529, 0x7100193f, 0x54000ee0, 0x7100053f, 0x54000221,
                 0xaa1303e0, 0x2a1f03e3, 0x13017d01, 0x94000248),
    })
    return dict(routes=routes(fn), first_clear=start_result([0], 0),
                busy_control=start_result([0x400]*1001, 0x400),
                status_error=start_result([0], 0x1000),
                completion_head_offset=event_queue(0x46), actual_hardware_order_verified=False)
