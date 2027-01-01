"""Offline checks of the pinned Fastboot command timer and receive events."""
import argparse
import json
from pathlib import Path

from boot_selection import application
from command_registry import HANDLERS, evidence as registry, lookup, registration
from device import require
from slot_fallback import walk
from slot_prefix import STOPS
from slot_tables import SITES, targets
from target.handoff import address, word

# Event fields are branch decisions in this build, not a USB protocol parser.
COMMAND = {0x28bf4: True, 0x28c1c: False, 0x28c28: False, 0x28c2c: False,
           0x28c34: False, 0x28c44: True, 0x21e64: True}
REPLY = {0x28bf4: True, 0x28c1c: False, 0x28c28: True, 0x28d10: False,
         0x28d18: False, 0x28d80: True}
START = {0x28bf4: False, 0x28bfc: False, 0x28c04: True}
# Allocation, event creation and timer setup succeed, with zero status.
TIMER_OK = {0x2218c: False, 0x221c8: False, 0x221e4: False, 0x221e8: False}


def gate(command, busy, mode):
    require(type(command) is bytes and 0 < len(command) <= 64 and b"\0" not in command,
            "outside command model")
    require(all(type(v) is int and 0 <= v < 256 for v in (busy, mode)), "bad state")
    if command.startswith(b"download"):
        return {0x2215c: True}
    return {0x2215c: False, 0x22174: busy != 1, 0x2217c: bool(mode & 1)}


def replay_wait(states):
    """Synthetic boot-only callback queue. Never dispatch a changed command."""
    buffer = bytearray(b"boot")
    saved = memoryview(buffer)
    for busy, mode, replacement in states:
        if replacement is not None:
            require(type(replacement) is bytes and len(replacement) == len(saved),
                    "expected same-length control")
            buffer[:] = replacement
        if saved != b"boot":
            return "changed"
        decisions = gate(bytes(saved), busy, mode)
        if decisions[0x22174] or decisions[0x2217c]:
            return "lookup"
    return "pending"


def anchors(pe):
    busy = address(pe, 0x22164, 0x22168, 8)
    require(busy == 0xd05d2 == address(pe, 0x2425c, 0x24260, 25)
            == address(pe, 0x20608, 0x2060c, 21) + 1 and
            address(pe, 0x226fc, 0x22700, 19) == busy + 4 and
            address(pe, 0x21754, 0x21758, 1) == 0x205d4 and
            address(pe, 0x28c9c, 0x28ca0, 8) + 8 == 0xd0980,
            "different state, worker or command buffer")
    checks = {
        # Busy equals one, secondary mode bit zero.
        0x2216c: (0x39400109, 0x7100053f, 0x54000581, 0x39401108, 0x37000548),
        0x2218c: (0xb40004c0,), 0x221c8: (0xb7f802a0,),
        0x22734: (0x52800028, 0x39000268),
        # Flash handler and its worker bracket calls to the same helper.
        0x242b0: (0x97fff521,), 0x249e8: (0x52800035, 0x39000335),
        0x24a30: (0x97ffef1a, 0x3900033f),
        0x20624: (0x52800028, 0xaa1303e0, 0x390006a8, 0x390002a8, 0x94000019),
        0x20644: (0x390006bf,),
        # Event selector, endpoint direction and completion status.
        0x28bec: (0xb9400fe8, 0x7100091f, 0x540000e0, 0x7100051f, 0x54001681,
                  0xb94013e8, 0x34000288),
        0x28c10: (0x394053e9, 0x12000d28, 0x7100051f, 0x54001581, 0xb94013e8,
                  0x7100091f, 0x37380749, 0x54000b20, 0x7100051f, 0x540011c1),
        0x28d10: (0x54000640, 0x7100051f, 0x54000841),
        # Two different paths submit a receive using the same pointer slot.
        0x28ca4: (0x52800020, 0x52803fe1, 0xa9400909, 0xf9400928, 0xd63f0100),
        0x28ef4: (0x90000548, 0xf944c102, 0x52800020, 0xaa1303e1, 0xd63f02a0),
        0x28ebc: (0x90000548, 0xf944c101),
    }
    require(all(word(pe, pc + i*4) == op for pc, ops in checks.items()
                for i, op in enumerate(ops)), "different event path")
    return pe[busy], pe[busy+4]


def evidence(image):
    registry(image)
    pe = application(image)
    busy, mode = anchors(pe)
    require((busy, mode) == (0, 0), "different PE initial bytes")
    entries = registration(pe)
    tables = {pc: targets(pe, pc, *spec) for pc, spec in SITES.items()}

    def trace(root, branches):
        return walk(pe, root, branches, tables=tables, stops=STOPS | {0x22404})

    setters = {0x2062c, 0x249ec}
    for root in (0xe68c, *HANDLERS.values()):
        seen, _ = trace(root, {0x137c0: True})
        require(not seen & (setters | {0x21758}), "busy setter on reviewed prefix")
    require({0x249ec, 0x24a34, 0x21758} <= trace(0x23e10, {})[0] and
            {0x2062c, 0x20644} <= trace(0x205d4, {})[0], "missing flash controls")

    paths = {}
    sites = {0x28cb4, 0x28f04, 0x21fa4, 0x22404, 0x221ec}
    for label, choices, expected in (
            ("initial_boot_command", COMMAND | gate(b"boot", busy, mode), 0x22404),
            ("busy_boot_command", COMMAND | gate(b"boot", 1, 0) | TIMER_OK, 0x221ec),
            ("mode_one", COMMAND | gate(b"boot", 1, 1), 0x22404),
            ("reply_completion", REPLY, 0x28f04), ("start_event", START, 0x28cb4)):
        seen, pending = trace(0x28bec, choices)
        require(seen & sites == {expected}, "different event outcome: " + label)
        paths[label] = dict(dispatch_reachable=0x22404 in seen, timer_return=0x221ec in seen,
                            receive_reachable=bool(seen & {0x28cb4, 0x28f04, 0x21fa4}),
                            unresolved_indirect_sites=len(pending))
    # Run the timer callback with unchanged bytes and both possible busy states.
    for state, expected in ((0, 0x22404), (1, 0x221ec)):
        seen, _ = trace(0x23d9c, gate(b"boot", state, 0) | TIMER_OK)
        require(0x23de4 in seen and seen & sites == {expected}, "different callback outcome")
    require(lookup(entries, b"boot")[0] == HANDLERS[b"boot"], "different boot handler")
    waits = [(1, 0, None)] * 2
    controls = dict(unchanged=replay_wait(waits + [(0, 0, None)]),
                    busy=replay_wait(waits), replaced=replay_wait(waits + [(0, 0, b"test")]))
    return dict(paths=paths, synthetic_waits=controls, image_busy_byte=busy, image_mode_byte=mode,
                busy_cleared_callback_dispatch_reachable=True, still_busy_can_defer_again=True,
                shared_command_buffer_slot=True, runtime_buffer_lifetime_verified=False,
                runtime_flags_verified=False, persistent_write_ruled_out=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("abl", type=Path)
    print(json.dumps(evidence(parser.parse_args().abl.read_bytes()), indent=2, sort_keys=True))
