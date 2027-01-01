"""Offline ordering of download acknowledgement, USB receive and boot lookup."""
import argparse
from collections import Counter
import json
from pathlib import Path

from boot_selection import application
from command_wait import COMMAND, REPLY, TIMER_OK, evidence as wait_evidence, gate
from device import require
from slot_fallback import walk
from slot_tables import SITES, targets
from target.boot_transport import audit, after_return
from target.handoff import address, word


def completion(mode, samples, *, failed_tick=None):
    """Mode at final data completion. Each sample is a later timer read."""
    require(type(mode) is int and 0 <= mode <= 255, "bad completion mode")
    require(all(type(b) is int and 0 <= b <= 255 for b in samples), "bad busy sample")
    require(failed_tick is None or type(failed_tick) is int and 0 <= failed_tick < len(samples),
            "bad timer failure index")
    if mode == 1:
        require(not samples, "immediate reply has no timer")
        return "okay"
    for i, busy in enumerate(samples):
        if busy != 1 or failed_tick == i:
            require(i == len(samples)-1 and (busy == 1 or failed_tick is None),
                    "unreachable timer sample or failure")
            return "fail" if busy == 1 else "okay"
    return "waiting"


def follow(reply, busy, mode, *, exit_byte=0, same_session=True):
    """Serialized host policy. Never continue after a session change."""
    require(reply in ("okay", "waiting", "fail") and type(same_session) is bool, "bad session")
    if not same_session or after_return(exit_byte) != "poll_event" or reply == "fail":
        return "stop"
    if reply == "waiting":
        return "wait"
    return "lookup" if any(gate(b"boot", busy, mode).values()) else "timer_eligible"


def stable_cases():
    counts = Counter()
    for mode in range(256):
        for busy in range(256):
            reply = completion(mode, [] if mode == 1 else [busy])
            counts[follow(reply, busy, mode)] += 1
    return dict(counts)


def review(pe):
    audit(pe)
    require(address(pe, 0x22024, 0x22028, 2) == 0x23cf4
            and address(pe, 0x24c98, 0x24c9c, 2) == 0x27fcc
            and address(pe, 0x24ca4, 0x24ca8, 4) == 0xd0648,
            "different timer or callback")
    for pc, text in ((0x2020c, b"OKAY"), (0x2006c, b"FAIL")):
        require(pe.startswith(text + b"\0", address(pe, pc, pc+4, 0)), "different reply")
    checks = {
        # Clear data mode, then select immediate reply only for mode exactly one.
        0x21f34: (0x39400909, 0x3900011f, 0x7100053f, 0x540006a1,
                  0x94001a30, 0xf9401129, 0xd63f0120, 0x9400194b),
        0x22014: (0x9400071c,), 0x22040: (0xd63f0100, 0xb7f801e0),
        0x22058: (0x52800041, 0x9400198e, 0xb6f80160), 0x22088: (0x97fff7ed,),
        # Re-arm while busy. On error send FAIL, otherwise non-busy sends OKAY.
        0x23d04: (0xb0000569,), 0x23d10: (0x39574928, 0x913ca294, 0x7100051f, 0x540001e1),
        0x23d30: (0x52800041, 0x94001258, 0xb7f80140),
        0x23d58: (0x940011c9, 0x14000004), 0x23d68: (0x97fff0b5,),
        0x28484: (0x17ffdf56,), 0x20214: (0x1400220d,), 0x20074: (0x14002275,),
        # Secondary flash poll and cancellation of its handle before the boot gate.
        0x27fdc: (0x940002f6,), 0x24cb8: (0xd63f0100,),
        0x24ccc: (0x52800021, 0x72a00022, 0xf9432520, 0x94000e6f),
        0x22160: (0x940006c9,), 0x23c94: (0xb0000573, 0x940011f2, 0xf9432660, 0xb4000160),
        0x23ca8: (0x2a1f03e1, 0xaa1f03e2),
        0x23cb8: (0x94001277, 0xf9400288, 0xf9432660, 0x94001323, 0xf903267f),
        0x28694: (0xf9402d08, 0xd61f0100), 0x28950: (0xf9403908, 0xd61f0100),
    }
    for pc, ops in checks.items():
        require(all(word(pe, pc + 4*i) == op for i, op in enumerate(ops)),
                "different acknowledgement path at " + hex(pc))
    tables = {pc: targets(pe, pc, *spec) for pc, spec in SITES.items()}
    sites = {0x2205c, 0x23d34, 0x2847c, 0x2003c, 0x200f8, 0x28cb4, 0x28f04,
             0x221ec, 0x22404, 0x2062c, 0x249ec, 0x22738}
    paths = (
        (0x21f2c, {0x21f40: False}, {0x2847c, 0x200f8}),
        (0x21f2c, {0x21f40: True, 0x22044: False, 0x22060: True}, {0x2205c}),
        (0x21f2c, {0x21f40: True, 0x22044: True}, {0x2003c, 0x200f8}),
        (0x21f2c, {0x21f40: True, 0x22044: False, 0x22060: False}, {0x2205c, 0x2003c, 0x200f8}),
        (0x23cf4, {0x23d1c: False, 0x23d38: False}, {0x23d34}),
        (0x23cf4, {0x23d1c: False, 0x23d38: True}, {0x23d34, 0x2003c, 0x200f8}),
        (0x23cf4, {0x23d1c: True}, {0x2847c, 0x200f8}),
        (0x28bec, REPLY, {0x28f04}),
        (0x28bec, COMMAND | {0x220dc: True}, {0x2003c, 0x200f8}),
        (0x28bec, COMMAND | gate(b"boot", 1, 0) | TIMER_OK | {0x220dc: False, 0x23ca0: False}, {0x221ec}),
    )
    for root, choices, expected in paths:
        seen, _ = walk(pe, root, choices, tables=tables, stops={0x22404})
        require(seen & sites == expected, "unexpected event route from " + hex(root))
        if 0x221ec in expected:
            require({0x23cb8, 0x23cc4, 0x23cc8} <= seen, "missing poll cancellation")
    return len(paths)


def evidence(image):
    wait_evidence(image)
    routes = review(application(image))
    counts = stable_cases()
    require(counts == {"lookup": 65281, "wait": 255}, "unexpected stable cases")
    ready = completion(0, [1, 1, 0])
    return dict(checked_routes=routes, stable_byte_pairs=counts,
                cleared=follow(ready, 0, 0), busy_again=follow(ready, 1, 0),
                mode_changed=follow(completion(1, []), 1, 0),
                rearm_failure=follow(completion(0, [1], failed_tick=0), 1, 0),
                reconnect_policy=follow(ready, 0, 0, same_session=False),
                timer_cancellation_verified=False, actual_event_order_verified=False,
                persistent_write_ruled_out=False, native_boot_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("abl", type=Path)
    print(json.dumps(evidence(parser.parse_args().abl.read_bytes()), indent=2, sort_keys=True))
