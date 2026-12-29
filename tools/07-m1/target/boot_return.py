"""Compare post-load exits of two callers in the pinned waffle ABL, offline."""
from device import require
from slot_fallback import branch_target
from target.handoff import address, word

# Stop at policy handling, launch attempt, spin, or CmdBoot return.
ENDS = {0xee5c: "policy_path", 0xeef0: "fastboot_call", 0xef7c: "spin",
        0x28964: "command_return"}
EVENTS = {0x25c50: "FAIL", 0x25c7c: "OKAY", 0x25c8c: "BootLinux", 0xee4c: "BootLinux"}


def paths(pe, start, choices):
    """Explore both logging branches. Assume calls return and stack checks pass."""
    todo = [(start, ())]
    seen, exits = set(), set()
    while todo:
        pc, events = todo.pop()
        if pc in ENDS:
            exits.add(events + (ENDS[pc],))
            continue
        require(0xea98 <= pc <= 0xeae0 or 0xedb0 <= pc <= 0xef7c or
                0x25bfc <= pc <= 0x25c90 or pc == 0x28960, "unexpected boot exit")
        if (pc, events) in seen:
            continue
        seen.add((pc, events))
        if pc in EVENTS:
            require(EVENTS[pc] not in events, "repeated boot event")
            events += (EVENTS[pc],)
        op = word(pe, pc)
        if op & 0xfc000000 == 0x14000000:
            todo.append((branch_target(pc, op, 26, 0), events))
            continue
        if op & 0xff000010 == 0x54000000 or op & 0x7e000000 in (0x34000000, 0x36000000):
            width = 14 if op & 0x7e000000 == 0x36000000 else 19
            if choices.get(pc) is not False:
                todo.append((branch_target(pc, op, width, 5), events))
            if choices.get(pc) is True:
                continue
        require(op & 0xfe000000 != 0xd6000000, "unreviewed indirect transfer")
        todo.append((pc+4, events))
    return exits


def audit(pe):
    # Both calls reach LoadImageAndAuth. The reply helpers pass their
    # prefixes to the same sender. Do not infer actual USB delivery.
    checks = {
        # BootLinux has a nonzero return on its insufficient-space path.
        0x779c: 0x94000a95, 0x77a0: 0xb24003bb, 0x77b8: 0x5400aee1,
        0x77bc: 0xaa1b03e0, 0x77dc: 0xd65f03c0,
        0xea94: 0x94008fac, 0xea98: 0xb40018c0, 0xee4c: 0x97ffdf9e,
        0xee50: 0xb94033e8, 0xee54: 0x7100051f, 0xee58: 0x54000281,
        0xe5b8: 0xd63f0100, 0xe5bc: 0xaa0003f3, 0xeeb0: 0xb7f80493,
        0xeef0: 0x9400680a, 0xef7c: 0x14000000,
        0x25bf8: 0x94000aaf, 0x286c4: 0x140028a0, 0x25bfc: 0xb4000100,
        0x25c24: 0x54000089, 0x25c44: 0x540001a2, 0x25c50: 0x97ffe8fb,
        0x20074: 0x14002275, 0x20214: 0x1400220d, 0x28a4c: 0x17ffdd8c,
        0x25c64: 0x54000181, 0x25c74: 0x14000b3b, 0x28964: 0xd65f03c0,
        0x25c7c: 0x94000a00, 0x28484: 0x17ffdf56, 0x25c80: 0x94000b87,
        0x25c8c: 0x97ff840e, 0x25c90: 0x17fffff1,
    }
    require(all(word(pe, pc) == op for pc, op in checks.items()), "different boot callers")
    for pc, reg, prefix in ((0x2006c, 0, b"FAIL\0"), (0x2020c, 0, b"OKAY\0"),
                            (0x25c04, 2, b"Failed to load/authenticate boot image"),
                            (0xead4, 1, b"LoadImageAndAuth failed"),
                            (0xeee4, 1, b"Launching fastboot"),
                            (0x7794, 1, b"Not Enough space left to load kernel image"),
                            (0x6e38, 1, b"BootLinux: invalid parameter")):
        require(pe.startswith(prefix, address(pe, pc, pc+4, reg)), "different boot message")
    cases = {}
    for name, loaded, fits, limit in (("load_error", False, True, True),
                                      ("incomplete", True, False, True),
                                      ("over_limit", True, True, False),
                                      ("boot_linux_returns", True, True, True)):
        exits = paths(pe, 0x25bfc, {0x25bfc: loaded, 0x25c24: fits, 0x25c44: limit, 0x25c64: False})
        expected = ("OKAY", "BootLinux", "command_return") if loaded and fits and limit else (
            "FAIL", "command_return")
        require(exits == {expected}, "different command exit")
        cases[name] = list(expected)
    normal = {}
    for loaded in (False, True):
        exits = paths(pe, 0xea98, {0xea98: loaded})
        prefix = ("BootLinux",) if loaded else ()
        require(exits == {prefix + (end,) for end in ("fastboot_call", "policy_path", "spin")},
                "different ordinary fallback")
        normal["boot_linux_returns" if loaded else "load_error"] = sorted(map(list, exits))
    return dict(command=cases, ordinary=normal, assumes_calls_return=True,
                reply_delivery_verified=False, independent_recovery_verified=False,
                kernel_entry_verified=False)
