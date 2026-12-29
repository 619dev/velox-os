"""Offline status propagation from the pinned ABL's mode-1 error branches."""
from device import require
from slot_fallback import branch_target


# First instruction after each service returns, expected failure destination.
FAILURES = {
    "read": (0x141a4, 0x14608),
    "entries_crc": (0x144a0, 0x14650),
    "header_crc": (0x144e8, 0x14650),
    "write": (0x14548, 0x146f4),
    "flush": (0x145d0, 0x148a4),
}


def failure_target(pc, op, status):
    require(type(status) is int and 0 <= status < 1 << 64, "invalid service status")
    if op & 0xfff8001f == 0xb7f80000:  # TBNZ x0, #63
        return branch_target(pc, op, 14, 5) if status >> 63 else pc+4
    require(op & 0xff00001f == 0xb5000000, "expected CBNZ x0")
    return branch_target(pc, op, 19, 5) if status else pc+4


def cleanup_paths(pe, start):
    """All logging choices must converge at buffer cleanup. Assume calls return."""
    from target.handoff import word
    calls = {0x1adc, 0x6ca4, 0x18784, 0xb0ac, 0x18770, 0x14fc, 0x18804, 0x188e4}
    pending = [start]
    seen = set()
    while pending:
        pc = pending.pop()
        if pc == 0x14740:
            continue
        require(0x14608 <= pc < 0x14740 or 0x148a4 <= pc <= 0x148ec,
                "error path left reviewed blocks")
        if pc in seen:
            continue
        seen.add(pc)
        op = word(pe, pc)
        if op & 0xfc000000 == 0x94000000:
            require(branch_target(pc, op, 26, 0) in calls, "unexpected error handler call")
        elif op & 0xfc000000 == 0x14000000:
            target = branch_target(pc, op, 26, 0)
            require(pc < target <= 0x14740 or (pc, target) == (0x148ec, 0x1473c),
                    "unexpected error jump")
            pending.append(target)
            continue
        elif op & 0xff000010 == 0x54000000:
            target = branch_target(pc, op, 19, 5)
            require(pc < target <= 0x14740 or (pc >= 0x148a4 and target == 0x14740)
                    or 0x148a4 <= pc < target <= 0x148ec, "unexpected error branch")
            pending.append(target)
        else:
            # Only the reviewed data operations in the logging blocks.
            require(op in (0x72001c1f, 0xaa0003f8, 0x52b00000, 0xaa1803e2,
                           0xaa1603e2, 0xaa1303e2) or
                    op & 0x9f00001f == 0x90000001 or op & 0xffc003ff == 0x91000021,
                    "unexpected error handler operation")
        pending.append(pc+4)
    return seen


def evidence(pe):
    from target.handoff import word
    # The update returns via restored LR. Both wrappers set their own
    # result to zero, independently of x0 left by the cleanup service.
    blocks = {
        0x14740: (0xf9400be0, 0x97ffc34b, 0xd0000429, 0xf9464fe8, 0x9400101c,
                  0x54000d21, 0x913283ff, 0x940010c7, 0xa8c67bfd, 0xd65f03c0),
        0x18a78: (0xa9454ff4, 0xa94457f6, 0xa9435ff8, 0xa94267fa, 0xa9416ffc, 0xd65f03c0),
        0x187a8: (0xd0000409, 0xf94007e8, 0x91002129, 0xf9400129, 0xeb08013f, 0xd65f03c0,
                  0x91002129, 0xf9400129, 0xeb08013f, 0xd65f03c0),
        # ClearUnbootable -> CmdBoot -> loader call.
        0x18b38: (0xd360fd29, 0x29002408, 0x52800020, 0x17ffed2e),
        0x1710c: (0x9400068b, 0xaa1f03f3, 0x940005a5, 0x540002e1, 0xaa1303e0,
                  0xa9414ffe, 0x14000679),
        0x18b08: (0x910083ff, 0xd65f03c0),
        0x25be0: (0x97ffc530, 0xb4000080),
        0x25bf4: (0x900003e3, 0x94000aaf),
        # Active flags -> FindBootableSlot -> loader's suffix check.
        0x169d4: (0x52800020, 0xa94257f6, 0xa9415ffe, 0x910103ff, 0x17fff586),
        0x1746c: (0x97fffd31, 0xaa1f03f4, 0x14000108),
        0x17894: (0xf0000409, 0xf9401fe8, 0x940003c9, 0x54001021, 0xaa1403e0,
                  0xa9474ff4, 0xa94657f6, 0xa9455ff8, 0xa94467fe, 0x910203ff, 0xd65f03c0),
        0x32cc4: (0x97ff912d, 0xb40005a0),
        0x32d7c: (0x9104c3e0, 0x97ff8c08),
    }
    for start, ops in blocks.items():
        require(all(word(pe, start+4*i) == op for i, op in enumerate(ops)),
                "different table status propagation")
    tests = {}
    for name, (pc, target) in FAILURES.items():
        op = word(pe, pc)
        require(failure_target(pc, op, 1 << 63) == target, "different service error exit")
        cleanup_paths(pe, target)
        tests[name] = "nonzero" if failure_target(pc, op, 1) == target else "bit63"
    return dict(error_conditions=tests, assumes_helpers_return=True, assumes_stack_checks_pass=True,
                clear_unbootable=dict(result=0, next_call="0x25bf8"),
                find_bootable_slot=dict(result=0, next_call="0x32d80"),
                media_success_verified=False, physical_continuation_observed=False)
