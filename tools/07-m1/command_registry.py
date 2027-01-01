"""Trace pinned ABL Fastboot registration and model prefix lookup. No USB I/O."""
import argparse
import json
from pathlib import Path
import struct

from boot_selection import application
from device import require
from rehearse import record
from slot_fallback import branch_target, walk
from slot_prefix import STOPS, cases
from slot_scan import review_scan
from slot_tables import SITES, targets
from target.handoff import address, word
from usb_receive import inspect

HANDLERS = {b"getvar:": 0x268f8, b"download:": 0x26b9c, b"boot": 0x25afc}


def registration(pe):
    # Table loop loads a pair at base + cursor + 16, including the last pair.
    base = address(pe, 0x237ac, 0x237b0, 20)
    require(base == 0x9a798 and address(pe, 0x223c4, 0x223c8, 20) == 0xd0640,
            "different table or command list")
    checks = {
        0x237a8: (0xaa1f03f3,),
        0x237b4: (0xf105827f, 0x540000c0, 0x8b130288, 0xa9410500, 0x940000a6,
                  0x91004273, 0x17fffffa, 0x97ff9607, 0x72001c1f, 0x540004c0),
        # 32-byte node. Allocation failure branches around the head store.
        0x23a6c: (0xaa0003f5, 0x52800400, 0xaa0103f3, 0x9400138a, 0xb4000240,
                  0xaa0003f4, 0xf9000415, 0xaa1503e0, 0x97ff79fa, 0xb0000568,
                  0xf9000e93, 0xb9001280, 0xf9432109, 0xf9000289, 0xf9032114),
        0x288ac: (0x17ff72e8,),
        # Teardown pops the same head. Only model the interval before teardown.
        0x22580: (0xd0000573, 0xf9432260, 0xb40000a0, 0xf9400008, 0xf9032268,
                  0x97ff8bb7, 0x17fffffb),
        # NUL termination, length and prefix comparison, next pointer traversal.
        0x220e0: (0xf101001f, 0x52800808, 0x9a883015, 0xaa0103f3, 0x3835683f),
        0x22d0: (0x38746a68, 0x34000148), 0x22f4: (0x91000694, 0x17fffff6),
        0x2308: (0xaa1403e0,),
        0x25d0: (0x34000148, 0x6b08013f, 0xfa420a60, 0x540000e3, 0x910006b5,
                 0x91000694, 0xd1000673, 0x398002a9, 0x39800288, 0xb5fffee9, 0xcb080120),
        0x223cc: (0xf9400294, 0xb40001f4, 0xf9400681, 0xaa1303e0, 0xb9401282,
                  0x97ff8057, 0xb5ffff40, 0xb9401289),
        # Deferred command context contains a length and a pointer, not a copy.
        0x22158: (0x940018d0, 0xb4000640),
        0x28498: (0xaa1303e0, 0xaa1403e2, 0x17ff6827),
        0x221ac: (0xaa1403e3, 0xa9004c15), 0x221c4: (0xd63f0100,),
        0x221e0: (0x9400192d, 0xb7f801c0, 0xb50001e0, 0x1400009c),
        0x23dac: (0xaa0103f3,), 0x23de0: (0xa9400660, 0x97fff8b3),
    }
    require(all(word(pe, pc + 4*i) == op for pc, ops in checks.items()
                for i, op in enumerate(ops)), "different command list operations")
    require(pe.startswith(b"download\0", address(pe, 0x22150, 0x22154, 1))
            and address(pe, 0x22150, 0x22154, 1) == address(pe, 0x28930, 0x28934, 0),
            "different deferral comparison")
    require(address(pe, 0x22198, 0x2219c, 2) == 0x23d9c, "different deferred callback")
    calls = set()
    for pc in range(0x1000, 0x9a000, 4):
        op = word(pe, pc)
        if op & 0x7c000000 == 0x14000000 and branch_target(pc, op, 26, 0) == 0x23a5c:
            calls.add(pc)
    require(calls == {0x237c4, 0x237ec, 0x23800, 0x23814}, "different registration sites")
    pairs = [struct.unpack_from("<QQ", pe, base + 16 + i) for i in range(0, 0x160, 16)]
    for pc in sorted(calls - {0x237c4}):
        pairs.append((address(pe, pc-16, pc-12, 0), address(pe, pc-8, pc-4, 1)))
    entries = []
    for ptr, handler in pairs:
        name, nul, _ = pe[ptr:ptr+65].partition(b"\0")
        require(nul and name and name.isascii() and 0x1000 <= handler < 0x9a000
                and not handler % 4, "invalid command entry")
        entries.append((name, handler))
    require(len(dict(entries)) == len(entries), "duplicate command")
    return entries


def lookup(entries, command, failed=None):
    """Empty initial head, one pass, optional single unsuccessful allocation."""
    require(0 < len(command) <= 64 and command.isascii() and b"\0" not in command,
            "outside modeled commands")
    nodes = (pair for pair in reversed(entries) if pair[0] != failed)
    for index, (name, handler) in enumerate(nodes, 1):
        if command.startswith(name):
            return handler, command[len(name):], index
    return None


def simulate(entries, size):
    require(0 < size < 1 << 32, "bad strict length")
    results = {}
    for prefix, suffix in ((b"getvar:", b"current-slot"), (b"download:", b"%08x" % size),
                           (b"boot", b"")):
        command = prefix + suffix
        match = lookup(entries, command)
        require(match and match[:2] == (HANDLERS[prefix], suffix), "wrong command target")
        for failed, _ in entries:
            alternate = lookup(entries, command, failed)
            require(alternate is None if failed == prefix else alternate and alternate[:2] == match[:2],
                    "unexpected fallback handler")
        results[prefix.decode()] = dict(position=match[2], handler=hex(match[0]),
                                        single_failure_cases=len(entries), own_failure_unmatched=True)
    return results


def evidence(image):
    pe = application(image)
    inspect(pe)
    review_scan(pe)
    entries = registration(pe)
    size = record("strict-ota")["payload_bytes"]
    require(all(case["dispatch_bytes"] == size for group in record("usb-receive")["cases"].values()
                for case in group.values()), "different receive length")
    tables = {pc: targets(pe, pc, *spec) for pc, spec in SITES.items()}
    flags = record("installed-firmware")["gpt"]["attribute_bytes"]
    choices = cases(flags["boot_a"], flags["boot_b"])["suffix_present"]

    def reachable(root, branches=None):
        return walk(pe, root, choices | (branches or {}),
                    tables=tables, stops=STOPS | {0x22404})[0]

    require({0x237a8, 0x237c4, 0x23aa4} <= reachable(0xe68c), "registration not reached")
    require(0x23aa4 not in reachable(0x23ac4), "failure reaches insertion")
    for root in (0x220b0, 0x23d9c):
        seen = reachable(root)
        require(0x22404 in seen and not seen & {0x23aa4, 0x22590, 0x13ffc},
                "different dispatch path")
    # The download prefix bypasses deferral. For a different command,
    # a successful timer setup returns before the linked-list search.
    direct = reachable(0x220b0, {0x2215c: True})
    require(0x22404 in direct and 0x221c4 not in direct, "unexpected download deferral")
    deferred = reachable(0x220b0, {0x2215c: False, 0x22174: False, 0x2217c: False,
                                   0x2218c: False, 0x221c8: False, 0x221e4: False, 0x221e8: False})
    require({0x221c4, 0x221e0, 0x221ec} <= deferred and 0x22404 not in deferred,
            "unexpected synchronous dispatch")
    return dict(base=simulate(entries[:22], size), extended=simulate(entries, size),
                strict_bytes=size, deferred_reuses_command_pointer=True,
                runtime_list_verified=False, deferred_buffer_lifetime_verified=False,
                bootloader_acceptance_verified=False, persistent_write_ruled_out=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("abl", type=Path)
    print(json.dumps(evidence(parser.parse_args().abl.read_bytes()), indent=2, sort_keys=True))
