"""Offline ABL USB receive and dispatch replay for the pinned strict kernel."""
import argparse
import json
from pathlib import Path

from boot_selection import application, review
from builtin.check import digest
from device import require
from rehearse import record
from slot_fallback import walk
from slot_tables import SITES, targets
from target.download import check
from target.handoff import address, word
from target.image_v4 import encode, original_payload

CAPS = (4 << 20, 16 << 20)


def inspect(pe):
    review(pe)
    flag = address(pe, 0x26d68, 0x26d6c, 9)
    total = address(pe, 0x21e68, 0x21e6c, 21)
    count = address(pe, 0x223ec, 0x223f0, 10)
    require(flag == address(pe, 0x1ff7c, 0x1ff80, 8) == address(pe, 0x21f2c, 0x21f30, 8)
            == 0xd05d4 and total == flag + 28 and count == flag + 36
            and count + 48 == 0xd0628, "different receive state")
    checks = {
        # Download length, maximum and entry into data mode.
        0x26bf0: (0xd0000548, 0xf902f900, 0xb4000460),
        0x26c04: (0xf9431d08, 0xeb08001f, 0x54000729),
        0x26d64: (0x52800028,), 0x26d70: (0x39000128, 0xf802413f),
        # Both the first receive request and the completion event use
        # the data pointer getter in mode 1. Other modes use command RAM.
        0x23c28: (0xb0000569, 0x9400120d, 0xf9431520),
        0x23c5c: (0xb0000569, 0x94001200, 0x39575120),
        0x28d64: (0x97ffebbb,), 0x28d74: (0x97ffdc7e, 0xaa0003f3, 0x7100069f,
                                        0x54000ba1, 0x97ffeba6, 0xaa0003e2),
        0x28c38: (0x97ffec06, 0xf9400ff3, 0x7100041f, 0x540013c1,
                  0x97ffebf5, 0xaa0003e1, 0x1400009d),
        0x28ec0: (0xf944c101, 0xaa1303e0, 0x97ffe3cb),
        0x21e04: (0xaa0103f3, 0xaa0003f4), 0x21e60: (0x39575108, 0x360007a8),
        # min(remaining, reported); next request starts at base + count.
        0x21e74: (0xa94026a8, 0xcb09010a, 0xeb14015f, 0x9a94314a, 0x8b090149,
                  0xeb08013f, 0xf90006a9, 0x54000781),
        0x21f8c: (0x97fff7f8, 0xf0000568, 0xaa0003e1, 0x52800020, 0xf942fd08,
                  0x8b080262, 0xd63f0280),
        0x1ff90: (0xf841c109, 0xf8424108, 0xcb080133),
        0x1ffb4: (0x52a00808,), 0x1ffbc: (0x52a02008,),
        0x1ffd8: (0xeb08027f, 0x54000203), 0x1fff8: (0x52a00813,),
        0x20000: (0x52a02013,), 0x2002c: (0xaa1303e0,),
        # Clear mode on completion. Dispatch matching prefix with x1=data,
        # w2=low 32 bits of count, x0=command suffix.
        0x25b10: (0x2a0203f3, 0xaa0103f4),
        0x21f38: (0x3900011f,), 0x21f7c: (0x1400004d,),
        0x223dc: (0xb9401282, 0x97ff8057, 0xb5ffff40, 0xb9401289),
        0x223f4: (0xf9400e88, 0xf9401941, 0x8b090260, 0xb9400142, 0xd63f0100),
    }
    require(all(word(pe, pc + 4*i) == op for pc, ops in checks.items()
                for i, op in enumerate(ops)), "changed USB receive path")
    tables = {pc: targets(pe, pc, *spec) for pc, spec in SITES.items()}
    paths = {}
    landmarks = {0x22404, 0x21fa4, 0x21f38}
    for name, command, partial, end in (("command", True, False, 0x22404),
                                        ("partial", False, True, 0x21fa4),
                                        ("complete", False, False, 0x21f38)):
        choices = {0x28c44: command, 0x21e64: command, 0x21e90: partial}
        seen, pending = walk(pe, 0x28c38, choices, tables=tables, stops={0x22404})
        require(seen & landmarks == {end} and not seen & {0x13c20, 0x13684, 0x13ffc},
                "unexpected callback or slot path")
        paths[name] = len(pending)
    return paths


def dispatch(memory, offset, count, payload):
    require(type(offset) is int and offset >= 0 and type(count) is int
            and 0 < count < 1 << 32 and offset + count <= len(memory), "invalid dispatch range")
    require(memoryview(memory)[offset:offset+count] == payload, "different dispatch buffer")


def replay(payload, cap, *, short=None):
    """Stable mode and cap. Reject abnormal completions instead of clamping."""
    require(cap in CAPS and 0 < len(payload) < 1 << 32, "bad transfer")
    memory = bytearray(len(payload))
    count = requests = 0
    while count < len(payload):
        requested = min(cap, len(payload) - count)
        received = short if requests == 0 and short is not None else requested
        require(type(received) is int and 0 < received <= requested, "invalid completion")
        end = count + received
        memory[count:end] = payload[count:end]
        count = end
        requests += 1
    dispatch(memory, 0, count, payload)
    return dict(requests=requests, final_bytes=received, dispatch_bytes=count)


def evidence(abl, boot, kernel):
    pending = inspect(application(abl))
    stock = record("receipt")["partitions"]["boot"]
    require(len(boot) == stock["size"] and digest(boot) == stock["sha256"], "wrong stock boot")
    payload = encode(kernel, original_payload(boot)[0])
    info = check(abl, payload, record("fastboot"))
    for name in ("strict-v4", "strict-ota"):
        data = record(name)
        require(info["payload_sha256"] == data["payload_sha256"] and
                len(payload) == data["payload_bytes"], "different strict payload")
    cases = {}
    for cap in CAPS:
        cases[str(cap)] = dict(full=replay(payload, cap), short_first=replay(payload, cap, short=4096))
    return dict(cases=cases, payload_sha256=info["payload_sha256"], unresolved_indirect_sites=pending,
                shared_data_pointer_slot=True, runtime_pointer_verified=False,
                command_registration_verified=False, persistent_write_ruled_out=False,
                native_boot_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("abl", "boot", "kernel"):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    print(json.dumps(evidence(args.abl.read_bytes(), args.boot.read_bytes(), args.kernel.read_bytes()),
                     indent=2, sort_keys=True))
