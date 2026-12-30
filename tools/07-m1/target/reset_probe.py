"""Classify the ARM64 PSCI call in a QEMU-only diagnostic boot."""
from pathlib import Path
import re

from ram.verify import require

# Reviewed ARM64 Image link base and instruction sequences from the pinned
# target System.map and Image. Search again when the kernel moves functions.
LINK = 0xffffffc008000000
SMC = bytes.fromhex("5f2403d5fd7bbfa9fd0300911f2003d5030000d4e40b40f9800400a9820c01a9")
# psci_sys_reset selects 0xc4000012 or 0x84000009. The first 32 bytes
# load reboot_mode and the feature flag, including PC-relative offsets.
SELECT = bytes.fromhex("400280520080b87203000014200180520080b0723f2303d5fd7bbfa9fd030091")
FEATURES = 0x8400000a
RESET2 = 0xc4000012
RESET = 0x84000009
NOT_SUPPORTED = 0xffffffffffffffff
REGISTERS = re.compile(r"^ PC=([a-f0-9]{16}) X00=([a-f0-9]{16}) X01=([a-f0-9]{16})\n"
                       r"X02=([a-f0-9]{16}) X03=([a-f0-9]{16}) ", re.M)


def addresses(image):
    require(image.count(SMC) == image.count(SELECT) == 1, "unrecognized PSCI routines")
    smc, handler = image.index(SMC), image.index(SELECT) - 32
    require(smc % 4 == handler % 4 == 0 and 0 <= smc < handler
            and image[handler+8:handler+16] == bytes.fromhex("08791e121f050071"),
            "unexpected PSCI handler layout")
    return LINK + smc, LINK + handler


def options():
    smc, handler = addresses(Path("Image").read_bytes())
    return ["-d", "cpu,int", "-dfilter", f"{smc:#x}+0x40,{handler:#x}+0x4"]


def classify(trace, mode, sites):
    require(mode in ("cold", "warm"), "unexpected diagnostic mode")
    smc, handler = sites
    rows = [tuple(int(v, 16) for v in m.groups()) for m in REGISTERS.finditer(trace)]
    queries = [i for i, row in enumerate(rows) if row == (smc, FEATURES, RESET2, 0, 0)]
    require(len(queries) == 1 and queries[0]+1 < len(rows), "missing or duplicate RESET2 query")
    reply = rows[queries[0]+1]
    require(reply[0] == smc+20 and reply[1] in (0, NOT_SUPPORTED), "unknown RESET2 response")
    supported = reply[1] == 0
    handlers = [i for i, row in enumerate(rows) if row[0] == handler]
    require(handlers == [len(rows)-2] and handlers[0] > queries[0]+1
            and rows[-2][2] == int(mode == "warm"), "wrong Linux reboot mode")
    use_warm = supported and mode == "warm"
    calls = [row for row in rows if row[0] == smc and row[1] in (RESET, RESET2)]
    require(calls == [rows[-1]] and rows[-1] == (smc, RESET2 if use_warm else RESET, 0, 0, 0),
            "unexpected PSCI reset call")
    return dict(linux_mode=mode, system_reset2_advertised=supported,
                request="SYSTEM_RESET2" if use_warm else "SYSTEM_RESET",
                warm_fallback=mode == "warm" and not supported, virtual_hardware=True,
                physical_warm_reset_verified=False)
