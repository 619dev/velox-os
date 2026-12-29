"""Verify a marker in QEMU's synthetic RAM console without a serial device."""
from pathlib import Path
import struct
import subprocess
import tempfile

from ram.verify import require
from ram.warm import reserve
from target.fixture import COMMAND

MARKER = b"VELOX07 waffle pid1 root-ro worker-ready"
MISSING = b"VELOX07 waffle pid1 missing external init"
CONSOLE_SIZE = 0x40000


def unpack_console(zone):
    require(len(zone) == CONSOLE_SIZE, "truncated virtual console")
    signature, cursor, size = struct.unpack_from("<4sII", zone)
    data = zone[12:]
    require(signature == b"DBGC" and 0 < size <= len(data) and cursor < len(data),
            "invalid ramoops header")
    if size < len(data):
        require(size == cursor, "invalid partial ring")
        return data[:size]
    return data[cursor:] + data[:cursor]


def quiet(payload, args, expected, *, kernel="/target/Image", tree="/target/board.dtb"):
    # This address belongs to the QEMU fixture, never the phone.
    dt = reserve(Path(tree).read_bytes())
    Path("quiet.dtb").write_bytes(dt)
    return capture(["-kernel", kernel, "-dtb", "quiet.dtb", "-initrd", payload, "-append", args],
                   expected)


def capture(load, expected, *, missing=False):
    require("-serial" not in load, "serial device in quiet run")
    cmd = COMMAND.copy()
    cmd[cmd.index("-machine") + 1] += ",memory-backend=ram"
    with tempfile.TemporaryDirectory() as folder:
        backing = Path(folder) / "virt.mem"
        subprocess.run(cmd + ["-object", f"memory-backend-file,id=ram,size=2G,mem-path={backing},share=on",
                              "-serial", "none"] + load, timeout=90, check=True)
        with backing.open("rb") as f:
            f.seek(0x70000000 - 0x40000000)
            console = unpack_console(f.read(CONSOLE_SIZE))
    return evidence(console, expected, missing=missing)


def evidence(console, expected, *, missing=False):
    stop = b"reboot: Power down"
    require(not (expected and missing) and console.count(MISSING) == int(missing) and
            (not missing or console.find(MISSING) < console.find(stop)), "unexpected missing-init signal")
    require(console.count(MARKER) == int(expected) and console.count(stop) == 1 and
            (not expected or console.index(MARKER) < console.index(stop)) and
            not any(fault in console for fault in (b"Kernel panic", b"Oops:", b"BUG:", b"Decoding failed")),
            "unexpected RAM console result")
    result = dict(marker_count=console.count(MARKER), console_bytes=len(console), shutdown=True)
    if missing:
        result["missing_init_count"] = console.count(MISSING)
    return result
