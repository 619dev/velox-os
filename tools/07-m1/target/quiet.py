"""Verify a marker in QEMU's synthetic RAM console without a serial device."""
from pathlib import Path
import struct
import subprocess
import tempfile

from ram.verify import require
from ram.warm import reserve
from target.fixture import COMMAND

MARKER = b"VELOX07 waffle pid1 root-ro worker-ready"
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
    cmd = COMMAND.copy()
    cmd[cmd.index("-machine") + 1] += ",memory-backend=ram"
    with tempfile.TemporaryDirectory() as folder:
        backing = Path(folder) / "virt.mem"
        subprocess.run(cmd + ["-object", f"memory-backend-file,id=ram,size=2G,mem-path={backing},share=on",
                              "-kernel", kernel, "-dtb", "quiet.dtb", "-initrd", payload,
                              "-serial", "none", "-append", args], timeout=90, check=True)
        with backing.open("rb") as f:
            f.seek(0x70000000 - 0x40000000)
            console = unpack_console(f.read(CONSOLE_SIZE))
    require(console.count(MARKER) == int(expected) and b"Kernel panic" not in console and
            b"reboot: Power down" in console, "unexpected RAM console result")
    return dict(marker_count=console.count(MARKER), console_bytes=len(console), shutdown=True)
