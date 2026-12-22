"""Export a compact summary only after matching ordered driver, guest and QMP events."""
from pathlib import Path
import re
import sys


def ordered(log, tokens):
    pos = 0
    for token in tokens:
        pos = log.index(token, pos) + len(token)


def check(root):
    log = (root / "boot.log").read_text(errors="replace")
    if log.splitlines()[-1:] != ["M67 PASS"] or log.count("M67 boot ") != 2:
        raise ValueError("incomplete run")
    sizes = re.findall(r"^M67 checkpoint bytes ([0-9]+)$", log, re.M)
    if len(sizes) != 1 or not 0 < int(sizes[0]) < 268435456:
        raise ValueError("checkpoint size")
    size = sizes[0]
    events = [
        "M65 rejected Signature", "M67 signed B verified",
        "M67 partial-v2 SIGKILL, original intact, retry verified",
        "M67 boot 1 B GPT verified", "M67 readback 1 v2, note, JPEG, shutdown, fsck OK",
        "M67 checkpoint bytes " + size, "M67 damaged state rejected",
        "M67 delta restored byte-identically", "M67 confirmed B repaired",
        "M67 boot 2 B GPT verified", "M67 readback 2 v2, note, JPEG, shutdown, fsck OK",
        "M67 PASS",
    ]
    if [line for line in log.splitlines() if line.startswith(("M67 ", "M65 rejected "))] != events:
        raise ValueError("unexpected event sequence")
    for n in ("1", "2"):
        conf = (root / (n + ".conf")).read_text()
        trace = (root / n / "serial.log").read_text(errors="replace")
        host = (root / n / "host.log").read_text()
        if n == "1":
            first = conf.strip()
            if "velox.checkpoint=" in first or "M67 checkpoint verified" in trace:
                raise ValueError("unexpected checkpoint")
        elif not re.fullmatch(re.escape(first) + r" velox\.checkpoint=[0-9a-f]{64}", conf.strip()):
            raise ValueError("handoff mismatch")
        ordered(conf, ["DEFAULT velox-B", "root=PARTUUID=", "systemd.wants=m5.service"])
        command = conf.split("  APPEND ", 1)
        if len(command) != 2 or "Kernel command line: " + command[1].strip() + "\n" not in trace:
            raise ValueError("guest command line")
        ordered(trace, ["EXT4-fs (vda2): mounted filesystem", "V4 ready volume=",
                        "desktop page=Home", 'V4 verified installed id="org.example.notes"',
                        "W2 handshake", "V5 storage.get OK", "V5 files.read OK", "reboot: Power down"])
        ordered(trace, ["M65 B schema=2 notes=10 jpeg=10",
                        "M67 pre-checkpoint" if n == "1" else "M67 checkpoint verified",
                        "reboot: Power down"])
        ordered(host, ["desktop page=Home", "V4 application frame", "V5 storage.get OK",
                       "V5 files.read OK", "W1 present home"])
    return "\n".join(events)


if __name__ == "__main__":
    print(check(Path(sys.argv[1])))
