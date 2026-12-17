"""Independent assertions against ARM64 serial and host evidence."""
from collections import Counter
from pathlib import Path
import re
import sys


def audit(root):
    serial = (root / "serial.log").read_text(errors="replace")
    host = (root / "host.log").read_text()
    for token in ("M2 routes PASS", "02-01 PASS clean shutdown",
                  "frame=Recent", "frame=Panel", "frame=Context"):
        if token not in host:
            raise ValueError(token)
    # The shutdown-only --protect invocation also executes the Rust checks.
    if serial.split("M1 attached", 1)[0].count("M2 matrix PASS rounds=10") != 1:
        raise ValueError("missing startup boundary checks")
    for token, count in {
        "M4 connected": 1, "restarts=0": 3,
        "M2 back request ": 6, "M2 back timeout unresponsive": 1,
        "MT Counter cancel": 8, "TAP Counter": 1, "M1 desync": 0,
        "M5 ui stalled": 0, "panicked at": 0, "FAIL": 0,
    }.items():
        if serial.count(token) != count:
            raise ValueError((token, serial.count(token), count))
    edges = re.findall(r"MT Counter (down [01]|up [01]|cancel)|TAP Counter (\d+)", serial)
    received = [edge or f"tap {index}" for edge, index in edges]
    cancelled = ["down 0", "cancel"]
    expected = (cancelled * 6 + ["down 0", "down 1", "up 1", "up 0"] +
                cancelled * 2 + ["down 0", "up 0", "tap 0", "down 0", "up 0"])
    if received != expected:
        raise ValueError(("contact lifecycle", received))
    actions = Counter(re.findall(r"M2 action=(\w+)", serial))
    if actions != Counter(Home=10, Resume=10, Back=8, Recent=6, Panel=2,
                          Context=1, Buttons=2):
        raise ValueError(actions)
    if set(re.findall(r"M4 count=(\d+)", serial)) != {"0", "1"}:
        raise ValueError("unexpected Counter change")
    print("PASS ARM64 threshold rounds=10 cancel=8 Counter taps=1 connections=1")
    print("PASS", dict(actions))
    print("PASS back requests=6 timeouts=1 restarts=0 clean shutdown")


if __name__ == "__main__":
    audit(Path(sys.argv[1]))
