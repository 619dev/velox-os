"""Export non-identifying counters from the five-turn permission regression."""
from pathlib import Path
import re
import sys

EXPECTED = ["PASS installed 0 A 1", "PASS installed 1 B 1", "PASS installed 2 A 2",
            "PASS installed 3 B 2", "PASS installed 4 A 3"]
COUNTS = {"V4 ready volume=": 6, "V5 files.read EXPIRED": 9,
          "V5 files.read OK": 5, "V5 storage.get NOT_FOREGROUND": 4}
FINAL = ["PASS pair private indexes and blobs", "PASS pair 1 exit=0"]


def lines():
    return EXPECTED + [f"{token} {count}" for token, count in COUNTS.items()] + FINAL


def check(folder):
    host = (folder / "1/host.log").read_text()
    trace = (folder / "1/serial.log").read_text(errors="replace")
    batch = (folder / "batch.log").read_text(errors="replace")
    if ([s for s in host.splitlines() if s.startswith("PASS installed ")] != EXPECTED
            or [s for s in batch.splitlines() if s.startswith("PASS ")] != FINAL
            or host.count("PAIR directory epoch foreign-blob restart PASS") != 4
            or host.count("PAIR seed restart PASS") != 1
            or any(trace.count(k) != v for k, v in COUNTS.items())
            or "start operation timed out" in trace or "reboot: Power down" not in trace):
        raise ValueError("incomplete permission run")
    text = re.sub(r"\x1b\[[0-9;]*m", "", trace)
    pos = 0
    for name in ("device@battery", "device@sensor", "resource@audio", "resource@camera", "resource@network"):
        pos = text.index("Started velox-" + name + ".service", pos) + 1
    return lines()


if __name__ == "__main__":
    print("\n".join(check(Path(sys.argv[1]))))
