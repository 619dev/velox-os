"""Validate the single run before exporting a small, non-identifying record."""
import csv
from pathlib import Path
import sys

HEADER = "boot event slot attempt confirmed v2 notes_ui".split()
EXPECTED = [
    "1 lock-cut B 1 A 1 0", "2 read-cut B 2 A 1 1", "3 rollback A 0 A 1 1",
    "4 confirm B 1 B 1 1", "5 restart B 0 B 1 1", "6 rescue A 0 unreadable 0 1",
]


def require(ok, stage):
    if not ok:
        raise ValueError(stage)


def ordered(text, tokens):
    pos = 0
    for token in tokens:
        pos = text.index(token, pos) + len(token)


def check(root):
    log = (root / "boot.log").read_text(errors="replace")
    require(log.splitlines()[-1:] == ["M65 PASS"], "incomplete driver")
    require(log.count("M65 boot ") == 6, "unexpected boot count")
    with (root / "results.csv").open(newline="") as source:
        rows = list(csv.reader(source))
    require(rows == [HEADER] + [s.split() for s in EXPECTED], "unexpected chain")
    tokens = ["M65 rejected Signature", "M65 rejected Power", "M65 rejected Content",
              "M65 signed slot published", "M64 validated work.raw 10 1 True",
              "M64 backup and restore byte-identical 268435456"]
    for n, event, slot, _, _, migrated, ui in rows[1:]:
        tokens.append(f"M65 boot {n} {event} {slot}")
        trace = (root / n / "serial.log").read_text(errors="replace")
        require(("M65 B schema=2 notes=10 jpeg=10" in trace) == (slot == "B"), n)
        require(("EXT4-fs (vdb): recovery complete" in trace) == (n in ("2", "3")), n)
        require(("reboot: Power down" in trace) == (not event.endswith("-cut")), n)
        require("V4 ready volume=" in trace and "desktop page=Locked" in trace, n)
        if ui == "1":
            host = (root / n / "host.log").read_text()
            ordered(host, ["desktop page=Home", "V5 storage.get OK", "V5 files.read OK"])
        else:
            require("V5 files.read OK" not in trace, n)
        if not event.endswith("-cut"):
            tokens.append(f"M64 validated data.raw 10 1 {migrated == '1'}")
        if event == "confirm":
            tokens.append("M65 rejected stale receipt")
    ordered(log, tokens + ["M65 PASS"])
    return rows


if __name__ == "__main__":
    csv.writer(sys.stdout, lineterminator="\n").writerows(check(Path(sys.argv[1])))
