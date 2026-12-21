"""Validate guest evidence and export only the six boot outcomes."""
import csv
from pathlib import Path
import sys

EXPECTED = [
    ("B", "1", "locked", "A"), ("B", "2", "home", "A"),
    ("A", "0", "rollback", "A"), ("B", "1", "confirm", "B"),
    ("B", "0", "restart", "B"), ("A", "0", "rescue", "unreadable"),
]


def check(root):
    if (root / "boot.log").read_text().splitlines()[-1:] != ["M63 PASS"]:
        raise ValueError("driver incomplete")
    with (root / "results.csv").open(newline="") as f:
        rows = list(csv.reader(f))
    if rows[1:] != [[str(n), *row, "1"] for n, row in enumerate(EXPECTED, 1)]:
        raise ValueError("unexpected boot outcomes")
    for n, (slot, _, event, _) in enumerate(EXPECTED, 1):
        raw = (root / f"{n}.log").read_text(errors="replace")
        if ("M63 candidate B" in raw) != (slot == "B"):
            raise ValueError(f"slot mismatch at boot {n}")
        if ("EXT4-fs (vdb): recovery complete" in raw) != (n in (2, 3)):
            raise ValueError(f"journal replay at boot {n}")
        markers = ["desktop page=Locked", "desktop page=Home",
                   "desktop page=System", "reboot: Power down"]
        count = {"locked": 1, "home": 2}.get(event, 4)
        pos = 0
        for marker in markers[:count]:
            pos = raw.index(marker, pos) + len(marker)
        if any(marker in raw for marker in markers[count:]):
            raise ValueError(f"unexpected checkpoint at boot {n}")
    return rows


if __name__ == "__main__":
    csv.writer(sys.stdout, lineterminator="\n").writerows(check(Path(sys.argv[1])))
