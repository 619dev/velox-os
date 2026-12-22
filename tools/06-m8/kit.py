"""Check the public recovery evidence in a clean source export."""
import csv
import hashlib
from pathlib import Path
import re

from report import STEPS, CATEGORIES, require


def verify(root):
    results = root / "docs/06-m8/results.txt"
    bus = root / "docs/06-m8/dbus.csv"
    review = root / "docs/05-review/legacy-restart.txt"
    lines = results.read_text().splitlines()
    require(lines[:-1] == STEPS, "recovery record")
    require(re.fullmatch(r"guest socket=[01], chromium socket=0, session address=0", lines[-1]),
            "review isolation changes before delivery")
    with bus.open(newline="") as f:
        header, *rows = csv.reader(f)
    require(header == ["boot", *CATEGORIES, "other"], "diagnostic columns")
    require([row[0] for row in rows] == ["M7-trial", "M7-recovered", "M8-recovered"], "boot IDs")
    for row in rows:
        require(len(row) == len(header) and all(n.isdecimal() for n in row[1:]), "diagnostic counts")
        require(row[-1] == "0", "unclassified D-Bus error")
    tree = root / "docs/06-m8/tree.csv"
    with tree.open(newline="") as f:
        raw, packed = csv.DictReader(f)
    require(raw["tree"] == "raw" and packed["tree"] == "packed"
            and int(raw["bytes"]) > int(packed["bytes"]) > 0
            and raw["seconds"] == packed["seconds"] == "12"
            and packed["linux_banner"] == "1", "DTB comparison")
    records = review.read_text().splitlines()
    for n in (1, 2):
        require(f"boot {n} denied, clean shutdown, fsck and legacy comparison OK" in records,
                "missing standard boot")
    for path in (results, bus, tree, review, root / "docs/06-m8.md", root / "docs/en/06-m8.md"):
        print(hashlib.sha256(path.read_bytes()).hexdigest(), " " + str(path.relative_to(root)))


if __name__ == "__main__":
    verify(Path.cwd())
