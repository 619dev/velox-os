"""Check candidate-preparation records in the exported tree, without granting release approval."""
import csv
from pathlib import Path
import hashlib

from report import campaign, require, STEPS


def verify(root):
    docs = root / "docs"
    folder = docs / "06-m9"
    events = folder / "results.txt"
    counts = folder / "dbus.csv"
    cycles = folder / "cycles.csv"
    review = docs / "05-review/legacy-cut.txt"
    require(events.read_text().splitlines() == STEPS, "cold boot record")
    require((folder / "soak.txt").read_text().strip() == campaign(cycles), "campaign summary")
    with counts.open(newline="") as f:
        cols, baseline, first, second = csv.reader(f)
    with (docs / "06-m8/dbus.csv").open(newline="") as f:
        previous = list(csv.reader(f))
    require(cols == previous[0] and baseline == ["M8", *previous[-1][1:]], "M8 reference")
    for n, row in enumerate((first, second), 1):
        require(len(row) == len(cols) and row[0] == f"M9-{n}" and
                all(v.isdecimal() for v in row[1:]), "D-Bus counters")
        require(row[1:4] == ["0", "0", "0"] and row[-1] == "0" and
                int(row[4]) <= int(baseline[4]), "review D-Bus regression")
    probe = folder / "bus-check.txt"
    require(probe.read_text().splitlines() == [
        "original account table, UID 61008, session query received no reply",
        "private account table, UID 61008, session and system ListNames succeeded",
        "both private buses refused service name ownership",
    ], "private bus probe")
    text = review.read_text()
    for token in ("boot 1 denied, QEMU killed", "boot 2 journal recovery complete",
                  "boot 2 denied, clean shutdown", "boot 3 denied, clean shutdown"):
        require(token in text, "0.5 review")
    for file in (events, counts, probe, folder / "web-host.sha256", cycles, folder / "soak.txt", review, docs / "06-m9.md",
                 docs / "en/06-m9.md"):
        print(hashlib.sha256(file.read_bytes()).hexdigest(), " " + str(file.relative_to(root)))


if __name__ == "__main__":
    verify(Path.cwd())
