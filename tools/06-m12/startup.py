"""Extract monotonic systemd timestamps from the isolated/compile/isolated series."""
import csv
from pathlib import Path
import re
import sys
from regression import SERVICES, require

HEADER = "boot service first_start_s first_started_s elapsed_s timeouts starts".split()


def extract(label, text):
    pattern = (r"\[\s*(\d+\.\d+)\] systemd\[1\]: (Starting|Started) "
               r"velox-(?:device|resource)@(\w+)\.service")
    events = re.findall(pattern, text)
    for name in SERVICES:
        starts = [float(t) for t, event, svc in events if svc == name and event == "Starting"]
        done = [float(t) for t, event, svc in events if svc == name and event == "Started"]
        timeouts = text.count(f"@{name}.service: start operation timed out")
        require(starts and done and starts[0] < done[0], "missing service timeline " + name)
        yield [label, name, f"{starts[0]:.6f}", f"{done[0]:.6f}", f"{done[0]-starts[0]:.6f}",
               str(timeouts), str(len(starts))]


def validate(rows):
    require(rows[0] == HEADER and len(rows) == 16, "timing row count")
    for index, row in enumerate(rows[1:]):
        label, name, start, end, elapsed, failures, attempts = row
        require(label == ("before", "build", "after")[index//5] and name == SERVICES[index % 5],
                "service order")
        require(0 < float(start) < float(end) and abs(float(end)-float(start)-float(elapsed)) < 1e-5,
                "duration")
        require(int(failures) >= 0 and int(attempts) > int(failures), "unrecovered timeout")
        if label != "build":
            require((failures, attempts) == ("0", "1"), "isolated timeout")


if __name__ == "__main__":
    root = Path(sys.argv[1])
    rows = [HEADER]
    for label in ("before", "build", "after"):
        folder = root / label
        status = (folder / "run.log").read_text().splitlines()[-1]
        require(status.startswith("M612 denied, data and fsck OK "), "guest not complete")
        if label == "build":
            start, end = map(float, status.split()[-2:])
            a, b = (int((folder / k).read_text()) for k in ("start", "end"))
            require(max(start, a) < min(end, b), "no build overlap")
        rows.extend(extract(label, (folder / "1/serial.log").read_text(errors="replace")))
    validate(rows)
    csv.writer(sys.stdout, lineterminator="\n").writerows(rows)
