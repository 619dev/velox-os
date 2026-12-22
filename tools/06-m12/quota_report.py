"""Report first attempts only, preserving actual timeout events."""
import csv
from pathlib import Path
import re
import sys
from regression import SERVICES, require

HEADER = "case service start_s result_s elapsed_s first_result throttled_periods".split()


def extract(root):
    yield HEADER
    for case, limit in (("control", "max"), ("constrained", "50000")):
        folder = root / case
        run = (folder / "run.log").read_text()
        require(f"M612 boot observation finished\n{limit} 100000\n" in run, "quota not applied")
        periods, = re.findall(r"^nr_throttled (\d+)$", run, re.M)
        text = (folder / "1/serial.log").read_text(errors="replace")
        for service in SERVICES:
            prefix = r"\[\s*(\d+\.\d+)\] systemd\[1\]: "
            unit = rf"velox-(?:device|resource)@{service}\.service"
            start = re.search(prefix + "Starting " + unit, text)
            end = re.search(prefix + "(Started " + unit + "|" + unit + ": start operation timed out)", text)
            require(start and end, "missing first result for " + service)
            elapsed = float(end[1]) - float(start[1])
            result = "started" if end[2].startswith("Started") else "timeout"
            yield [case, service, start[1], end[1], f"{elapsed:.6f}", result, periods]


def validate(rows):
    require(rows[0] == HEADER and len(rows) == 11, "quota records")
    for i, row in enumerate(rows[1:]):
        case, name, start, stop, elapsed, result, periods = row
        require((case, name) == (("control", "constrained")[i//5], SERVICES[i % 5]), "quota case")
        require(0 < float(start) < float(stop) and abs(float(stop)-float(start)-float(elapsed)) < 1e-5,
                "quota time")
        require(result in ("timeout", "started") and (i >= 5 or result == "started"), "quota result")
        require((int(periods) > 0) == (i >= 5), "throttling")


if __name__ == "__main__":
    data = list(extract(Path(sys.argv[1])))
    validate(data)
    csv.writer(sys.stdout, lineterminator="\n").writerows(data)
