"""Validate a completed cycle.py run and print a redacted CSV to stdout."""
import argparse
import csv
from datetime import datetime, timezone
from pathlib import Path
import re
import sys

from check_records import BOOT_MODES, require

STEPS = (b"desktop page=Locked", b"desktop page=Home", b"desktop page=System",
         b"reboot: Power down")
ERRORS = (b"Kernel panic", b"Scheduled restart job", b"layout timed out",
          b"EXT4-fs error", b"missing portrait mode", b"reason=ui-timeout")


def collect(directory):
    rows = []
    pending = None
    for line in (directory / "report").read_text().splitlines():
        if re.match(r"^\d+ ", line):
            require(pending is None, "previous boot incomplete")
            number, mode, timestamp = line.split()
            pending = number, mode
            start = datetime.fromtimestamp(float(timestamp), timezone.utc)
        elif line.startswith("PASS "):
            _, number, mode = line.split()
            index = len(rows) + 1
            require(index <= len(BOOT_MODES) and pending == (number, mode)
                    and pending == (str(index), BOOT_MODES[index-1]),
                    f"unexpected completion at boot {index}")
            raw = (directory / f"{index}.log").read_bytes()
            require(not any(error in raw for error in ERRORS), f"boot {index}: guest error")
            pos = 0
            for step in STEPS:
                pos = raw.find(step, pos)
                require(pos >= 0, f"boot {index}: missing or out of order {step!r}")
                pos += len(step)
            rows.append((index, mode, start.isoformat(timespec="seconds"), "PASS"))
            pending = None
    require(pending is None and len(rows) == len(BOOT_MODES), "incomplete run")
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    rows = collect(parser.parse_args().directory)
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(("round", "mode", "start_utc", "driver_result"))
    writer.writerows(rows)
