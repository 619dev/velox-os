"""Compare both complete guest runs including positive compatibility markers."""
import csv
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "06-m9"))
from report import check, m8, require

COLUMNS = ["boot", *m8["CATEGORIES"], "other", "cpuinfo", "absent", "cpu_lists"]


def collect(folder, label):
    for n, row in enumerate(check(folder), 1):
        log = (folder / str(n) / "serial.log").read_text(errors="replace")
        yield [f"{label}-{n}", *row[1:], log.count("Failed to initialize cpuinfo"),
               log.count("M610 private DisplayDevice GetAll absent"),
               log.count("M610 cpu files online,possible,present\n")]


def validate(rows):
    require(len(rows) == 5 and rows[0] == COLUMNS, "diagnostics header")
    for n, row in enumerate(rows[1:]):
        require(len(row) == len(COLUMNS) and all(s.isdecimal() for s in row[1:]), "counts")
        if n < 2:
            require(row == [f"M9-{n+1}", "0", "0", "0", "1", "0", "2", "0", "0"], "baseline")
        else:
            require(row[:7] == [f"M10-{n-1}", *["0"]*6] and int(row[7]) > 0 and row[8] == "1",
                    "compatibility regression")


if __name__ == "__main__":
    rows = [COLUMNS, *collect(Path(sys.argv[1]), "M9"), *collect(Path(sys.argv[2]), "M10")]
    csv.writer(sys.stdout, lineterminator="\n").writerows(rows)
    validate([list(map(str, r)) for r in rows])
