"""Validate both signed recovery runs and export only diagnostic counts."""
import csv
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "06-m10"))
from diagnostics import collect, COLUMNS
from report import ordered, require

HEADER = [*COLUMNS, "pipe_errors", "clean_close"]


def rows(folder, label):
    for n, row in enumerate(collect(folder, label), 1):
        trace = (folder / str(n) / "serial.log").read_text(errors="replace")
        if label == "M11" and n == 2:
            ordered(trace, ["V5 files.read OK", "W1 browser closed cleanly", "M4 closed pid=",
                            "T2 empty id=3", "reason=closed", "reboot: Power down"])
        require("W1 engine failure" not in trace, "engine error")
        yield list(map(str, [*row, trace.count("devtools_pipe_handler"),
                             trace.count("W1 browser closed cleanly")]))


def validate(data):
    require(len(data) == 5 and data[0] == HEADER, "header")
    for i, row in enumerate(data[1:]):
        label = f"M{10+i//2}-{1+i%2}"
        require(row == [label, *["0"]*6, "1", "1", str(int(i == 1)), str(int(i == 3))],
                "unexpected counters for " + label)


if __name__ == "__main__":
    data = [HEADER, *rows(Path(sys.argv[1]), "M10"), *rows(Path(sys.argv[2]), "M11")]
    validate(data)
    csv.writer(sys.stdout, lineterminator="\n").writerows(data)
