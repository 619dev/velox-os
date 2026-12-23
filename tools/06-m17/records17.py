"""Check ordered bridge events against each guest's independent console log."""
import hashlib
from pathlib import Path
import re
import runpy
import sys

matrix = runpy.run_path(str(Path(__file__).with_name("matrix.py")))
CASES = matrix["CASES"]
HEADER = "case,responses,outcome"


def outcome(case):
    return "rebooted" if case in ("healthy", "relapse") else "blocked"


def expected():
    return [HEADER] + [f"{case},{' '.join(kinds)},{outcome(case)}" for case, kinds in CASES.items()]


def export(folder):
    lines = (folder / "run.log").read_text().splitlines()
    if lines[:3] != ["Image: OK", "initrd.img: OK", "standard.raw: OK"]:
        raise ValueError("missing boot checks")
    events = {case: [] for case in CASES}
    for line in lines[3:]:
        if line.startswith("qemu-system-aarch64: terminating on signal 15 "):
            continue
        case, _, event = line.partition(" ")
        if case not in events:
            raise ValueError("unexpected bridge output")
        events[case].append(event)
    for case, kinds in CASES.items():
        if events[case] != [*kinds, outcome(case)]:
            raise ValueError(case + ": incomplete or inconsistent bridge events")
        trace = (folder / (case + ".log")).read_text(errors="replace")
        matrix["verify"](case, trace)
        if case == "silent" and "code=killed, status=14/ALRM" not in trace:
            raise ValueError("guest alarm missing")
        if case == "relapse":
            def stamp(event):
                match = re.search(r"\[\s*([0-9]+\.[0-9]+)\] systemd\[1\]: " + re.escape(event), trace)
                if not match:
                    raise ValueError("missing service timestamp")
                return float(match[1])
            if stamp(matrix["DONE"]) - stamp(matrix["START"]) < 20:
                raise ValueError("missing recovery waits")
    return expected()


def validate(root):
    docs = root / "docs"
    record = docs / "06-m17/matrix.csv"
    lines = record.read_text().splitlines()
    if lines != expected():
        raise ValueError("unexpected M17 matrix")
    return [record, docs / "06-m17.md", docs / "en/06-m17.md"], lines


if __name__ == "__main__":
    if len(sys.argv) == 2:
        print(*export(Path(sys.argv[1])), sep="\n")
    else:
        root = Path.cwd()
        for path in validate(root)[0]:
            print(hashlib.sha256(path.read_bytes()).hexdigest(), " " + str(path.relative_to(root)))
