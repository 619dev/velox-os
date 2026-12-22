"""Export only checked M9 events and diagnostic counts."""
import csv
from pathlib import Path
import re
import runpy
import sys

m8 = runpy.run_path(str(Path(__file__).resolve().parents[1] / "06-m8/report.py"))
ordered, require = m8["ordered"], m8["require"]
STEPS = [
    "M68 sealed generations 1 and 2",
    "M68 rejected generation 1",
    "M69 interrupted repair",
    "M69 recovered in new container",
    "M69 verified cut read-only anchor, signed GPT B and DTB",
    "M69 guest killed after JPEG read",
    "M69 verified restart read-only anchor, signed GPT B and DTB",
    "M69 cold boot journal replay, marker, Notes, JPEG and fsck OK",
]


def check(folder):
    lines = (folder / "boot.log").read_text(errors="replace").splitlines()
    require([s for s in lines if s.startswith(("M68 ", "M69 "))] == STEPS, "driver stages")
    require(len({(folder / f"{n}.conf").read_text() for n in (1, 2)}) == 1, "different boot files")
    config = (folder / "1.conf").read_text()
    ordered(config, ["DEFAULT velox-B", "FDT /board.dtb", "APPEND ", "root=PARTUUID=", "velox.checkpoint="])
    diagnostics = []
    for n in (1, 2):
        directory = folder / str(n)
        trace = (directory / "serial.log").read_text(errors="replace")
        host = (directory / "host.log").read_text()
        ordered(trace, ["Kernel command line: " + config.split("APPEND ")[1].strip() + "\n",
                        "EXT4-fs (vda2): mounted filesystem", "V4 ready volume=",
                        "M65 B schema=2 notes=10 jpeg=10", "M67 checkpoint verified",
                        'V4 verified installed id="org.example.notes"', "W2 handshake",
                        "V5 storage.get OK", "V5 files.read OK"])
        ordered(host, ["desktop page=Home", "V4 application frame", "V5 storage.get OK", "V5 files.read OK"])
        require(("reboot: Power down" in trace) == (n == 2), "powerdown")
        require(("EXT4-fs (vdb): recovery complete" in trace) == (n == 2), "journal replay")
        require("M68 guest system socket 1" in trace and
                "M68 chromium socket 0 session address 1" in trace, "bus visibility")
        diagnostics.append([f"M9-{n}", *m8["classify"](trace)])
    return diagnostics


def campaign(path, minimum=600):
    previous = 0
    count = 0
    with path.open(newline="") as f:
        reader = csv.reader(f)
        require(next(reader) == ["generation", "elapsed_s", "stops", "replay_denials"], "columns")
        for count, (generation, elapsed, stops, denied) in enumerate(reader, 1):
            require(int(generation) == count and stops == "6" and denied == "2", "missing generation")
            t = float(elapsed)
            require(0 < t - previous < 30, "campaign gap")
            previous = t
    require(previous >= minimum and count > 0, "short campaign")
    return f"{previous:.3f} seconds, {count} generations, {6*count} SIGKILL, {2*count} replay denials"


if __name__ == "__main__":
    path = Path(sys.argv[1])
    if path.is_file():
        print(campaign(path))
    else:
        rows = check(path)
        if len(sys.argv) == 2:
            print("\n".join(STEPS))
        else:
            writer = csv.writer(sys.stdout, lineterminator="\n")
            writer.writerow(["boot", *m8["CATEGORIES"], "other"])
            writer.writerow(["M8", *m8["classify"]((Path(sys.argv[2]) / "1/serial.log").read_text(errors="replace"))])
            writer.writerows(rows)
