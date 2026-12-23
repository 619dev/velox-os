"""Cross-check the host transcript with three boots in the same serial log."""
import hashlib
from pathlib import Path
import re
import runpy
import sys

warm = runpy.run_path(str(Path(__file__).with_name("warm.py")))
lab = warm["lab"]
COMMAND = "Finished kernel-command-line.service"
ROWS = [
    "boot,responses,outcome",
    "1,zero zero,reset",
    "2,residual zero zero,reset",
    "3,zero previous,blocked",
]


def check_console(trace):
    prefix, *boots = trace.split(warm["BOOT"])
    if len(boots) != 3 or any(lab[k] in prefix for k in ("START", "FAIL", "DONE", "RESET")):
        raise ValueError("expected exactly three boots")
    for index, log in enumerate(boots):
        lab["verify"]("stale" if index == 2 else "healthy", log)
        if (log.count("Kernel command line:") != 1 or log.count(COMMAND) != 1
                or not log.index("Kernel command line:") < log.index("velox.tpm=required")
                < log.index(COMMAND) < log.index(lab["START"])):
            raise ValueError("guest command did not complete before reboot")

    def stamp(event):
        match = re.search(r"\[\s*(\d+\.\d+)\] systemd\[1\]: " + re.escape(event), boots[1])
        if not match:
            raise ValueError("missing service timestamp")
        return float(match[1])

    if stamp(lab["DONE"]) - stamp(lab["START"]) < 10:
        raise ValueError("missing recovery wait on second boot")
    if "systemd-reboot.service: Main process exited, code=exited, status=1/FAILURE" not in boots[2]:
        raise ValueError("unexpected cause of failure")


def export(folder):
    events = (folder / "run.log").read_text().splitlines()
    expected = ["Image: OK", "initrd.img: OK", "standard.raw: OK"]
    for row in ROWS[1:]:
        boot, steps, _ = row.split(",")
        expected.extend(f"{boot} {step}" for step in steps.split())
    if (events[:-2] != expected or not events[-2].startswith("qemu-system-aarch64: terminating on signal 15 ")
            or events[-1] != "blocked after replay, observed 10s"):
        raise ValueError("unexpected host transcript")
    check_console((folder / "serial.log").read_text(errors="replace"))
    return ROWS


def validate(root):
    docs = root / "docs"
    record = docs / "06-m18/warm.csv"
    lines = record.read_text().splitlines()
    if lines != ROWS:
        raise ValueError("unexpected M18 warm reboot record")
    return [record, docs / "06-m18.md", docs / "en/06-m18.md"], lines


if __name__ == "__main__":
    if len(sys.argv) == 2:
        print(*export(Path(sys.argv[1])), sep="\n")
    else:
        root = Path.cwd()
        for path in validate(root)[0]:
            print(hashlib.sha256(path.read_bytes()).hexdigest(), " " + str(path.relative_to(root)))
