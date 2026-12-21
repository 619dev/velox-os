"""Export local M7 guest results without importing historical or phone cases."""
import argparse
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_records import check_load, require

HERE = Path(__file__).resolve().parent


def compatibility(root):
    rows = ["case,round,freeze,resume,attachment_read,device_grants,clean_shutdown"]
    for folder, case in (("notes", "journey"), ("motion", "devices")):
        batch = (root / folder / "batch.log").read_text()
        passed = re.findall(r"^PASS (\w+) (\d+) exit=0$", batch, re.M)
        require(passed == [(case, str(i)) for i in range(1, 11)], f"{case} incomplete")
        if folder == "notes":
            require(batch.count("verified bodies and JPEG 1 ") == 10, "attachment mismatch")
        for n in range(1, 11):
            run = root / folder / str(n)
            host = (run / "host.log").read_text()
            require(b"reboot: Power down" in (run / "serial.log").read_bytes(), "shutdown")
            counters = [host.count(t) for t in ("W1 group frozen=true", "W1 group frozen=false",
                                                 "V5 files.read OK", "V5 decision OK")]
            expected = [1, 1, 1, 0] if folder == "notes" else [2, 2, 0, 4]
            require(counters == expected, f"{folder} {n}: {counters}")
            if folder == "motion":
                for app in ("React", "Vue"):
                    require(host.count(f"N6 test HAL {app} Diagnostic") == 2, f"{app} grants")
            rows.append(",".join(map(str, [case, n, *counters, 1])))
    return "\n".join(rows) + "\n"


def keys(root):
    rows = []
    for line in (HERE / "matrix").read_text().splitlines():
        case = line.split()[0]
        log = (root / "keys" / f"{case}.log").read_text().splitlines()
        require(log.count("PASS " + case) == 1, f"{case}: missing or repeated result")
        rows.append(line + " PASS")
    return "\n".join(rows) + "\n"


def load(workspace, batch, dest):
    require(re.fullmatch(r"m7[a-z0-9]+", batch), "invalid batch")
    root = workspace / "out/05m6" / batch
    serial = (root / "1/serial.log").read_text(errors="replace")
    host = (root / "1/host.log").read_text()
    require("reboot: Power down" in serial and "M57 done" in serial
            and "M57 FAIL" not in serial, "guest incomplete")
    summary = subprocess.check_output([sys.executable, "-B", HERE / "load-report.py", batch],
                                      cwd=workspace, text=True)
    rounds = re.findall(r"^M57 cycle (\d+) ([\d.]+)$", host, re.M)
    events = re.findall(r"M57 (?:mem (?:before|after)|overlap|recovered) [^\n]+", serial)
    (dest / "load.csv").write_text("cycle,elapsed_seconds\n" +
                                   "".join(f"{n},{t}\n" for n, t in rounds))
    (dest / "stress.txt").write_text(summary)
    (dest / "service-events.txt").write_text("\n".join(events) + "\n")
    check_load(dest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workspace", type=Path)
    parser.add_argument("batch")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    root = args.workspace / "out/05m7"
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / "compat.csv").write_text(compatibility(root))
        (folder / "keys.txt").write_text(keys(root))
        load(args.workspace, args.batch, folder)
        args.output.mkdir()
        for item in folder.iterdir():
            (args.output / item.name).write_bytes(item.read_bytes())
