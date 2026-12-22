"""Validate exact stock and instrumented runs, then check the six-boot trial chain."""
import csv
from pathlib import Path
import re
import runpy
import sys

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS / "06-m11"))
from compare import rows
from report import require, ordered, STEPS

SERVICES = ("battery", "sensor", "audio", "camera", "network")
HEADER = "suite boot slot services timeouts app clean_exit journal".split()


def service_status(log):
    text = re.sub(r"\x1b\[[0-9;]*m", "", log)
    started = set(re.findall(r"Started velox-(?:device|resource)@(\w+)\.service", text))
    failed = re.findall(r"velox-(?:device|resource)@(\w+)\.service: start operation timed out", text)
    return len(started.intersection(SERVICES)), len(failed)


def check_boot(folder, suite, n, slot, app, clean, replay):
    trace = (folder / str(n) / "serial.log").read_text(errors="replace")
    services, timeouts = service_status(trace)
    if slot == "B":
        require((services, timeouts) == (5, 0), "service startup")
        require(not any(x in trace for x in ("ERROR:dbus/", "Failed to initialize cpuinfo",
                                             "devtools_pipe_handler", "W1 engine failure",
                                             "Failed with result 'timeout'", "Kernel panic", "EXT4-fs error")),
                "guest failure")
        if app == "read":
            ordered(trace, ["W2 handshake", "V5 storage.get OK", "V5 files.read OK"])
            require("M610 private DisplayDevice GetAll absent" in trace, "power view")
            if clean:
                ordered(trace, ["V5 files.read OK", "W1 browser closed cleanly", "M4 closed pid=",
                                "T2 empty id=3", "reason=closed", "reboot: Power down"])
        if app == "deny":
            ordered(trace, ["root=PARTUUID=", "EXT4-fs (vda2): mounted filesystem",
                            "V4 ready volume=", "V4 open UNTRUSTED_SIGNER"])
            require(not any(t in trace for t in ("W2 handshake", "V5 storage.get OK", "V5 files.read OK",
                                                  "V4 application frame", "M65 B schema")), "unexpected access")
    require(("reboot: Power down" in trace) == clean, "shutdown")
    require(("EXT4-fs (vdb): recovery complete" in trace) == replay, "journal")
    return list(map(str, (suite, n, slot, services, timeouts, app, int(clean), int(replay))))


def expected():
    data = [HEADER]
    for suite, app in (("stock", "deny"), ("readback", "read")):
        for n in (1, 2):
            data.append([suite, str(n), "B", "5", "0", app, str(n-1), str(n-1)])
    for n in range(1, 7):
        old = n in (3, 6)
        data.append(["trial", str(n), "A" if old else "B", "0" if old else "5", "0",
                     "locked" if n == 1 else "read", str(int(n > 2)), str(int(n in (2, 3)))])
    return data


def collect(stock, readback, trial):
    for folder in (stock, readback, trial):
        require("standard.raw: OK" in (folder / "boot.log").read_text(), "root pin")
    ordered((stock / "boot.log").read_text(), [*STEPS[:5], "M612 cut stock signer denied forced stop",
            STEPS[6], "M612 restart stock signer denied journal, data and fsck OK"])
    pair = list(rows(readback, "M12"))
    for i, row in enumerate(pair):
        require(row[1:] == [*["0"]*6, "1", "1", "0", str(i)], "browser counters")
    runpy.run_path(str(TOOLS / "06-m5/report.py"))["check"](trial)
    actual = [HEADER]
    for suite, n, slot, _, _, app, clean, journal in expected()[1:]:
        folder = {"stock": stock, "readback": readback, "trial": trial}[suite]
        actual.append(check_boot(folder, suite, n, slot, app, clean == "1", journal == "1"))
    require(actual == expected(), "unexpected regression results")
    return actual


if __name__ == "__main__":
    data = collect(*map(Path, sys.argv[1:]))
    csv.writer(sys.stdout, lineterminator="\n").writerows(data)
