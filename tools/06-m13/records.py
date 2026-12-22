"""Revalidate every cold boot and every worker fault from the two independent campaigns."""
import csv
import hashlib
import math
from pathlib import Path
import re
import sys

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS / "06-m9"))
from report import require, campaign, ordered

UNITS = ("device@battery", "device@sensor", "resource@audio", "resource@camera", "resource@network")


def boots(path, logs=None, *, wait_login=True):
    with path.open(newline="") as stream:
        header, *rows = csv.reader(stream)
    require(header == "boot start_s end_s cut replay denied services timeouts".split(), "boot header")
    require(len(rows) >= 2, "missing final boot")
    end = 0.0
    for n, row in enumerate(rows, 1):
        number, start, finish, cut, replay, denied, services, failures = row
        start, finish = float(start), float(finish)
        require(math.isfinite(finish) and 0 <= start-end < 30 and 0 < finish-start <= 405, "boot timing")
        require(n != 1 or start == 0, "initial time")
        last = n == len(rows)
        require(number == str(n) and cut == str(int(not last)) and replay == str(int(n > 1)),
                "sequence or journal")
        require((denied, services, failures) == ("1", "5", "0"), "service or signer")
        if last:
            require(end >= 7200, "short campaign")
        else:
            require(start < 7200, "extra cut")
        end = finish
        if logs is not None:
            trace = (logs / str(n) / "serial.log").read_text(errors="replace")
            events = ["systemd[1]: Started velox-" + unit + ".service" for unit in UNITS]
            if wait_login:
                events.insert(0, "systemd[1]: Started systemd-logind.service")
            ordered(trace, events)
            require("V4 open UNTRUSTED_SIGNER" in trace, "signer")
            require(("EXT4-fs (vdb): recovery complete" in trace) == (n > 1), "journal")
            require(("reboot: Power down" in trace) == last, "shutdown")
            require(not any(t in trace for t in ("start operation timed out", "Failed with result 'timeout'",
                                                  "V4 application frame", "W2 handshake", "V5 storage.get OK",
                                                  "V5 files.read OK", "Kernel panic", "EXT4-fs error")), "guest error")
    if logs is not None:
        run = (logs / "run.log").read_text()
        ordered(run, ["standard.raw: OK", "M613 clean shutdown, fsck, ten records and source digest OK",
                      "standard.raw: OK"])
    return (f"{rows[-2][2]} seconds through last cut, {len(rows)-1} forced stops, "
            f"{len(rows)-1} journal replays, {len(rows)} signer denials, final clean shutdown and fsck")


def limits(path, failures):
    with path.open(newline="") as stream:
        header, *rows = csv.reader(stream)
    require(header == "case service start_s result_s elapsed_s first_result throttled_periods".split()
            and len(rows) == 10, "quota columns")
    for n, (case, service, start, end, delta, result, throttled) in enumerate(rows):
        require(case == ("control" if n < 5 else "constrained")
                and service == UNITS[n % 5].split("@")[1], "unit")
        require(0 < float(start) < float(end) and
                abs(float(end)-float(start)-float(delta)) < 1e-5, "quota times")
        require((int(throttled) > 0 if n >= 5 else int(throttled) == 0), "quota evidence")
        require(result == ("timeout" if n >= 5 and service in failures else "started"), "quota result")


def check(root):
    docs = root / "docs"
    lab = docs / "06-m13"
    old, new = [docs / "05-review" / name for name in ("ordered-first.csv", "ordered.csv")]
    for early, final in ((old, new), (lab / "first/quota.csv", lab / "quota.csv")):
        limits(early, {"battery"})
        limits(final, set())
    require((lab / "regression.csv").read_bytes() == (docs / "06-m12/regression.csv").read_bytes(),
            "ten boot matrix")
    require((lab / "nv.txt").read_text().splitlines() == [
        "nv-index: 0x1500020", "nv-index: 0x1500021", "nv-index: 0x1500022",
        "M613 staged odd, uncommitted generation 3 denied",
        "M613 restart retained generation 2, advanced counter",
        "M613 restart selected generation 3, reused even index",
        "M613 restart selected generation 4, stale generation 3 denied"], "NV stages")
    hashes = []
    for folder in (lab / "first", lab):
        value, name = (folder / "root.sha256").read_text().split()
        require(name == "standard.raw" and re.fullmatch("[a-f0-9]{64}", value), "root digest")
        hashes.append(value)
    require(hashes[0] != hashes[1], "same candidate")
    first = boots(lab / "first/boots.csv")
    final = boots(lab / "boots.csv")
    workers = campaign(lab / "cycles.csv", 7200)
    require((lab / "summary.txt").read_text().splitlines() == [first, final, workers], "summary")
    files = [old, new, *(p for p in sorted(lab.rglob("*")) if p.is_file()),
             docs / "06-m13.md", docs / "en/06-m13.md"]
    return files, hashes[1], workers, final


if __name__ == "__main__":
    if sys.argv[1:] == ["evidence"]:
        root = Path.cwd()
        for path in check(root)[0]:
            print(hashlib.sha256(path.read_bytes()).hexdigest(), " " + str(path.relative_to(root)))
    else:
        first, final, workers = map(Path, sys.argv[1:])
        print(boots(first / "boots.csv", first, wait_login=False))
        print(boots(final / "boots.csv", final))
        print(campaign(workers / "cycles.csv", 7200))
