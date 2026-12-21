"""Cross-check the redacted M7 records without starting a guest or a phone."""
import argparse
from collections import Counter, defaultdict
import csv
import math
from pathlib import Path
import statistics

BASE = Path(__file__).resolve().parents[2] / "docs" / "05-m7"
BOOT_MODES = ["gtk"] * 15 + ["none"] * 15 + ["persistent"] * 11 + ["restore"]
SERVICES = ("audio", "network", "camera")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def records(path, columns):
    with path.open(encoding="utf-8", newline="") as source:
        reader = csv.reader(source)
        require(next(reader, []) == columns.split(), f"{path.name}: columns")
        return list(reader)


def check_cycles(root):
    rows = records(root / "cycles.csv", "round mode locked home settings powerdown fsck")
    expected = [[str(n), mode] + ["1"] * 5 for n, mode in enumerate(BOOT_MODES, 1)]
    require(rows == expected, "cycles: expected all 42 ordered boots and checkpoints")
    check_compatibility(root)


def check_compatibility(root):
    rows = records(root / "compat.csv",
                   "case round freeze resume attachment_read device_grants clean_shutdown")
    expected = [[case, str(n), *checks.split()]
                for case, checks in (("journey", "1 1 1 0 1"), ("devices", "2 2 0 4 1"))
                for n in range(1, 11)]
    require(rows == expected, "compat: missing or failed legacy round")
    matrix = Path(__file__).with_name("matrix").read_text().splitlines()
    require((root / "keys.txt").read_text().splitlines() ==
            [case + " PASS" for case in matrix], "keys: incomplete policy matrix")


def check_load(root):
    rows = records(root / "load.csv", "cycle elapsed_seconds")
    elapsed = 0.0
    for index, (cycle, seconds) in enumerate(rows, 1):
        current = float(seconds)
        require(int(cycle) == index and math.isfinite(current) and current > elapsed,
                f"load: invalid cycle or time at {index}")
        elapsed = current
    require(len(rows) >= 100 and elapsed >= 7200, "load: insufficient run")
    summary = (root / "stress.txt").read_text().splitlines()
    require(summary[0].split()[:4] == ["rounds", str(len(rows)), "seconds", rows[-1][1]],
            "load: inconsistent summary")
    overlaps = []
    recoveries = Counter()
    memory = defaultdict(list)
    for line in (root / "service-events.txt").read_text().splitlines():
        match line.split():
            case ["M57", "overlap", number]:
                overlaps.append(int(number))
            case ["M57", "recovered", service, signal, pid] if int(pid) > 0:
                recoveries[service, signal] += 1
            case ["M57", "mem", phase, service, pss, _, _, _, _] if int(pss) > 0:
                memory[phase, service].append(int(pss))
            case _:
                raise ValueError("load: unexpected service event")
    require(overlaps == list(range(1, 31)), "load: overlap sequence")
    expected = {(s, k): 30 if (s, k) == ("camera", "KILL") else 10
                for s in SERVICES for k in ("KILL", "STOP")}
    require(recoveries == expected, "load: recovery count")
    for (service, signal), count in expected.items():
        require(f"{service} {signal} {count}" in summary, "load: recovery summary")
    names = ["velox-resource@" + s for s in SERVICES] + ["velox-resbus"]
    require(len(memory) == 8, "load: unexpected memory groups")
    medians = []
    for phase in ("before", "after"):
        samples = [memory[phase, name] for name in names]
        require(all(len(group) == 5 for group in samples), "load: missing PSS samples")
        medians.append(statistics.median(map(sum, zip(*samples))))
    start, end = medians
    require(max(medians) <= 81920 and end - start <= 10240, "load: PSS budget")
    require(f"idle KiB {start} {end} delta {end-start}" in summary, "load: PSS summary")
    return len(rows), elapsed, start, end


def check_faults(root):
    ids = set()
    counts = Counter()
    totals = []
    for line in (root / "phone-faults.txt").read_text().splitlines():
        if line.startswith("PASS "):
            totals.append(line)
            continue
        batch, seq, service, action, unit, number, result = line.split()
        key = batch, int(seq)
        # Camera faults exercise the viewfinder only. Any delivered frame fails.
        valid_count = int(number) == 0 if service == "camera" else int(number) > 0
        require(key not in ids and unit == "samples" and valid_count,
                "phone: duplicate ID or wrong sample count")
        ids.add(key)
        require(result == ("closed" if action == "revoke" else "interrupted"),
                "phone: wrong terminal state")
        counts[service, action] += 1
    expected = {(s, a): 5 for s in SERVICES for a in ("revoke", "exit", "lock", "usb")}
    require(counts == expected, "phone: incomplete fault matrix")
    require(sorted(totals) == sorted(f"PASS {s} {a} 5" for s, a in expected),
            "phone: fault summary")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", type=Path, default=BASE)
    parser.add_argument("--rerun", action="store_true", help="Check a local compatibility, keys and load batch")
    args = parser.parse_args()
    root = args.directory
    if args.rerun:
        check_compatibility(root)
        print("Load (cycles, seconds, initial and final KiB):", check_load(root))
        raise SystemExit(0)
    check_cycles(root)
    cycles, seconds, before, after = check_load(root)
    check_faults(root)
    print(f"Records consistent: 42 boots, 20 compatibility rounds, 12 policy cases, "
          f"{cycles} cycles in {seconds:.2f}s, {before} -> {after} KiB, 60 phone faults.")
