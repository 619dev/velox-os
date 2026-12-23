"""Reconcile launch order, TPM readback and the disk result for each M22 guest."""
import hashlib
from pathlib import Path
import runpy
import sys

ROOT = Path(__file__).resolve().parents[2]
gated = runpy.run_path(str(Path(__file__).with_name("gated.py")))
CPUS = gated["CPUS"]
CASES = {"standard": "reset", "changed": "blocked"}
ACTIONS = ("launch", "nv-verified", "finished")
HEADER = "cpu,disk,launch_ms,nv_verified_ms,finished_ms,outcome"


def check_rows(lines):
    expected = [(cpu, case) for cpu in CPUS for case in CASES]
    if len(lines) != len(expected) + 1 or lines[0] != HEADER:
        raise ValueError("incomplete M22 matrix")
    for line, (cpu, case) in zip(lines[1:], expected):
        model, disk, start, ready, end, result = line.split(",")
        if (model, disk, result) != (cpu, case, CASES[case]):
            raise ValueError("unexpected M22 case or outcome")
        if not all(v.isascii() and v.isdigit() for v in (start, ready, end)):
            raise ValueError("invalid timestamp")
        start, ready, end = map(int, (start, ready, end))
        if not (start < ready < end and ready - start <= 240000):
            raise ValueError("invalid launch or NV timing")
        if case == "standard":
            first_ready = ready
        elif start < first_ready or end - ready < 10000:
            raise ValueError("early launch or missing observation window")
    return lines


def host_rows(log):
    if (log[:3] != ["Image: OK", "initrd.img: OK", "standard.raw: OK"]
            or log.count("changed final byte xor 1") != 1):
        raise ValueError("missing image checks")
    events = [line for line in log if line.startswith("M622 ") or line in
              ("standard reset", "changed blocked 10s")]
    rows = [HEADER]
    for cpu in CPUS:
        times = {case: [] for case in CASES}
        results = set()
        while events:
            line = events.pop(0)
            if line == f"M622 {cpu} complete":
                break
            if line in ("standard reset", "changed blocked 10s"):
                case = line.split()[0]
                if len(times[case]) != 2 or case in results:
                    raise ValueError("unexpected result event")
                results.add(case)
                continue
            _, model, case, action, value = line.split()
            if model != cpu or case not in times:
                raise ValueError("unexpected group")
            seen = len(times[case])
            if seen >= len(ACTIONS) or ACTIONS[seen] != action:
                raise ValueError("unexpected event order")
            if case == "changed" and len(times["standard"]) < 2:
                raise ValueError("second launch before verified NV")
            if action == "finished" and case not in results:
                raise ValueError("missing disk result")
            times[case].append(value)
        else:
            raise ValueError("incomplete host group")
        for case in CASES:
            rows.append(",".join([cpu, case, *times[case], CASES[case]]))
    if events:
        raise ValueError("extra host events")
    return check_rows(rows)


def check_buffer(log):
    events = ("M622 buffered initialization", gated["nv"]["proxy"]["READY"],
              "M616 zero confirmed", "M622 buffered NV read", gated["nv"]["READ"])
    if any(log.count(event) != 1 for event in events):
        raise ValueError("missing or duplicate buffered trace")
    positions = [log.index(event) for event in events]
    if positions != sorted(positions):
        raise ValueError("incorrect trace order")


def export(folder):
    if "M620 NV provisioned" not in (folder / "provision.log").read_text().splitlines():
        raise ValueError("missing NV provisioning")
    rows = host_rows((folder / "run.log").read_text().splitlines())
    pin = bytes.fromhex((ROOT / "docs/06-m16/root.sha256").read_text().split()[0])
    for cpu in CPUS:
        for case in CASES:
            log = (folder / cpu / (case + ".log")).read_text(errors="replace")
            check_buffer(log)
            if not gated["verified"](log, pin):
                raise ValueError("missing TPM evidence")
            gated["nv"]["check_console"](log, case == "standard", pin)
    return rows


def validate(root):
    docs = root / "docs"
    record = docs / "06-m22/gated.csv"
    lines = check_rows(record.read_text().splitlines())
    return [record, docs / "06-m22.md", docs / "en/06-m22.md"], lines


if __name__ == "__main__":
    if len(sys.argv) == 2:
        print(*export(Path(sys.argv[1])), sep="\n")
    else:
        for path in validate(ROOT)[0]:
            print(hashlib.sha256(path.read_bytes()).hexdigest(), " " + str(path.relative_to(ROOT)))
