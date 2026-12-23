"""Validate all eight M21 observations against the original guest traces."""
import hashlib
from pathlib import Path
import runpy
import sys

ROOT = Path(__file__).resolve().parents[2]
timing = runpy.run_path(str(Path(__file__).with_name("timing.py")))
nv = runpy.run_path(str(ROOT / "tools/06-m20/records20.py"))
lab = nv["lab"]
HEADER = "cpu,gap_s,disk,start_ms,selftest_observed_ms,elapsed_ms,outcome"
CASES = [(cpu, gap, disk) for cpu, gap in timing["GROUPS"] for disk in ("standard", "changed")]


def check_trace(trace, outcome, pin):
    if (trace.count("Booting Linux on physical CPU") != 1 or "velox.tpm=required" not in trace
            or lab["RESET"] in trace or lab["DONE"] in trace or nv["RESULT"] in trace):
        raise ValueError("unexpected boot or disk completion")
    if trace.count(timing["SELFTEST"]) != 1:
        raise ValueError("expected one initial self-test")
    before, after = trace.split(timing["SELFTEST"])
    if (not before.rstrip().endswith("SWTPM_IO_Read: length 11") or timing["TIMEOUT"] in before
            or "SWTPM_IO_Write: Error" in before or lab["START"] in before):
        raise ValueError("incorrect self-test boundary")
    if outcome == "timeout":
        # Stop at the kernel timeout. A late reply cannot turn a timeout into a pass.
        if (timing["TIMEOUT"] not in after or timing["REPLY"] in after.split(timing["TIMEOUT"])[0]
                or nv["READ"] in trace or lab["START"] in trace):
            raise ValueError("not a self-test timeout")
        return
    if (outcome != "nv-read" or timing["TIMEOUT"] in trace or "SWTPM_IO_Write: Error" in trace
            or lab["FAIL"] in trace):
        raise ValueError("invalid guest outcome")
    if not after.lstrip().startswith(timing["REPLY"] + "\n 80 01 00 00 00 0A 00 00 00 00"):
        raise ValueError("expected a successful self-test response")
    events = [nv["proxy"]["READY"],
              lab["START"], "M616 zero confirmed", nv["READ"]]
    positions = [after.index(event) for event in events]
    if positions != sorted(positions) or after.count(nv["READ"]) != 1:
        raise ValueError("invalid guest event sequence")
    nv["check_traffic"](after[positions[1]:positions[-1]], pin)


def check_rows(lines):
    if len(lines) != len(CASES)+1 or lines[0] != HEADER:
        raise ValueError("incomplete timing matrix")
    for (cpu, gap, disk), line in zip(CASES, lines[1:]):
        model, delay, case, start, observed, elapsed, outcome = line.split(",")
        if (model, delay, case) != (cpu, str(gap), disk) or outcome not in ("timeout", "nv-read"):
            raise ValueError("unexpected case")
        if not all(value.isascii() and value.isdigit() for value in (start, observed, elapsed)):
            raise ValueError("invalid timing")
        target = gap*1000 if disk == "changed" else 0
        if not (target <= int(start) < target+1000 and 0 <= int(observed) < int(elapsed) <= 240000):
            raise ValueError("timing outside experiment bounds")
    return lines


def export(folder):
    host = (folder / "run.log").read_text().splitlines()
    if (host[:3] != ["Image: OK", "initrd.img: OK", "standard.raw: OK"]
            or "M620 NV provisioned" not in (folder / "provision.log").read_text().splitlines()):
        raise ValueError("missing baseline checks")
    records = {}
    for line in host:
        if line.startswith("M621 "):
            _, label, start, observed, elapsed, outcome = line.split()
            if label in records:
                raise ValueError("duplicate observation")
            records[label] = (start, observed, elapsed, outcome)
    if len(records) != len(CASES):
        raise ValueError("wrong sample count")
    pin = bytes.fromhex((ROOT / "docs/06-m16/root.sha256").read_text().split()[0])
    lines = [HEADER]
    for cpu, gap, disk in CASES:
        label = f"{cpu}-{gap}-{disk}"
        if label not in records:
            raise ValueError("missing observation")
        fields = records[label]
        check_trace((folder / (label + ".log")).read_text(errors="replace"), fields[-1], pin)
        lines.append(",".join([cpu, str(gap), disk, *fields]))
    return check_rows(lines)


def validate(root):
    docs = root / "docs"
    record = docs / "06-m21/timing.csv"
    lines = check_rows(record.read_text().splitlines())
    return [record, docs / "06-m21.md", docs / "en/06-m21.md"], lines


if __name__ == "__main__":
    if len(sys.argv) == 2:
        print(*export(Path(sys.argv[1])), sep="\n")
    else:
        for path in validate(ROOT)[0]:
            print(hashlib.sha256(path.read_bytes()).hexdigest(), " " + str(path.relative_to(ROOT)))
