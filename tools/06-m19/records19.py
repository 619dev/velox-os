"""Validate resource-manager access on a disposable guest root."""
import hashlib
from pathlib import Path
import re
import runpy
import sys

lab = runpy.run_path(str(Path(__file__).resolve().parents[1] / "06-m17/matrix.py"))
ROWS = [
    "case,tpmrm0,status_port,gate_queries,outcome",
    "direct,ready,absent,2,reset",
    "ambiguous,ready,present,0,blocked",
]
READY = "M619 /dev/tpmrm0 ready"
PORT = "M619 status port present"


gate = runpy.run_path(str(Path(__file__).resolve().parents[1] / "06-m16/gate.py"))


def query_count(log):
    """Only accept complete GetCapability exchanges inside the service window."""
    packets = 0
    lines = iter(log.splitlines())
    for line in lines:
        if "SWTPM_IO_" not in line:
            continue
        match = re.fullmatch(r" SWTPM_IO_(Read|Write): length (\d+)", line)
        if not match:
            raise ValueError("invalid packet header")
        request = packets % 2 == 0
        size = 22 if request else 155
        if match[1] != ("Read" if request else "Write") or int(match[2]) != size:
            raise ValueError("unexpected TPM exchange")
        raw = bytes.fromhex(" ".join(next(lines, "") for _ in range((size+15)//16)))
        if request:
            if raw != gate["QUERY"]:
                raise ValueError("unexpected TPM command")
        elif gate["decode"](raw) != (0, False, 3, 1000):
            raise ValueError("unclean TPM response")
        packets += 1
    if packets % 2:
        raise ValueError("missing response")
    return packets // 2


def check_console(trace, direct):
    lab["verify"]("healthy" if direct else "stale", trace)
    if (trace.count("Booting Linux on physical CPU") != 1 or trace.count(READY) != 1
            or trace.count(PORT) != int(not direct)
            or not trace.index(READY) < trace.index(lab["START"])):
        raise ValueError("unexpected device setup")
    if not ("SWTPM_IO_Read:" in trace[:trace.index(READY)] and "SWTPM_IO_Write:" in trace[:trace.index(READY)]):
        raise ValueError("missing TPM initialization trace")
    if not direct and not (trace.index(READY) < trace.index(PORT) < trace.index(lab["START"])
            and "systemd-reboot.service: Main process exited, code=exited, status=1/FAILURE" in trace):
        raise ValueError("ambiguous source not rejected")
    start = trace.index(lab["START"])
    end = trace.index(lab["DONE"] if direct else lab["FAIL"])
    if query_count(trace[start:end]) != (2 if direct else 0):
        raise ValueError("incorrect number of gate queries")


def export(folder):
    log = (folder / "run.log").read_text().splitlines()
    if (log[:3] != ["Image: OK", "initrd.img: OK", "standard.raw: OK"]
            or log.count("direct reset") != 1 or log.count("ambiguous blocked 10s") != 1
            or (folder / "port.bin").stat().st_size):
        raise ValueError("invalid run or unexpected status request")
    for case in ("direct", "ambiguous"):
        check_console((folder / (case + ".log")).read_text(errors="replace"), case == "direct")
    return ROWS


def validate(root):
    docs = root / "docs"
    record = docs / "06-m19/proxy.csv"
    lines = record.read_text().splitlines()
    if lines != ROWS:
        raise ValueError("unexpected M19 proxy record")
    return [record, docs / "06-m19.md", docs / "en/06-m19.md"], lines


if __name__ == "__main__":
    if len(sys.argv) == 2:
        print(*export(Path(sys.argv[1])), sep="\n")
    else:
        root = Path.cwd()
        for path in validate(root)[0]:
            print(hashlib.sha256(path.read_bytes()).hexdigest(), " " + str(path.relative_to(root)))
