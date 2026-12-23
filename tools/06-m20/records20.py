"""Check guest NV traffic, full disk comparison and final reset disposition."""
import hashlib
from pathlib import Path
import re
import runpy
import sys

ROOT = Path(__file__).resolve().parents[2]
proxy = runpy.run_path(str(ROOT / "tools/06-m19/records19.py"))
lab = proxy["lab"]
ROWS = [
    "disk,bytes,nv_index,sha256,outcome",
    "standard,8589934592,0x1500020,match,reset",
    "changed,8589934592,0x1500020,mismatch,blocked",
]
READ = "M620 NV read, hashing read-only vdb"
RESULT = "M620 8589934592 bytes "


def packets(log):
    lines = iter(log.splitlines())
    for line in lines:
        if "SWTPM_IO_" not in line:
            continue
        match = re.fullmatch(r" SWTPM_IO_(Read|Write): length (\d+)", line)
        if not match or not 10 <= int(match[2]) <= 4096:
            raise ValueError("invalid TPM header")
        size = int(match[2])
        data = bytes.fromhex(" ".join(next(lines, "") for _ in range((size+15)//16)))
        if len(data) != size or int.from_bytes(data[2:6], "big") != size:
            raise ValueError("invalid TPM length")
        yield match[1], data


def check_traffic(log, pin):
    traffic = list(packets(log))
    if len(traffic) < 6 or len(traffic) % 2:
        raise ValueError("incomplete TPM transcript")
    reads = 0
    # tpm2-tools and the Linux resource manager also perform session management.
    allowed = {0x17B, 0x17A, 0x176, 0x162, 0x161, 0x169, 0x165, 0x14E}
    for i in range(0, len(traffic), 2):
        (send, request), (receive, response) = traffic[i:i+2]
        code = int.from_bytes(request[6:10], "big")
        if (send, receive) != ("Read", "Write") or code not in allowed:
            raise ValueError("unexpected TPM transaction")
        if response[6:10] != bytes(4):
            # The resource manager may try to save a session just flushed by the tool.
            cleanup = (reads == 1 and i == len(traffic)-2 and code == 0x162
                       and response == bytes.fromhex("8001 0000000a 00000910")
                       and traffic[i-2][1] == bytes.fromhex("8001 0000000e 00000165") + request[10:])
            if not cleanup:
                raise ValueError("failed TPM transaction")
        if i < 4:
            if (request != proxy["gate"]["QUERY"]
                    or proxy["gate"]["decode"](response) != (0, False, 3, 1000)):
                raise ValueError("expected two clean status checks")
        elif code == 0x14E:
            if (request[10:18] != bytes.fromhex("40000001 01500020")
                    or request[-4:] != bytes.fromhex("0020 0000")
                    or response[:2] != bytes.fromhex("8002")
                    or response[10:16] != bytes.fromhex("00000022 0020")
                    or response[16:48] != pin):
                raise ValueError("unexpected NV read")
            reads += 1
    if reads != 1:
        raise ValueError("expected one NV read")


def check_console(trace, standard, pin):
    if "tpm tpm0: Operation Timed out" in trace or "SWTPM_IO_Write: Error" in trace:
        raise ValueError("TPM transport failure")
    lab["verify"]("healthy" if standard else "stale", trace)
    outcome = RESULT + ("match" if standard else "mismatch")
    end = lab["DONE"] if standard else lab["FAIL"]
    events = ["Booting Linux on physical CPU", proxy["READY"], lab["START"], READ, outcome, end]
    if trace.count(RESULT) != 1 or any(trace.count(e) != 1 for e in events):
        raise ValueError("missing or duplicate guest event")
    positions = [trace.index(e) for e in events]
    if positions != sorted(positions):
        raise ValueError("guest event order")
    check_traffic(trace[positions[2]:positions[3]], pin)
    if not standard and "status=42/" not in trace[positions[4]:positions[5]]:
        raise ValueError("wrong cause of rejection")


def export(folder):
    log = (folder / "run.log").read_text().splitlines()
    if (log[:3] != ["Image: OK", "initrd.img: OK", "standard.raw: OK"]
            or any(log.count(s) != 1 for s in ("changed final byte xor 1", "standard reset", "changed blocked 10s"))
            or "M620 NV provisioned" not in (folder / "provision.log").read_text().splitlines()):
        raise ValueError("incomplete host transcript")
    pin = bytes.fromhex((ROOT / "docs/06-m16/root.sha256").read_text().split()[0])
    for case in ("standard", "changed"):
        check_console((folder / (case + ".log")).read_text(errors="replace"), case == "standard", pin)
    return ROWS


def validate(root):
    docs = root / "docs"
    record = docs / "06-m20/nv.csv"
    lines = record.read_text().splitlines()
    if lines != ROWS:
        raise ValueError("unexpected M20 record")
    return [record, docs / "06-m20.md", docs / "en/06-m20.md"], lines


if __name__ == "__main__":
    if len(sys.argv) == 2:
        print(*export(Path(sys.argv[1])), sep="\n")
    else:
        for path in validate(ROOT)[0]:
            print(hashlib.sha256(path.read_bytes()).hexdigest(), " " + str(path.relative_to(ROOT)))
