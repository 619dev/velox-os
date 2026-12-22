"""Offline UART evidence triage. Never opens a device or authorizes a release."""
import argparse
from pathlib import Path
import re
from uuid import UUID


def one(pattern, text):
    matches = re.findall(pattern, text, re.M)
    if len(matches) != 1:
        raise ValueError("missing or ambiguous UART evidence")
    return matches[0]


def review(model, partuuid, root, logs, *, power_cut=False):
    if (not model.strip() or model != model.strip() or not UUID(partuuid).int
            or re.search(r"qemu|linux,dummy-virt|virt-9\.", model, re.I)
            or not re.fullmatch(r"(?:mmcblk\d+p\d+|nvme\d+n\d+p\d+|sd[a-z]+\d+)", root)):
        raise ValueError("expected a named board and physical root")
    if len(logs) != 2 or logs[0] == logs[1]:
        raise ValueError("two different captures required")
    for n, log in enumerate(logs):
        if re.search(r"Kernel panic|EXT4-fs error|Oops:|VFS: Cannot open", log):
            raise ValueError("boot failure")
        if one(r"Machine model: ([^\n]+)$", log) != model:
            raise ValueError("unexpected model")
        args = one(r"Kernel command line: (.+)$", log)
        if [a for a in args.split() if a.startswith("root=")] != ["root=PARTUUID=" + str(UUID(partuuid))]:
            raise ValueError("root mismatch")
        events = ["Linux version ", "Machine model: ", "Kernel command line: ",
                  f"EXT4-fs ({root}): mounted filesystem", "V4 ready volume=", "desktop page=Locked"]
        if power_cut:
            if "reboot: Restarting system" in log or (not n and "reboot: Power down" in log):
                raise ValueError("unexpected orderly restart or shutdown")
            events.insert(-1, "M67 checkpoint verified")
            events += ["V5 storage.get OK", "V5 files.read OK"]
            if n:
                events.append("reboot: Power down")
        elif n:
            events += ["V5 storage.get OK", "V5 files.read OK", "reboot: Power down"]
        else:
            if "reboot: Power down" in log:
                raise ValueError("expected a restart")
            events.append("reboot: Restarting system")
        pos = 0
        for event in events:
            pos = log.index(event, pos) + len(event)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model")
    parser.add_argument("partuuid")
    parser.add_argument("root", help="kernel partition name without /dev/")
    parser.add_argument("logs", type=Path, nargs=2)
    args = parser.parse_args()
    if not all(p.is_file() for p in args.logs):
        parser.error("supply regular log files")
    review(args.model, args.partuuid, args.root, [p.read_text(errors="replace") for p in args.logs])
    print("UART sequence consistent. Hardware identity and signed inputs require independent review.")
