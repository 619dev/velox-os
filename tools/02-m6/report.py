"""Verify all four output directories before exporting a compact M6 report."""
from hashlib import sha256
from pathlib import Path
import argparse
import re
import subprocess
import sys

parser = argparse.ArgumentParser()
for name in ("multi", "privacy", "journey", "pressure"):
    parser.add_argument(name, type=Path)
args = parser.parse_args()
audit = Path(__file__).with_name("audit.py")
lines = ["Velox OS 0.2 M6 / QEMU ARM64 / 3072 MiB / 2 vCPU / TCG"]
reference = None
for mode, root in vars(args).items():
    result = subprocess.run(
        [sys.executable, str(audit), str(root)], check=True,
        text=True, stdout=subprocess.PIPE,
    )
    host = (root / "host.log").read_text()
    raw = (root / "serial.log").read_bytes()
    serial = raw.decode(errors="replace")
    binaries = {path.rsplit("/", 1)[1]: digest for digest, path in
                (row.split() for row in (root / "binaries.sha256").read_text().splitlines())}
    if reference is None:
        reference = binaries
        lines.extend(f"{v}  {k}" for k, v in binaries.items())
    active = ("taskd", "taskcheck", "velox-sessiond") if mode == "pressure" else reference
    for exe in active:
        if reference[exe] != binaries[exe]:
            raise ValueError(f"{exe}: mixed builds in {root}")
    lines.extend(["", f"tools/02-m1/qemu {root.name} {mode}",
                  f"{sha256(raw).hexdigest()}  serial.log",
                  f"{sha256(host.encode()).hexdigest()}  host.log"])
    lines.extend(result.stdout.splitlines())
    if mode == "multi":
        lines.append("overlapping selections: " + str(serial.count("replaced=true")))
        lines.extend(row for row in host.splitlines() if row.startswith("M6 ") and
                     not row.startswith("M6 switch "))
        stall = serial.split("M6 stalled", 1)[1]
        times = [float(re.search(r"\[\s*([\d.]+)\].*?" + token, stall).group(1))
                 for token in ("M2 action=Home", "M6 presented plane=shell", "reason=ui-timeout")]
        if not 0 <= times[1] - times[0] < 1 or times[2] <= times[1]:
            raise ValueError("stalled home feedback")
        lines.append(f"guest Home to shell: {1000*(times[1]-times[0]):.1f} ms")
        lines.extend(row for row in serial.splitlines() if any(token in row for token in
                     ("T2 launch", "T2 empty", "M6 stalled", "Draft recovered rev=")))
    if mode == "privacy":
        for stage in ("switch", "preview", "restore"):
            lines.append(f"{stage}: {host.count('M6 privacy ' + stage + ' ')} locks")
        for plane in ("shield", "locked"):
            lines.append(f"{plane}: {serial.count('M6 presented plane=' + plane)} frames")
    if mode == "journey":
        lines.extend(row for row in serial.splitlines() if any(token in row for token in
                     ("M1 rotate", "Draft saved=", "Draft recovered rev=", "M6 document",
                      "phase=Thawing", "M6 foreground", "M4 count=3")))
    if mode == "pressure":
        lines.extend(row for row in serial.splitlines() if any(token in row for token in
                     ("M6 start n=", "load=0 ", "T2 recovered_kib=", "victim=1", "M6 pressure PASS")))
    lines.extend(row for row in serial.splitlines() if any(token in row for token in
                 ("M6 clean registry", "VELOX-M6 unit=", "reboot: Power down")))
    for image in sorted(root.glob("*.png")):
        lines.append(f"{sha256(image.read_bytes()).hexdigest()}  {image.name}")
print("\n".join(lines))
