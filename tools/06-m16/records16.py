"""Export a redacted reboot trace and validate M16 review inputs."""
import hashlib
from pathlib import Path
import re
import sys


def require(value):
    if not value:
        raise ValueError("inconsistent M16 evidence")


def export(good, missing):
    for folder in (good, missing):
        require((folder / "run.log").read_text().startswith("Image: OK\ninitrd.img: OK\nstandard.raw: OK\n"))
    lines = (good / "chip.log").read_text().splitlines()
    samples = [line for line in lines if line.startswith("(")]
    count = len(samples) - 2
    require("TPM2_PT_LOCKOUT_COUNTER: 0x1" in lines and count >= 1
            and samples == ["(1, False, 3, 1000)"] * count + ["(0, False, 3, 1000)"] * 2)
    trace = (good / "serial.log").read_text(errors="replace")
    events = ["velox.tpm=required", "Starting systemd-reboot.service",
              "Finished systemd-reboot.service", "reboot: Restarting system"]
    positions = [trace.index(x) for x in events]
    require(positions == sorted(positions))
    negative = (missing / "serial.log").read_text(errors="replace")
    require("velox.tpm=required" in negative and "Failed to start systemd-reboot.service" in negative
            and "reboot: Restarting system" not in negative
            and "missing TPM blocked reboot" in (missing / "run.log").read_text())
    return [f"residual polls {count}", "zero polls 2", "systemd reboot completed",
            "required TPM missing, reboot blocked"]


def validate(root):
    docs = root / "docs"
    folder = docs / "06-m16"
    digest, name = (folder / "root.sha256").read_text().split()
    require(name == "standard.raw" and re.fullmatch("[0-9a-f]{64}", digest)
            and digest != (docs / "06-m13/root.sha256").read_text().split()[0])
    for name in ("trial.csv", "readiness.csv", "regression.csv"):
        require((folder / name).read_bytes() == (docs / "06-m14" / name).read_bytes())
    lines = (folder / "reboot.txt").read_text().splitlines()
    require(re.fullmatch("residual polls [1-9][0-9]*", lines[0]) and lines[1:] ==
            ["zero polls 2", "systemd reboot completed", "required TPM missing, reboot blocked"])
    check = docs / "05-review/m16-contracts.sha256"
    value = hashlib.sha256((docs / "05-m7/contracts.txt").read_bytes()).hexdigest()
    require(check.read_text().splitlines() == [f"{value}  contract-{key}.txt" for key in "ab"])
    return [check, *sorted(folder.iterdir()), docs / "06-m16.md", docs / "en/06-m16.md"], digest, lines


if __name__ == "__main__":
    if len(sys.argv) == 3:
        print(*export(*map(Path, sys.argv[1:])), sep="\n")
    else:
        root = Path.cwd()
        for path in validate(root)[0]:
            print(hashlib.sha256(path.read_bytes()).hexdigest(), " " + str(path.relative_to(root)))
