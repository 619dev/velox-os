"""Observe one phone already in bootloader mode. No mode-changing commands."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from device import require

KEYS = ("product", "current-slot", "is-userspace", "unlocked", "slot-successful:b",
        "slot-unbootable:b", "slot-unbootable:a", "snapshot-update-status",
        "max-download-size", "supports-boot")


def capture(run):
    rows = [line.split() for line in run("devices").stdout.splitlines() if line.strip()]
    require(len(rows) == 1 and rows[0][1:] == ["fastboot"], "expected a single fastboot device")
    serial = rows[0][0]
    result = {}
    for key in KEYS:
        response = run("-s", serial, "getvar", key)
        output = response.stdout + "\n" + response.stderr
        values = re.findall("^" + re.escape(key) + r":[ \t]*([^\r\n]+)", output, re.M)
        if not response.returncode and len(values) == 1:
            value = values[0].strip()
            require(re.fullmatch(r"[a-zA-Z0-9._-]{1,40}", value) and value != serial, "unexpected value")
            result[key] = value
        else:
            require(key == "supports-boot" and "variable not found" in output.lower(),
                    "query failed for " + key)
            result[key] = None
    return result


def run(*args):
    exe = os.getenv("FASTBOOT") or shutil.which("fastboot") or Path.home() / "Library/Android/sdk/platform-tools/fastboot"
    return subprocess.run([exe, *args], timeout=8, text=True, capture_output=True)


if __name__ == "__main__":
    try:
        print(json.dumps(capture(run), indent=2))
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        sys.exit(str(exc))
