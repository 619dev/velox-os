# SPDX-License-Identifier: AGPL-3.0-only
"""Run the panel candidate received on loopback with the measured command geometry."""
import json
from pathlib import Path
import secrets
import subprocess
import sys

from boot_backup import private_file
from device import require
from fastboot_loopback import CLIENT, capture, simulate
from panel_offline import verify
from rehearse import record
from target.cmdline import vendor_args
from target.panel_candidate import NAME


def run(folder, backup, target, *, synthetic=False):
    report = record("panel-key-candidate")
    client = subprocess.check_output([CLIENT, "--version"], text=True, timeout=5).splitlines()[0]
    require(client == record("panel-key-offline")["client"], "different SDK client")
    path = folder/NAME
    require(private_file(path) == report["transport"]["payload_bytes"], "different candidate")
    token = secrets.token_hex(16)
    with (backup/"boot.img").open("rb") as boot, (backup/"vendor_boot.img").open("rb") as vendor:
        tagged = verify(path.read_bytes(), report, boot.read(4096), vendor_args(vendor.read(4096)), token, key=True)
    line = tagged[44:1580].split(b"\0", 1)[0].decode("ascii")
    received, code = capture(path, len(tagged), line, "accepted")
    require(code == 0 and received == tagged, "different SDK capture")
    result = simulate(token, received, target, backup, panel=True, synthetic=synthetic)
    require(result["crdroid_position_used"] is (not synthetic) and
            result["kernel_sha256"] == report["kernel_sha256"] and result["transport"] == report["transport"]
            and set(result["cases"]) == {"full-command", "full-bad-sn"}, "unexpected capture replay")
    return dict(result, client=client, loopback_only=True, phone_contacted=False, flashable=False)


if __name__ == "__main__":
    synthetic = sys.argv[4:] == ["--synthetic"]
    require(len(sys.argv) == 4 or synthetic, "expected candidate, B backup, strict build")
    print(json.dumps(run(*map(Path, sys.argv[1:4]), synthetic=synthetic), indent=2, sort_keys=True))
