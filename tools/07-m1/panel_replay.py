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
from panel_offline import sdk_line, verify
from rehearse import record
from target.cmdline import vendor_args
from target.panel_candidate import profile as candidate_profile


def run(folder, backup, target, *, synthetic=False, rebind=False, memory=False, local_init=False, retained=False):
    require(not retained or local_init, "retained replay needs the verified local archive")
    require(not memory or rebind, "memory lab requires rebind")
    require(not (rebind and synthetic), "rebind requires measured positions")
    profile, name = candidate_profile(True, rebind, retained)
    report = record(profile+"-candidate")
    client = subprocess.check_output([CLIENT, "--version"], text=True, timeout=5).splitlines()[0]
    require(client == record(profile+"-offline")["client"], "different SDK client")
    path = folder/name
    require(private_file(path) == report["transport"]["payload_bytes"], "different candidate")
    token = secrets.token_hex(16)
    with (backup/"boot.img").open("rb") as boot, (backup/"vendor_boot.img").open("rb") as vendor:
        tagged = verify(path.read_bytes(), report, boot.read(4096), vendor_args(vendor.read(4096)), token, key=True, rebind=rebind, retained=retained)
    line = sdk_line(tagged)
    received, code = capture(path, len(tagged), line, "accepted")
    require(code == 0 and received == tagged, "different SDK capture")
    result = simulate(token, received, target, backup, panel=True, synthetic=synthetic, rebind=rebind, memory=memory, local_init=local_init, retained=retained)
    cases = {"full-command", "full-bad-sn"}
    if memory:
        cases.add("no-log-control")
    if local_init:
        cases.add("expanded-config")
        require(result["synthetic_generic"] is False, "expected backup archive")
    require(set(result["cases"]) == cases, "unexpected capture cases")
    require(result["crdroid_position_used"] is (not synthetic) and
            result["kernel_sha256"] == report["kernel_sha256"] and result["transport"] == report["transport"], "unexpected capture replay")
    return dict(result, client=client, loopback_only=True, phone_contacted=False, flashable=False)


if __name__ == "__main__":
    synthetic = sys.argv[4:] == ["--synthetic"]
    retained = sys.argv[4:] == ["--retained-local"]
    local_init = retained or sys.argv[4:] == ["--local-init-boot"]
    memory = local_init or sys.argv[4:] == ["--rebind-memory"]
    rebind = memory or sys.argv[4:] == ["--rebind"]
    require(len(sys.argv) == 4 or synthetic or rebind, "expected candidate, B backup, strict build")
    print(json.dumps(run(*map(Path, sys.argv[1:4]), synthetic=synthetic, rebind=rebind, memory=memory, local_init=local_init, retained=retained), indent=2, sort_keys=True))
