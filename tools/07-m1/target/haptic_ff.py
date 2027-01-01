# SPDX-License-Identifier: AGPL-3.0-only
"""Read back virtual FF timing from the receiving side of Linux uinput."""
import json
from pathlib import Path
import secrets
import subprocess

from builtin.check import digest
from device import require
from target import poweroff
from target.usb_entry import record


def decode(pulses):
    groups = [0]
    previous = None
    for start, stop in pulses:
        require(60000 <= stop-start <= 160000, "invalid pulse duration")
        if previous is not None:
            gap = start-previous
            if 700000 <= gap <= 1100000:
                groups.append(0)
            else:
                require(130000 <= gap <= 310000, "invalid pulse separation")
        groups[-1] += 1
        previous = stop
    require(len(groups) == 2 and all(1 <= n <= 3 for n in groups), "unexpected group count")
    return 3*(groups[0]-1)+groups[1]-1


def verify(text, token):
    poweroff.check_start(text)
    rows = [line.partition("VXFF ")[2] for line in text.splitlines() if "VXFF " in line]
    require(rows[:2] == ["rejected", "done -1"] and rows[-1:] == ["complete"], "missing failure control")
    require(not any(x in text for x in ("Kernel panic", "BUG:", "Oops:", "VXFF fail")), "guest fault")
    pulses, decoded, start = [], [], None
    for row in rows[2:-1]:
        action, value = row.split()
        value = int(value)
        if action == "done":
            require(start is None and value == len(decoded), "wrong pulse order")
            require(decode(pulses) == (int(token, 16)%9 if value == 9 else value), "wrong pulse code")
            decoded.append(value)
            pulses = []
        elif action == "1" and start is None:
            start = value
        else:
            require(action == "0" and start is not None, "unexpected playback event")
            pulses.append((start, value))
            start = None
    require(start is None and not pulses and decoded == list(range(10)), "incomplete FF evidence")
    return dict(decoded=decoded[:9], challenge_matched=True, rejected_upload_no_playback=True, virtual_hardware=True,
                physical_playback_verified=False, native_boot_verified=False)


def run():
    require(digest(Path("/Image").read_bytes()) == record("strict-target")["kernel_sha256"], "wrong kernel")
    subprocess.run(["gcc", "-Wall", "-Wextra", "-Werror", "-static", "-Os", "-s",
                    "-I/project/platform/oneplus12/ram", str(Path(__file__).with_name("haptic_entry.c")),
                    "-o", "velox-init"], check=True)
    raw = subprocess.check_output(["bsdtar", "--format", "newc", "-cnf", "-", "velox-init"])
    Path("test.initrd").write_bytes(raw)
    token = secrets.token_hex(16)
    status = poweroff.observe(poweroff.command()+["-kernel", "/Image", "-initrd", "test.initrd",
        "-append", f"console=ttyAMA0 ro panic=1 VELOX_RUN={token}", "-serial", "file:console"])
    text = Path("console").read_text(errors="replace")
    return dict(verify(text, token), **status)


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True))
