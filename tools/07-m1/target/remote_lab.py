# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the target remoteproc core with a software-only processor on diskless virt."""
import hashlib
import json
from pathlib import Path
import subprocess

from device import require
from rehearse import record
from target.poweroff import check_start, command, observe

CASES = {"normal": (0, 0), "missing": (None, 2), "bad_data": (2, 74), "timeout": (1, 110)}


def verify(log, mode):
    check_start(log)
    require(all(log.count(k) == 1 for k in ("Machine model: linux,dummy-virt", " as init process",
            "Load bootconfig: 232 bytes", "Run /velox-init", "reboot: Power down"))
            and not any(k in log for k in ("Kernel panic", "Oops:", "BUG:", "WARNING:",
            "Unknown symbol", "disagrees about version", "CFI failure", "module verification failed")),
            "guest startup failure")
    data, error = CASES[mode]
    require(log.count("powering up velox-fixture") == 1 and
            log.count("remote processor velox-fixture is now up") == int(not error) and
            log.count("stopped remote processor velox-fixture") == int(not error),
            "unexpected kernel reference sequence")
    events = [s[s.index("VXRP "):] if "VXRP " in s else s for s in log.splitlines()
              if "VXRP " in s or s.startswith("PHY ")]
    expected = ["PHY /remote_fixture.ko errno=0"]
    if data is not None:
        expected.append("VXRP load")
    if data in (0, 1):
        expected.append("VXRP start")
    expected.append(f"VXRP acquire {error}")
    if not error:
        expected.append("VXRP stop")
    expected.append("VXRP offline")
    require(events == expected and log.index("Run /velox-init") < log.index(events[0]) <
            log.index(events[-1]) < log.index("reboot: Power down"), "unexpected remoteproc transition")
    return dict(errno=error, loads=events.count("VXRP load"), starts=events.count("VXRP start"),
                stops=events.count("VXRP stop"), final_state="offline")


def run(validate=verify, dt_args=(), cases=CASES, *, extra="", transport=None, overlay_modules=(),
        embedded_sha256=None):
    strict = record("strict-target")
    ram = Path("/strict/normal.initrd").read_bytes()
    require(hashlib.sha256(ram).hexdigest() == strict["external_initrd_sha256"]
            and hashlib.sha256(Path("/strict/Image").read_bytes()).hexdigest() == strict["kernel_sha256"],
            "unexpected target")
    kernel = "/strict/Image"
    if embedded_sha256 is not None:
        kernel = "/work/target/arch/arm64/boot/Image"
        require(not overlay_modules and hashlib.sha256(Path(kernel).read_bytes()).hexdigest() == embedded_sha256,
                "unexpected embedded diagnostic kernel")
    results = {}
    fw = Path("lib/firmware/velox-fixture.bin")
    fw.parent.mkdir(parents=True, exist_ok=True)
    for mode, (data, _) in cases.items():
        paths = ["velox-init", "remote_fixture.ko", *overlay_modules]
        if transport:
            paths.extend(["cdc-acm.ko", "dummy_hcd.ko"])
        if data is not None:
            fw.write_bytes(bytes([data]))
            paths.extend(["lib", "lib/firmware", str(fw)])
        overlay = subprocess.check_output(["bsdtar", "--format", "newc", "-cnf", "-", *paths])
        Path("test.initrd").write_bytes(overlay+ram)
        log = Path("/proof", mode+".log")
        cmd = command()+list(dt_args)+["-kernel", kernel, "-initrd", "test.initrd",
                                      "-append", "console=ttyAMA0 loglevel=7 ro panic=1"+extra]
        if transport:
            result = transport(cmd, log, mode)
        else:
            result = observe(cmd+["-serial", "file:"+str(log)])
        results[mode] = dict(validate(log.read_text(errors="replace"), mode), **result)
    report = dict(cases=results, virtual_hardware=True, adsp_started=False,
                  physical_handshake_verified=False, native_boot_verified=False)
    return report


if __name__ == "__main__":
    Path("/proof/report.json").write_text(json.dumps(run(), indent=2)+"\n")
