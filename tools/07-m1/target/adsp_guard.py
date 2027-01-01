# SPDX-License-Identifier: AGPL-3.0-only
"""Verify the effective firmware before entering the ADSP/USB driver sequence."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

from device import require
from rehearse import record
from target import adsp_usb, usb_entry
from target.adsp_embedded import arm64, embedded, space
from target.poweroff import check_start, command, observe


def header(paths):
    rows = []
    for p in paths:
        require(re.fullmatch(r"adsp(_dtb)?\.(mdt|b[0-9]{2})", p.name), "invalid firmware name")
        data = p.read_bytes()
        require(data, "empty firmware")
        digest = ", ".join(map(str, hashlib.sha256(data).digest()))
        rows.append(f'    {{"{p.name}", {len(data)}, {{{digest}}}}},')
    require(len(rows) == len({p.name for p in paths}) == 56, "incomplete firmware manifest")
    return "\n".join(["static const struct part parts[] = {", *rows, "};", ""])


def stage(observer=False):
    paths = sorted(Path("lib/firmware").iterdir())
    Path("expected.h").write_text(header(paths))
    usb_entry.generate(Path("."))
    early = adsp_usb.measured_plan(record("phy")["early_order"], record("usb-suppliers"))
    names = adsp_usb.schedule(record("adsp-preflight")["order"], early)
    require(list(names) == record("adsp-usb")["order"], "unexpected USB sequence")
    Path("combined.h").write_text(adsp_usb.manifest(names, observer=observer))


CASES = {"full": ("", 0), "replaced": ("lib/firmware", 74),
         "updates": ("lib/firmware/updates", 74), "custom": ("alternate", 22)}


def verify(log, case):
    check_start(log)
    require(all(log.count(k) == 1 for k in ("Machine model: linux,dummy-virt", " as init process",
            "Load bootconfig: 232 bytes", "Run /velox-init", "reboot: Power down"))
            and not any(k in log for k in ("Kernel panic", "Oops:", "BUG:", "WARNING:",
            "Unknown symbol", "disagrees about version", "CFI failure", "module verification failed")),
            "guest startup failure")
    error = CASES[case][1]
    events = [s[s.index("VXFW "):] if "VXFW " in s else s for s in log.splitlines()
              if "VXFW " in s or s.startswith(("PHY ", "VXUSB "))]
    expected = [f"VXFW reject adsp.b41 -{error}" if error else "VXFW matched 56",
                f"PHY /adsp_guard.ko errno={error}"]
    if not error:
        expected.extend("PHY /lib/modules/"+k+".ko errno=0" for k in record("adsp-preflight")["order"])
        expected.append("VXUSB suppliers missing")
    require(events == expected and log.index("Run /velox-init") < log.index(events[0]) <
            log.index(events[-1]) < log.index("reboot: Power down"), "unexpected firmware gate")
    return dict(errno=error, vendor_modules=0 if error else len(expected)-3,
                btf_warning="BTF mismatch" in log)


def run():
    image = Path("/work/target/arch/arm64/boot/Image")
    kernel = image.read_bytes()
    memory = arm64(kernel)
    archive = embedded(kernel, "adsp_guard.ko")
    ram = Path("/strict/normal.initrd").read_bytes()
    require(hashlib.sha256(ram).hexdigest() == record("strict-target")["external_initrd_sha256"]
            and b"Velox PID 1 unavailable, refusing fallback" in kernel, "unexpected input")
    data = Path("lib/firmware/adsp.b41").read_bytes()
    results = {}
    for case, (directory, error) in CASES.items():
        overlay = b""
        args = "console=ttyAMA0 loglevel=7 ro panic=1 CASE=guard"
        if directory:
            part = Path(directory, "adsp.b41")
            part.parent.mkdir(parents=True, exist_ok=True)
            part.write_bytes(data[:-1] if error == 22 else data[:-1]+bytes([data[-1]^1]))
            overlay = subprocess.check_output(["bsdtar", "--format", "newc", "-cnf", "-",
                                               str(part.parent), str(part)])
            if case == "custom":
                args += " firmware_class.path=/alternate"
        Path("test.initrd").write_bytes(overlay+ram)
        log = Path("/proof", case+".log")
        result = observe(command()+["-kernel", str(image), "-initrd", "test.initrd",
                                     "-serial", "file:"+str(log), "-append", args])
        results[case] = dict(verify(log.read_text(errors="replace"), case), **result)
    report = dict(kernel_bytes=len(kernel), memory_bytes=memory, archive=archive,
                  headroom_bytes=space(memory, record("initrd-range")), cases=results,
                  virtual_hardware=True, firmware_authentication_verified=False,
                  adsp_started=False, native_boot_verified=False, image_exported=False)
    Path("/proof/report.json").write_text(json.dumps(report, indent=2)+"\n")


if __name__ == "__main__":
    {"stage": stage, "observer": lambda: stage(True), "run": run}[sys.argv[1]]()
