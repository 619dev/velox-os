# SPDX-License-Identifier: AGPL-3.0-only
"""Pin effective PID 1 and driver bytes before any user program runs."""
import hashlib
from pathlib import Path
import re

from device import require
from rehearse import record
from target.loader_lab import modules


FIXTURE = ("remote_fixture.ko", "dummy_hcd.ko", "cdc-acm.ko")


def paths(*, fixture=False):
    names = ["/velox-init", "/adsp_guard.ko", *modules(True)]
    names += ["/lib/modules/"+name+".ko" for name in record("adsp-usb")["order"][81:]]
    require(len(names) == len(set(names)) == 94 and
            sum(name.startswith("/lib/modules/") for name in names) == 89,
            "unexpected diagnostic load list")
    if fixture:
        names.extend("/"+name for name in FIXTURE)
    return names


def render(files, *, fixture=False):
    rows = []
    for name in paths(fixture=fixture):
        require(re.fullmatch(r"/(?:lib/modules/)?[a-zA-Z0-9_.-]+", name) and
                name in files and 0 < len(files[name]) < 1 << 26, "invalid diagnostic input")
        data = files[name]
        digest = ", ".join(map(str, hashlib.sha256(data).digest()))
        rows.append(f'    {{"{name}", {len(data)}, {{{digest}}}}},')
    template = Path(__file__).with_suffix(".c").read_text()
    return template.replace("    /* GENERATED_INPUTS */", "\n".join(rows))


def seal(text, *, fixture=False):
    from target.interfaces import inventory
    vendor = Path("/vendor_boot.img").read_bytes()
    selected = set(paths(fixture=fixture))
    files = {name: (Path("/tmp")/name[1:]).read_bytes() for name in selected if name.count("/") == 1}

    def collect(path):
        name = "/lib/modules/"+path.name
        if name in selected:
            files[name] = path.read_bytes()

    inventory(vendor, inspect=collect)
    declaration = "static int __ref kernel_init(void *unused)"
    call = "if (ramdisk_execute_command) {"
    require(text.count(declaration) == text.count(call) == 1, "ambiguous PID 1 check")
    return text.replace(declaration, render(files, fixture=fixture)+"\n"+declaration).replace(
        call, "if (ramdisk_execute_command && velox_inputs_valid()) {")


def replacements():
    cases = {}
    for name in ("velox-init", "adsp_guard.ko", "velox_ucsi_status.ko", "pmic_glink.ko", "ucsi_glink.ko"):
        # Same length, content replaced with zeros, executable bit retained for PID 1.
        cases["replace-"+name] = (name.encode(), 0o100500 if name == "velox-init" else 0o100400,
                                  Path(name).stat().st_size)
    cases["fifo-driver"] = (b"lib/modules/gh_arm_drv.ko", 0o010600, 0)
    cases["truncate-driver"] = (b"lib/modules/dwc3-msm.ko", 0o100400, 1)
    return cases


def check_rejected(text, name, *, fixture=False):
    index = paths(fixture=fixture).index("/"+name.decode())
    markers = ["CPU: All CPU(s) started at EL2", "Protected nVHE mode initialized successfully",
               f"VXFILES reject {index}\n", "Velox PID 1 unavailable, refusing fallback", "reboot: Power down"]
    require(text.count("VXFILES ") == 1 and all(text.count(k) == 1 for k in markers)
            and [text.index(k) for k in markers] == sorted(text.index(k) for k in markers)
            and not any(k in text for k in (" as init process", "VELOX07 ", "PHY ", "VXFW ",
                                             "Kernel panic", "Oops:", "BUG:", "WARNING:", "Decoding failed")),
            "unverified pre-exec refusal")
    return dict(vendor_modules=0, pid1_executed=False)
