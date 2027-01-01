# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the firmware gate inside the embedded USB PID 1 on ARM64 virt."""
import json
import os
from pathlib import Path

from builtin.check import digest
from ram.verify import require
from target import entry_check, entry_payload, poweroff
from target.adsp_embedded import embedded, space
from target.fixture import merged_board
from target.usb_entry import record


def verify(text, token, mode, expected):
    require(not any(x in text for x in ("Unknown symbol", "disagrees about version", "CFI failure",
                                       "module verification failed")), "module fault")
    events = [s[s.index("VXFW "):] if "VXFW " in s else s for s in text.splitlines()
              if "VXFW " in s or "PHY " in s]
    modules = []
    if mode in ("board", "damaged-firmware"):
        damaged = mode == "damaged-firmware"
        guard = "PHY /adsp_guard.ko errno=" + ("22" if damaged else "0")
        decision = "VXFW reject adsp.b41 -22" if damaged else "VXFW matched 56"
        require(events[:2] == [decision, guard] and text.count("VXFW ") == 1 and text.count(guard) == 1
                and text.index("Run /velox-init") < text.index(decision) < text.index(guard)
                < text.index("VELOX07 waffle pid1"), "unexpected firmware validation order")
        text = text.replace(guard, "", 1)
        if not damaged:
            modules = record("adsp-preflight")["order"]
    else:
        require(not events, "unexpected driver activity")
    entry_check.evidence(text, token, expected, modules)
    return dict(vendor_modules=len(modules), btf_warning="BTF mismatch" in text)


def run():
    target = Path("/work/target")
    image = (target/"arch/arm64/boot/Image").read_bytes()
    observer = os.getenv("embedded_observer") == "1"
    extra = ("velox_ucsi_status.ko", "pmic_glink.ko", "ucsi_glink.ko") if observer else ()
    archive = embedded(image, "adsp_guard.ko", extra)
    if observer:
        init = Path("velox-init").read_bytes()
        require(all(("/"+name+"\0").encode() in init for name in extra) and
                b"VXRX callback" not in Path("ucsi_glink.ko").read_bytes(), "wrong observer profile")
        archive.update(diagnostic_modules=list(extra), callback_delay=False)
    entry_check.check_usb_binary(Path("velox-init").read_bytes())
    vendor = Path("/vendor_boot.img").read_bytes()
    stock = record("receipt")["partitions"]
    require(digest(vendor) == stock["vendor_boot"]["sha256"], "unexpected vendor archive")
    builtin, = [json.loads(line.split("=", 1)[1]) for line in (target/".config").read_text().splitlines()
                if line.startswith("CONFIG_CMDLINE=")]
    payload, transport = entry_payload.pack(Path("/boot.img").read_bytes(), image,
        dict(kernel_sha256=digest(image), kernel_bytes=len(image)), record("fastboot"), stock["boot"])
    transport.pop("untagged_sha256")
    margins = space(transport["runtime_bytes"], record("initrd-range"))
    require(min(margins.values()) > 0, "insufficient kernel space")
    poweroff.prepare(merged_board(record("boot-path")))
    cases = {"board": "reject ADSP suppliers", "damaged-firmware": "reject ADSP firmware",
             "silent": "reject ADSP suppliers", "baseline": "board checks complete",
             "missing-usb": "reject USB request", "wrong-usb": "reject USB request",
             "wrong-return": "reject USB request", "wrong-slot": "reject slot",
             "storage": "reject storage", "wrong-init": "reject split inputs"}
    sealed = os.getenv("sealed_entry") == "1"
    replacements = {}
    if sealed:
        from target import entry_files
        require(observer, "missing sealed observer")
        replacements = entry_files.replacements()
        cases.update({name: "reject before PID 1" for name in replacements})

    def check(text, token, mode, expected):
        if mode in replacements:
            return entry_files.check_rejected(text, replacements[mode][0])
        if sealed:
            require(text.count("VXFILES ") == 1 and text.index("VXFILES matched 94") <
                    text.index("Run /velox-init"), "unverified boot inputs")
        return verify(text, token, mode, expected)

    results = {}
    for mode, expected in cases.items():
        ram = entry_check.ramdisk(vendor, mode, replacement=replacements.get(mode))
        results[mode] = entry_check.exercise(mode, vendor, ram, expected, payload, builtin, transport, verify=check)
    proof = dict(virtual_hardware=True, kernel_bytes=len(image), archive=archive, transport=transport, headroom_bytes=margins,
                 cases=results, native_boot_verified=False, physical_usb_verified=False,
                 adsp_started=False, image_exported=False)
    if observer:
        proof["embedded_kernel_sha256"] = digest(image)
        if not sealed:
            Path("board-proof.json").write_text(json.dumps(proof))
            return
        proof.update(verified_files=len(entry_files.paths()), pre_exec_rejections=len(replacements))
    Path("/proof/report.json").write_text(json.dumps(proof, indent=2, sort_keys=True)+"\n")


if __name__ == "__main__":
    run()
