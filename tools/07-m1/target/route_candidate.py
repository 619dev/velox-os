# SPDX-License-Identifier: AGPL-3.0-only
"""Generate Recovery dispatch pins from the three recorded OTA archives."""
import hashlib
from pathlib import Path
from device import require
from modified_init import entries, decode
from target.handoff import word

ONLY = (b"system/bin/init", b"system/bin/recovery", b"system/bin/fastbootd", b"system/bin/adbd",
        b"sepolicy", b"system/etc/init/hw/init.rc", b"system/etc/init/init.qcom.recovery.rc")
SHARED = (b"system/bin/linker64", b"system/lib64/libc.so")


def pins(vendor, recovery, generic):
    require(not set(ONLY).intersection(vendor) and not set(ONLY).intersection(generic)
            and not set(SHARED).intersection(generic) and b"orig" not in vendor and b"orig" not in recovery
            and b"orig" not in generic, "ambiguous route")
    lines = [f"#define RECOVERY_ONLY {len(ONLY)}"]
    for name in ONLY + SHARED + (b"orig",):
        row = generic.get(b"init") if name == b"orig" else recovery.get(name)
        require(row is not None and row[0] in (0o100750, 0o100755, 0o100644) and row[1] > 0
                and len(row[2]) == 32, "missing or invalid route file")
        digest = ",".join(map(str, row[2]))
        lines.append('    {"/%s", 0%o, %d, {%s}},' % (name.decode(), row[0], row[1], digest))
    return "\n".join(lines)+"\n"


def generate(receipt):
    def files(name):
        image = Path("/"+name+".img").read_bytes()
        require(hashlib.sha256(image).hexdigest() == receipt[name]["sha256"], "different OTA input")
        size = word(image, 24 if name == "vendor_boot" else 12)
        return entries(decode(image[4096:4096+size], limit=64 << 20)[1])
    Path("route_files.inc").write_text(pins(files("vendor_boot"), files("recovery"), files("init_boot")))


def corrupt(raw, name):
    """Change one payload byte without changing path, mode or length."""
    from controller.ramdisk_scope import entries as contents
    data = dict(contents(raw))[name]
    require(data and raw.count(data) == 1, "ambiguous test payload")
    offset = raw.index(data) + len(data) - 1
    return raw[:offset]+bytes([raw[offset] ^ 1])+raw[offset+1:]
