# SPDX-License-Identifier: AGPL-3.0-only
"""Disposable BCB fixture for a diskless virtual guest. No phone input or output."""
import re
import stat
import subprocess
import time
from controller.ramdisk_scope import entries
from device import require
from target import recovery_service as service

RC = b"system/etc/init/hw/init.rc"
MODES = {"empty": b"", "once": b"bootonce-bootloader"}
SETUP = b"""    mkdir /dev/block/bootdevice 0755 root root
    mkdir /dev/block/bootdevice/by-name 0755 root root
    symlink /vx-misc /dev/block/bootdevice/by-name/misc
    start vx-observer
"""
OBSERVER = b"""
service vx-observer /vx-observer
    user root
    disabled
    oneshot
    seclabel u:r:recovery:s0
"""


def member(ino, name, mode, data):
    fields = (ino, stat.S_IFREG | mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name)+1, 0)
    header = b"070701"+b"".join(b"%08x" % n for n in fields)+name+b"\0"
    return header+bytes(-len(header) % 4)+data+bytes(-len(data) % 4)


def fixture(raw, mode, observer, vkms=None):
    original = list(entries(raw))
    before = dict(original)
    reserved = {b"vx-misc", b"vx-observer", b"vx-vkms.ko", b"velox-init"}
    require(len(before) == len(original) and not reserved.intersection(before), "fixture collision")
    rc = before[RC]
    require(rc.count(b"\non boot\n") == 1 and b"vx-observer" not in raw, "unexpected init script")
    setup = (b"    insmod /vx-vkms.ko\n" if vkms else b"") + SETUP
    script = rc.replace(b"\non boot\n", b"\non boot\n"+setup) + OBSERVER
    name, = (m.start() for m in re.finditer(re.escape(RC+b"\0"), raw)
             if raw[m.start()-110:m.start()-104] == b"070701")
    pos = name-110
    start = (name+len(RC)+4) & ~3
    require(raw[pos:pos+6] == b"070701" and raw[start:start+len(rc)] == rc, "unexpected init member")
    image = raw[:pos+54]+b"%08x" % len(script)+raw[pos+62:start]+script+bytes(-len(script)%4)
    image += raw[(start+len(rc)+3) & ~3:]
    trailer = image.rindex(b"TRAILER!!!\0")-110
    misc = MODES[mode].ljust(1<<20, b"\0")
    if vkms:
        # VKMS on this kernel advertises XR24 on the primary plane, not XB24.
        old = b"ro.minui.pixel_format=RGBX_8888"
        new = b"ro.minui.pixel_format=BGRX_8888"
        require(image.count(old) == before[b"prop.default"].count(old) == 1, "unexpected minui format")
        image = image.replace(old, new)
        before[b"prop.default"] = before[b"prop.default"].replace(old, new)
        before[b"vx-vkms.ko"] = vkms
        before[b"velox-init"] = observer
        image = image[:trailer] + member(900004, b"velox-init", 0o755, observer) + image[trailer:]
        image = image[:trailer] + member(900003, b"vx-vkms.ko", 0o600, vkms) + image[trailer:]
    updated = (image[:trailer] + member(900001,b"vx-misc",0o600,misc)
               + member(900002,b"vx-observer",0o755,observer) + image[trailer:])
    updated += bytes(-len(updated)%512)
    before.update({RC: script, b"vx-misc": misc, b"vx-observer": observer})
    require(dict(entries(updated)) == before, "unexpected fixture change")
    return updated


def run_case(cmd, log, original, name, display=False):
    with subprocess.Popen(cmd) as guest:
        try:
            deadline = time.monotonic()+320
            while guest.poll() is None and time.monotonic() < deadline:
                if log.exists() and "VXBCB done" in log.read_text(errors="replace"):
                    break
                time.sleep(.5)
        finally:
            if guest.poll() is None:
                guest.terminate()
                guest.wait(timeout=10)
    text = log.read_text(errors="replace")
    service.check_modules(original, text)
    return classify(text, name, display)


def classify(text, name, display=False):
    require("started service 'recovery' has pid" in text and service.MISC not in text
            and "Kernel panic" not in text, "guest startup failed")
    events = [line.split("VXBCB ", 1)[1].strip() for line in text.splitlines() if "VXBCB " in line]
    expected_state = "state=1" if MODES[name] else "state=0"
    expected_markers = {"marker=ui"}
    if display:
        require("[drm] Initialized vkms " in text and "Run /velox-init as init process" in text,
                "missing virtual display or guest entry")
        expected_markers.update({"marker=enabled", "marker=starting", "marker=command", "state=0"})
    else:
        expected_markers.add("marker=drm_missing")
    if MODES[name]:
        expected_markers.add("marker=boot_once")
    require(events and events[0] == expected_state and events[-1] == "done"
            and set(events[1:-1]) == expected_markers, "unexpected BCB or Recovery log markers")
    if display:
        require(name == "once" and events.count("state=0") == 1
                and events.index("marker=boot_once") < events.index("state=0")
                and events.index("marker=enabled") < events.index("state=0"),
                "unconfirmed BCB transition")
        return dict(recovery_process=True, boot_once_logged=True, display_enabled=True,
                    virtual_format="BGRX_8888", message_cleared=True, menu_verified=False)
    return dict(recovery_process=True, boot_once_logged=bool(MODES[name]),
                sampled_message_unchanged=True, drm_missing=True, menu_verified=False)
