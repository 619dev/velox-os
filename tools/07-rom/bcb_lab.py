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


USB_OMITTED = {"coresight-tmc.ko", "dwc3-msm.ko", "msm_drm.ko", "usb_f_gsi.ko", "usb_f_qdss.ko"}


def virtual_usb(raw):
    files = dict(entries(raw))
    listing = files[service.MODULES]
    changed = listing
    for line in files[b"lib/modules/modules.dep"].splitlines():
        if b"/dwc3-msm.ko" in line:
            key = line.split(b":")[0].split(b"/")[-1] + b"\n"
            if key in listing.splitlines(keepends=True):
                changed = changed.replace(key, b" "*(len(key)-1)+b"\n")
    removed = set(listing.decode().split()) - set(changed.decode().split())
    require(raw.count(listing) == 1 and removed == USB_OMITTED, "unexpected USB modules")
    return raw.replace(listing, changed)


def member(ino, name, mode, data):
    fields = (ino, stat.S_IFREG | mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name)+1, 0)
    header = b"070701"+b"".join(b"%08x" % n for n in fields)+name+b"\0"
    return header+bytes(-len(header) % 4)+data+bytes(-len(data) % 4)


def fixture(raw, mode, observer, vkms=None, dummy=None, *, package=False, storage=False):
    original = list(entries(raw))
    before = dict(original)
    reserved = {b"vx-misc", b"vx-observer", b"vx-vkms.ko", b"velox-init", b"vx-usb.ko"}
    require(len(before) == len(original) and not reserved.intersection(before), "fixture collision")
    rc = before[RC]
    require(rc.count(b"\non boot\n") == 1 and b"vx-observer" not in raw, "unexpected init script")
    setup = (b"    insmod /vx-vkms.ko\n" if vkms else b"") + SETUP
    if dummy:
        require(vkms and mode == "once", "menu fixture needs display and initial command")
        setup = b"    insmod /vx-usb.ko\n" + setup + b"    wait /dev/vx-ready 3\n"
    if package:
        import package_lab
        require(vkms and mode == "once", "bad package fixture")
        setup = setup.replace(b"/vx-misc ",package_lab.MISC+b" ")
        if storage:
            import storage_lab
            setup = setup.replace(b"    start vx-observer",storage_lab.setup()+b"    start vx-observer")
        else:
            setup = (package_lab.SETUP + setup
                     + b"    symlink /vx-absent-a /dev/block/bootdevice/by-name/boot_a\n"
                     + b"    symlink /vx-absent-b /dev/block/bootdevice/by-name/boot_b\n")
        setup += b"    wait /dev/vx-media-ready 5\n"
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
    if package:
        image = package_lab.virtual_context(image, before)
        if storage:
            path=b"vendor_file_contexts"
            old=before[path]
            new=storage_lab.partition_contexts(old,storage_lab.layout(storage_lab.targets()))
            require(image.count(old)==1,"unexpected contexts")
            pos=image.index(old)
            header=pos-((110+len(path)+4)&~3)
            require(image[header:header+6]==b"070701" and
                    int(image[header+54:header+62],16)==len(old),"contexts member")
            image=(image[:header+54]+b"%08x" % len(new)+image[header+62:pos]+new+
                   bytes(-len(new)%4)+image[(pos+len(old)+3)&~3:])
            before[path]=new
            trailer=image.rindex(b"TRAILER!!!\0")-110
        if not dummy:
            misc = package_lab.MESSAGE.ljust(1<<20, b"\0")
        for ino, (path, data) in enumerate(package_lab.modules(), 900006):
            require(path not in before, "module collision")
            before[path] = data
            image = image[:trailer] + member(ino, path, 0o600, data) + image[trailer:]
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
    if dummy:
        before[b"vx-usb.ko"] = dummy
        image = image[:trailer] + member(900005, b"vx-usb.ko", 0o600, dummy) + image[trailer:]
    updated = (image[:trailer] + member(900001,b"vx-misc",0o600,misc)
               + member(900002,b"vx-observer",0o755,observer) + image[trailer:])
    updated += bytes(-len(updated)%512)
    before.update({RC: script, b"vx-misc": misc, b"vx-observer": observer})
    require(dict(entries(updated)) == before, "unexpected fixture change")
    return updated


def run_case(cmd, log, original, name, display=False, menu=False):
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
    if menu:
        check_usb_modules(original, text)
        return classify_menu(text)
    service.check_modules(original, text)
    return classify(text, name, display)


def classify(text, name, display=False, *, before_keys=False):
    require("started service 'recovery' has pid" in text and service.MISC not in text
            and "Kernel panic" not in text, "guest startup failed")
    events = [line.split("VXBCB ", 1)[1].strip() for line in text.splitlines() if "VXBCB " in line]
    if not before_keys:
        require(events and events.pop() == "done", "observation incomplete")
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
    require(events and events[0] == expected_state
            and set(events[1:]) == expected_markers, "unexpected BCB or Recovery log markers")
    if display:
        require(name == "once" and events.count("state=0") == 1
                and events.index("marker=boot_once") < events.index("state=0")
                and events.index("marker=enabled") < events.index("state=0"),
                "unconfirmed BCB transition")
        return dict(recovery_process=True, boot_once_logged=True, display_enabled=True,
                    virtual_format="BGRX_8888", message_cleared=True, menu_verified=False)
    return dict(recovery_process=True, boot_once_logged=bool(MODES[name]),
                sampled_message_unchanged=True, drm_missing=True, menu_verified=False)


def classify_menu(text):
    # Validate the normal display startup independently of the subsequent key presses.
    start, sep, rest = text.partition("VXMENU key=25")
    require(sep and "VXBCB done" not in start, "missing first menu action")
    report = classify(start, "once", True, before_keys=True)
    events = re.findall(r"VX(?:MENU|BCB) [^\r\n]+", text)
    require(events[0] == "VXMENU input" and events.count("VXMENU input") == 1
            and events[events.index(sep):] == [
                sep, "VXMENU key=45", "VXBCB state=3", "VXMENU key=80",
                "VXMENU interface", "VXMENU sideload_banner", "VXMENU cancel",
                "VXBCB state=0", "VXBCB done"], "unexpected sideload transition")
    require("Kernel panic" not in rest and "reboot: " not in rest and
            "recovery: --reason=update_in_progress" in rest, "unexpected recovery state")
    sequence = ("usb 1-1: USB disconnect, device number 2",
                "init: processing action (sys.usb.config=sideload",
                "usb 1-1: new high-speed USB device number 3 using dummy_hcd",
                "VXMENU sideload_banner", "VXMENU cancel",
                "usb 1-1: USB disconnect, device number 3", "recovery: Clearing BCB",
                "usb 1-1: new high-speed USB device number 4 using dummy_hcd",
                "USB_STATE=CONFIGURED", "VXBCB done")
    for marker in sequence:
        _, found, rest = rest.partition(marker)
        require(found, "incomplete virtual USB cycle: " + marker)
    report.update(menu_verified=True, update_in_progress_written=True,
                  usb_sideload_handshake=True, cancel_cleared_message=True,
                  usb_reconfigured=True, package_sent=False)
    return report


def check_usb_modules(original, text):
    names = set(dict(entries(original))[service.MODULES].decode().split())
    expected = names - USB_OMITTED - {"gunyah_qcom.ko", "llcc_perfmon.ko"}
    loaded = re.findall(r"init: Loaded kernel module /lib/modules/([\w.-]+\.ko)", text)
    require(len(loaded) == text.count("init: Loaded kernel module ") == 367
            and set(loaded) == expected, "unexpected virtual USB module set")
