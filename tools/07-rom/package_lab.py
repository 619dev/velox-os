# SPDX-License-Identifier: AGPL-3.0-only
"""Present a single read-only virtual package volume, no target partitions."""
from pathlib import Path
import re
import subprocess
import time
from device import require


MESSAGE = b"boot-recovery".ljust(64, b"\0") + b"recovery\n--update_package=/tmp/ota/rom.zip\n"
SETUP = b"""    wait /dev/block/ram15 5
    insmod /virtio_mmio.ko
    insmod /virtio_blk.ko
    wait /dev/block/vda 5
    mkdir /tmp/ota 0755 root root
    mount ext4 /dev/block/vda /tmp/ota ro nosuid nodev noexec
"""


MISC = b"/dev/block/ram15"


def virtual_context(image, files):
    # Have ueventd create the synthetic RAM disk as misc, using the original policy.
    old = b"/dev/block/platform/soc/7c4000.sdhci/by-name/misc"
    path = b"vendor_file_contexts"
    require(files[path].count(old) == 1 and image.count(old) == 1, "unknown misc label")
    new = MISC.ljust(len(old))
    files[path] = files[path].replace(old, new)
    return image.replace(old, new)


def modules():
    for name in ("virtio_mmio.ko", "virtio_blk.ko"):
        yield name.encode(), Path(name).read_bytes()


def media():
    # Read the bind mount directly. A second tmpfs copy would cost another 1.9 GB.
    root = Path("/input")
    archive = root / "rom.zip"
    require(list(root.iterdir()) == [archive] and archive.is_file() and not archive.is_symlink(),
            "unexpected package media")
    subprocess.run(["mkfs.ext4", "-q", "-F", "-O", "^has_journal", "-d", root,
                    "media/ota.img", "2100M"], check=True, stdout=subprocess.DEVNULL)


EXPECTED = ("boot_b", "local_fuse", "engine", "certs", "full", "metadata_missing",
            "fallback", "source_b_missing", "target_a", "stopped")


def classify(text, stock=False):
    events = tuple(re.findall(r"VXPKG (\w+)", text))
    # Both builds reach the same preparation failure, including stock whose
    # certificate does not match. Progress here cannot prove signature acceptance.
    require(events == EXPECTED and "Kernel panic" not in text,
            f"unexpected package events: {events}")
    return dict(events=events, recovery="stock" if stock else "dedicated",
                source="b", target="a", snapshot_prepared=False,
                overwrite_fallback_attempted=True, super_present=False,
                whole_zip_verification_observed=False, payload_fully_verified=False,
                installed=False, safe_to_install=False)


def run(cmd, log, original, stock, usb=False, storage=False, *, compact=False):
    from target import recovery_service as service
    if storage and usb:
        # Keep the four-CPU DT and serialize their emulation for dummy_hcd.
        cmd[cmd.index("-accel")+1]="tcg,thread=single"
    drive = "file=media/guest.img" if storage else "readonly=on,file=media/ota.img"
    cmd += ["-drive", "if=none,id=ota,format=raw,"+drive,
            "-device", "virtio-blk-device,drive=ota"]
    terminal = ("VXUSB error", "VXPKG target_b", "VXPKG bad_signature",
                "VXPKG bad_zip", "VXBCB done", "Kernel panic")
    with subprocess.Popen(cmd) as guest:
        try:
            deadline = time.monotonic()+(7200 if storage else 900)
            grace=None
            while guest.poll() is None and time.monotonic() < deadline:
                if log.exists():
                    text = log.read_text(errors="replace")
                    if storage:
                        if any(m in text for m in ("VXSTORE failed","VXUSB rejected","VXSTORE finished failure")):
                            break
                        engine="VXSTORE finished success" in text
                        if compact:
                            engine=("VXSTORE status_zero" in text and
                                    "VXBCB state=0" in text.partition("VXBCB state=3")[2])
                        reply="VXUSB done" in text
                        if engine and (reply or not usb):
                            break
                        if engine or reply:
                            # Recovery can report success before minadbd closes sideload.
                            if grace is None:
                                grace=time.monotonic()+210
                            if time.monotonic()>=grace:
                                break
                    if "VXPKG stopped" in text and (not usb or "VXUSB rejected" in text or "VXUSB done" in text):
                        break
                    if storage and "VXPKG fallback" in text:
                        break
                    if any(m in text for m in terminal):
                        break
                time.sleep(1)
        finally:
            if guest.poll() is None:
                guest.terminate()
                guest.wait(timeout=10)
    text = log.read_text(errors="replace")
    if usb:
        import bcb_lab
        bcb_lab.check_usb_modules(original, text)
    else:
        service.check_modules(original, text)
    if compact:
        import compact_recovery
        return compact_recovery.report(text)
    if storage:
        import storage_lab
        return storage_lab.report(text)
    if usb:
        return classify_usb(text, Path("/input/rom.zip").stat().st_size, stock)
    return classify(text, stock)


def preflight(original):
    """The negative control must really lack a matching certificate."""
    from recovery_witness import expected_bundle, OUT, NAME, recovery_certs
    from trust import verify_regions

    expected_bundle(original)
    stock, = recovery_certs(original)
    package = OUT / NAME
    local = (OUT / "keys/ota.crt").read_bytes()
    require(all(verify_regions(package, local).values()), "invalid engineering package")
    require(not any(verify_regions(package, stock).values()), "stock matched engineering package")


def classify_usb(text, size, stock=False):
    require(65536 < size < 1 << 32, "invalid sideload size")
    events = re.findall(r"VX(?:PKG|USB|BCB|MENU) [^\r\n]+", text)
    require("Kernel panic" not in text and "reboot: Restarting" not in text and
            "VXUSB error" not in text, f"interrupted guest: {events[-15:]}")
    ordered = ("VXMENU input", "VXBCB state=1", "VXBCB marker=enabled",
               "VXBCB state=0", "VXMENU key=25", "VXMENU key=45", "VXBCB state=3",
               "VXMENU key=80", "init: processing action (sys.usb.config=sideload",
               "usb 1-1: new high-speed USB device number 3 using dummy_hcd",
               "VXMENU interface", "VXMENU sideload_banner", f"VXUSB open size={size}",
               "VXUSB ack requests=1 unique=1", "VXPKG engine")
    rest = text
    for event in ordered:
        _, sep, rest = rest.partition(event)
        require(sep and text.count(event) == 1, f"missing or repeated step: {event}, {events[-15:]}")
    require("VXMENU cancel" not in text and "VXBCB state=2" not in text,
            "unexpected menu or boot message")
    events = tuple(re.findall(r"VXPKG (\w+)", text))
    require(events == EXPECTED[:1]+EXPECTED[2:], f"unexpected USB package events: {events}")
    total = (size+65535)//65536
    previous = unique = first = last = 0
    frames = re.findall(r"VXUSB ([^\r\n]+)", text)
    result = re.fullmatch(r"(rejected|done) requests=(\d+) unique=(\d+)", frames.pop())
    require(result, f"missing sideload reply: {frames[-5:]}")
    for event in frames:
        if event == f"open size={size}":
            continue
        match = re.fullmatch(r"ack requests=(\d+) unique=(\d+) first=([01]) last=([01])", event)
        require(match, "unexpected USB report")
        num, distinct, head, tail = map(int, match.groups())
        require(previous < num <= 131072 and unique <= distinct <= min(total, num)
                and distinct-unique <= num-previous and first <= head and last <= tail
                and head+tail <= distinct, "inconsistent USB counters")
        previous, unique, first, last = num, distinct, head, tail
    requests, confirmed = map(int, result.groups()[1:])
    require(first and last and previous <= requests <= 131072 and
            unique <= confirmed <= total and confirmed-unique <= requests-previous,
            "inconsistent final block counts")
    return dict(virtual_usb=True, recovery="stock" if stock else "dedicated",
                package_bytes=size, blocks=total,
                acknowledged_unique=confirmed, requests=requests, first_and_last_acknowledged=True,
                sideload_reply="FAILFAIL" if result[1]=="rejected" else "DONEDONE",
                events=events, source="b", target="a", overwrite_fallback_attempted=True,
                snapshot_prepared=False, payload_fully_verified=False,
                whole_zip_verification_observed=False, installed=False, safe_to_install=False)
