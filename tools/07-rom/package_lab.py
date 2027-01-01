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
    root = Path("input")
    root.mkdir()
    # Only the signed engineering archive goes into the temporary filesystem.
    subprocess.run(["cp", "/rom.zip", root / "rom.zip"], check=True)
    subprocess.run(["mkfs.ext4", "-q", "-F", "-O", "^has_journal", "-d", root,
                    "media/ota.img", "2100M"], check=True, stdout=subprocess.DEVNULL)
    (root / "rom.zip").unlink()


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


def run(cmd, log, original, stock):
    from target import recovery_service as service
    cmd += ["-drive", "if=none,id=ota,format=raw,readonly=on,file=media/ota.img",
            "-device", "virtio-blk-device,drive=ota"]
    terminal = ("VXPKG stopped", "VXPKG target_b", "VXPKG bad_signature",
                "VXPKG bad_zip", "VXBCB done", "Kernel panic")
    with subprocess.Popen(cmd) as guest:
        try:
            deadline = time.monotonic()+900
            while guest.poll() is None and time.monotonic() < deadline:
                if log.exists():
                    text = log.read_text(errors="replace")
                    if any(m in text for m in terminal):
                        break
                time.sleep(1)
        finally:
            if guest.poll() is None:
                guest.terminate()
                guest.wait(timeout=10)
    text = log.read_text(errors="replace")
    service.check_modules(original, text)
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
