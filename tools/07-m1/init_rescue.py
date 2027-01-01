# SPDX-License-Identifier: AGPL-3.0-only
"""Check the isolated B rescue source. Optional USB access is getvar only."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from boot_backup import private_file, read_manifest
from device import require
from entry import KEYS
from fastboot_rejoin import identify
from init_envelope import envelope
from init_rescue_check import preflight
from init_restore import CLIENT, PART, PROFILES, QUERIES, SIZE, replay
from layout import parse
from modified_init import decode, entries
from rehearse import record
from usb_watch import registry


def source(folder):
    # The manifest still identifies the original six-file backup. Do not
    # open the other five images, OTA, GPT, or any experimental build.
    entry = read_manifest(folder)["images"][PART]
    path = folder/"init_boot.img"
    require(private_file(path) == SIZE == entry["size"], "wrong rescue size")
    raw = path.read_bytes()
    require(len(raw) == SIZE and hashlib.sha256(raw).hexdigest() == entry["sha256"]
            and entry == read_manifest(folder)["images"][PART], "different rescue image")
    profile = record("modified-init")
    header = parse("init_boot", raw[:4096], SIZE)
    require(header == profile["header"] and len(envelope(raw)) == 832, "different rescue layout")
    fmt, archive = decode(raw[4096:4096+header["ramdisk_bytes"]])
    files = entries(archive)
    mode, size, _ = files.get(b"init", (0, 0, None))
    require(fmt == profile["compression"] and stat.S_ISREG(mode) and mode & 0o111
            and size == profile["init_bytes"] and b"velox-init" not in files, "unexpected rescue entry")
    return raw, entry


def sdk(*args):
    return subprocess.run([CLIENT, *args], env={"PATH": "/usr/bin:/bin"}, stdin=subprocess.DEVNULL,
                          timeout=8, capture_output=True, text=True)


def inspect(command=sdk, scan=registry, *, expected=None):
    identity = identify(command, scan)
    require(expected is None or identity == expected, "unexpected Bootloader connection")
    serial = identity[0]
    require(re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", serial), "unexpected USB selector")

    def readonly(*args):
        if args != ("devices",):
            require(len(args) == 4 and args[:3] == ("-s", serial, "getvar")
                    and args[3] in KEYS+QUERIES, "unexpected USB request")
            require(identify(command, scan) == identity, "changed Bootloader connection")
        return command(*args)

    result = preflight(identity, readonly, scan)
    require(identify(command, scan) == identity, "lost Bootloader connection")
    return result


def check(folder, *, usb=False):
    raw, entry = source(folder)
    version = sdk("--version")
    require(version.returncode == 0 and version.stdout.splitlines()[:1] ==
            [record("fastboot-loopback")["client"]], "different Fastboot SDK")
    observed = inspect() if usb else None
    profiles = (tuple(observed["missing"]),) if usb else PROFILES
    # The SDK transfer can only reach the loopback peer in init_restore.
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        image = stage/"init_boot.img"
        image.touch(mode=0o600, exist_ok=False)
        require(image.write_bytes(raw) == SIZE and private_file(image) == SIZE, "short staged image")
        for missing in profiles:
            require(replay(stage, entry, missing) == [False, False, True], "incorrect modeled recovery")
        require(image.read_bytes() == raw, "staged copy changed")
    require(source(folder) == (raw, entry), "backup changed during test")
    return dict(target="init_boot_b", bytes=SIZE, modified_entry_checked=True,
                simulated_profiles=len(profiles), interrupted_rejected=len(profiles),
                false_successes_detected=len(profiles), complete_readbacks=len(profiles),
                usb_queries=observed, phone_contacted=usb, phone_written=False,
                physical_restore_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", type=Path)
    parser.add_argument("--bootloader-getvar", action="store_true",
                        help="query one already-connected Bootloader before local simulation")
    args = parser.parse_args()
    print(json.dumps(check(args.backup.absolute(), usb=args.bootloader_getvar), indent=2))
