# SPDX-License-Identifier: AGPL-3.0-only
"""Witness one owner-operated cold entry, query Bootloader and return to crDroid."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import time

import boot_backup
from cold_entry import wait_entry
from cold_return import endpoint
from device import adb, require
from entry import KEYS
from fastboot_rejoin import identify, query
from gpt_backup import load
from init_rescue import sdk, source
from init_rescue_check import ProfileError, after_return, preflight
from init_restore import QUERIES
from rehearse import record
from slot_return import baseline
from usb_rejoin import transport
from usb_watch import registry


def prepare(backup, gpt):
    old = load(gpt)
    baseline(old)
    images = boot_backup.read_manifest(backup)["images"]
    require(boot_backup.rehearse(backup) == record("boot-backup") and
            source(backup)[1] == images["init_boot"] and
            boot_backup.read_manifest(backup)["images"] == images, "backup mismatch")
    return old, images


def visit(before, command=sdk, scan=registry, clock=time.monotonic, pause=time.sleep, *, witness=None):
    """Bind the first getvar through the single reboot to one USB instance."""
    require(re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", before.serial), "unexpected Android selector")
    pin = None

    def readonly(*args):
        nonlocal pin
        if args != ("devices",):
            require(len(args) == 4 and args[:3] == ("-s", before.serial, "getvar")
                    and args[3] in KEYS+QUERIES, "unexpected device or request")
            current = identify(command, scan)
            require(current[:2] == (before.serial, before.port) and current[2] != before.instance
                    and (pin is None or current == pin), "changed Fastboot connection")
            pin = current
        return command(*args)

    arrival = wait_entry(before.port, before.instance, readonly, scan, clock, pause)
    require(pin is not None, "missing pinned entry")
    try:
        profile = preflight(pin, readonly, scan)
    except ProfileError:
        # Optional SDK variables can fail. Never strand a recognized phone for that alone.
        # A new full set of required checks still has to succeed before returning.
        profile = None
    if witness is not None:
        # The worker never controls reboot. Even a failed local check must
        # be followed by fresh USB and slot checks before returning.
        try:
            witnessed = witness(pin[2]) is True
        except (OSError, ValueError, subprocess.SubprocessError):
            witnessed = False
    query(readonly, scan, pin)
    require(identify(command, scan) == pin, "lost Bootloader connection")
    result = command("-s", before.serial, "reboot")
    text = result.stdout+"\n"+result.stderr
    require(result.returncode == 0 and len(re.findall(r"\bOKAY\b", text)) == 1
            and "FAILED" not in text, "return not acknowledged")
    evidence = {} if witness is None else dict(restarted_worker_matches=witnessed)
    return dict(**evidence, entry=arrival, usb_queries=profile, same_selector_across_modes=True,
                reboot_accepted=True, phone_written=False, physical_restore_verified=False)


def wait_android(before, read=adb, clock=time.monotonic, pause=time.sleep):
    deadline = clock()+300
    while clock() < deadline:
        try:
            state = transport(read, before.serial)
            if state and state[1] != before.token and state[2]("getprop", "sys.boot_completed") == "1":
                return
        except (subprocess.TimeoutExpired, ValueError):
            # ADB may transiently report offline or lose its transport. No mutation or retargeting.
            pass
        pause(2)
    raise ValueError("original Android did not return")


def drill(backup, gpt, notify):
    old, images = prepare(backup, gpt)
    version = sdk("--version")
    require(version.returncode == 0 and version.stdout.splitlines()[:1] ==
            [record("fastboot-loopback")["client"]], "different Fastboot SDK")
    before = endpoint()
    notify("ready")
    result = visit(before)
    notify("return accepted")
    wait_android(before)
    result["android"] = after_return(before, old, images)
    require(prepare(backup, gpt) == (old, images), "backups changed during visit")
    result["profile_verified"] = result["usb_queries"] is not None
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("backup", type=Path)
    parser.add_argument("gpt", type=Path)
    parser.add_argument("--cold-entry-and-return", action="store_true", required=True)
    args = parser.parse_args()
    try:
        report = drill(args.backup.resolve(), args.gpt.resolve(), lambda s: print(s, flush=True))
    except (ValueError, OSError, KeyError, subprocess.SubprocessError):
        parser.exit(1, "Visit incomplete. Check phone state before any further action.\n")
    print(json.dumps(report, indent=2))
