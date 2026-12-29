"""Verify crDroid after a Bootloader reboot, separately from a normal cold boot."""
import hashlib
import json

from device import adb, capture, check, require, usb_shell
from rehearse import record


def verify(run=adb):
    listing = run("devices", "-l")

    def pinned(*args):
        return listing if args == ("devices", "-l") else run(*args)

    shell = usb_shell(pinned)
    expected = {"ro.bootmode": "reboot", "ro.boot.mode": "reboot",
                "ro.boot.bootreason": "bootloader", "sys.boot_completed": "1"}

    def status():
        return {key: shell("getprop", key) for key in expected}

    require(status() == expected, "unexpected bootloader return state")
    inventory = capture(pinned)
    props = check(inventory)
    require(props["ro.boot.slot_suffix"] == "_b" and
            props["ro.build.fingerprint"] == record("receipt")["build"], "unexpected build or slot")
    digest = hashlib.sha256(json.dumps(inventory, sort_keys=True).encode()).hexdigest()
    require(digest == record("roundtrip")["android_inventory_sha256"], "inventory changed")
    require(status() == expected, "return state changed")
    return dict(properties=expected, slot="b", kernel=inventory["kernel"], android_inventory_sha256=digest,
                independent_recovery_verified=False, native_boot_verified=False)


if __name__ == "__main__":
    print(json.dumps(verify(), sort_keys=True, indent=2))
