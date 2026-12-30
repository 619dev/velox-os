"""Read-only Android endpoints of a witnessed cold Fastboot visit."""
from dataclasses import dataclass

from cold_entry import baseline
from device import adb, require
from rehearse import record
from usb_rejoin import transport
from usb_watch import at_port, interface, registry


@dataclass(frozen=True, repr=False)
class Endpoint:
    serial: str
    port: int
    instance: int
    token: str


def endpoint(read=adb, scan=registry):
    listing = read("devices", "-l")

    def pinned(*args):
        return listing if args == ("devices", "-l") else read(*args)

    serial, token, _ = transport(pinned)
    port, instance = baseline(pinned, scan)
    return Endpoint(serial, port, instance, token)


def verify_return(before, read=adb, scan=registry):
    after = endpoint(read, scan)
    require(before.serial == after.serial and before.port == after.port,
            "different Android device or port")
    require(before.instance != after.instance and before.token != after.token,
            "missing new Android connection")
    current = transport(read, before.serial)
    require(current and current[1] == after.token, "Android transport changed")
    shell = current[2]
    props = {name: shell("getprop", name) for name in
             ("ro.bootmode", "ro.boot.mode", "ro.boot.bootreason", "sys.boot_completed")}
    require(props == record("cold-fastboot")["android_return"]["properties"],
            "unexpected cold return properties")
    build = shell("getprop", "ro.build.fingerprint")
    require(build == record("receipt")["build"], "build changed")
    node = at_port(scan(), before.port)
    require(interface(node) == "adb_interface" and node["IORegistryEntryID"] == after.instance
            and node.get("USB Serial Number") == before.serial, "USB changed during verification")
    return dict(properties=props, slot="b", same_android_serial=True, same_port=True,
                new_android_transport=True, new_android_instance=True,
                android_inventory_sha256=record("roundtrip")["android_inventory_sha256"],
                build=build)


def witnessed_visit(fastboot, android, *, owner_power_off, owner_menu, owner_data,
                    backup_available, reboot_accepted):
    """Check one independent entry drill. No claim about restoring damaged media."""
    for value in (owner_power_off, owner_menu, owner_data, backup_available, reboot_accepted):
        require(value is True, "incomplete evidence for this visit")
    expected = record("cold-fastboot")["fastboot"].copy()
    missing = fastboot.get("absent_samples")
    require(type(missing) is int and missing >= 2, "missing USB disconnect")
    expected["absent_samples"] = missing
    require(fastboot == expected and all(type(fastboot[k]) is type(v) for k, v in expected.items()),
            "different Fastboot evidence")
    expected_return = dict(properties=record("cold-fastboot")["android_return"]["properties"],
                           slot="b", same_android_serial=True, same_port=True,
                           new_android_transport=True, new_android_instance=True,
                           android_inventory_sha256=record("roundtrip")["android_inventory_sha256"],
                           build=record("receipt")["build"])
    require(android == expected_return, "unexpected Android return")
    for name in ("same_android_serial", "same_port", "new_android_transport", "new_android_instance"):
        require(android[name] is True, "incomplete Android identity")
    return dict(fastboot=fastboot, android_return=android, host_reboot_accepted=True,
                owner=dict(power_off=True, bootloader_menu=True, data_spot_check=True,
                           backup_available=True),
                temporary_boot_attempted=False, native_boot_verified=False,
                backup_restore_verified=False)


def verify_receipt(receipt):
    """Recheck recorded evidence without querying USB or inferring missing fields."""
    owner = receipt["owner"]
    checked = witnessed_visit(receipt["fastboot"], receipt["android_return"],
                              owner_power_off=owner["power_off"], owner_menu=owner["bootloader_menu"],
                              owner_data=owner["data_spot_check"], backup_available=owner["backup_available"],
                              reboot_accepted=receipt["host_reboot_accepted"])
    require(receipt == checked and all(receipt[k] is False for k in
            ("temporary_boot_attempted", "native_boot_verified", "backup_restore_verified")),
            "invalid visit claims")
    return checked


if __name__ == "__main__":
    import argparse
    import json
    from pathlib import Path

    parser = argparse.ArgumentParser(description="Verify one cold entry receipt offline")
    parser.add_argument("receipt", type=Path)
    args = parser.parse_args()
    try:
        verify_receipt(json.loads(args.receipt.read_text()))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        parser.error(str(exc))
    print("One witnessed cold Fastboot visit checked")
