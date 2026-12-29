"""Observe Android disconnect and Bootloader arrival. No mode-changing commands."""
import hashlib
import argparse
import json
import time

from device import adb, capture, check, require
from entry import run
from fastboot_rejoin import identify, query
from rehearse import record
from usb_rejoin import transport
from usb_watch import at_port, interface, registry


def baseline(read, scan):
    listing = read("devices", "-l")

    def pinned(*args):
        return listing if args == ("devices", "-l") else read(*args)

    serial, _, shell = transport(pinned)
    nodes = scan()
    matches = [n for n in nodes if n.get("USB Serial Number") == serial]
    require(len(matches) == 1, "no unique phone")
    port = matches[0].get("locationID")
    require(type(port) is int and port > 0, "invalid port")
    first = at_port(nodes, port)
    require(interface(first) == "adb_interface", "not Android")
    require(shell("getprop", "sys.boot_completed") == "1", "incomplete boot")
    inventory = capture(pinned)
    props = check(inventory)
    digest = hashlib.sha256(json.dumps(inventory, sort_keys=True).encode()).hexdigest()
    require(digest == record("roundtrip")["android_inventory_sha256"] and
            props["ro.boot.slot_suffix"] == "_b", "inventory changed")
    final = at_port(scan(), port)
    require(interface(final) == "adb_interface" and final.get("USB Serial Number") == serial and
            final["IORegistryEntryID"] == first["IORegistryEntryID"], "USB changed")
    return port, first["IORegistryEntryID"]


def android_return(read=adb, scan=registry, *, volume_down=False):
    """Check an already running Android after an unsuccessful manual entry."""
    listing = read("devices", "-l")

    def pinned(*args):
        return listing if args == ("devices", "-l") else read(*args)

    port, instance = baseline(pinned, scan)
    _, _, shell = transport(pinned)
    props = {key: shell("getprop", key) for key in
             ("ro.bootmode", "ro.boot.mode", "ro.boot.bootreason", "sys.boot_completed")}
    # The two observed cold starts share a reason but differ in both modes.
    mode = "reboot" if volume_down else "normal"
    require(props == {"ro.bootmode": mode, "ro.boot.mode": mode,
                      "ro.boot.bootreason": "shutdown,userrequested", "sys.boot_completed": "1"},
            "different Android return")
    node = at_port(scan(), port)
    require(interface(node) == "adb_interface" and node["IORegistryEntryID"] == instance,
            "USB changed during return check")
    return dict(properties=props, slot="b", inventory_matches=True,
                android_inventory_sha256=record("roundtrip")["android_inventory_sha256"],
                independent_recovery_verified=False, native_boot_verified=False)


def wait_entry(port, initial, command=run, scan=registry, clock=time.monotonic, pause=time.sleep):
    start = clock()
    missing = stable = 0
    candidate = None
    while clock()-start < 300:
        node = at_port(scan(), port)
        state = interface(node)
        require(state not in ("emergency_candidate", "ambiguous"), "unexpected USB mode")
        if node is None:
            missing += 1
            stable = 0
        elif missing < 2:
            require(state == "adb_interface" and node["IORegistryEntryID"] == initial,
                    "no observed disconnection")
            missing = 0
        else:
            require(state != "adb_interface", "returned to ADB instead of Fastboot")
            instance = node["IORegistryEntryID"]
            require(instance != initial, "same USB instance")
            if state == "fastboot_interface":
                stable = stable+1 if instance == candidate else 1
                candidate = instance
                if stable >= 4:
                    identity = identify(command, scan)
                    require(identity[1:] == (port, instance), "different Fastboot connection")
                    query(command, scan, identity)
                    # A brief enumeration is insufficient. Require the same USB
                    # instance throughout a second observation window.
                    started = clock()
                    while clock()-started < 5:
                        pause(0.25)
                        current = at_port(scan(), port)
                        require(interface(current) == "fastboot_interface" and
                                current["IORegistryEntryID"] == instance and
                                current.get("USB Serial Number") == identity[0],
                                "Fastboot did not stay connected")
                    query(command, scan, identity)
                    return dict(minimum_dwell_seconds=5, query_rounds=2,
                                absent_samples=missing, same_port=True, new_usb_instance=True,
                                bootloader_queries_match=True, slot="b", fastboot_exchange_verified=True,
                                power_off_observed_by_host=False, independent_recovery_verified=False,
                                native_boot_verified=False)
            else:
                stable = 0
        pause(0.25)
    raise ValueError("no verified Bootloader arrival")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument("--volume-down-return", action="store_true", help="check the volume-down return only")
    checks.add_argument("--android-return", action="store_true", help="check the recorded Android return only")
    args = parser.parse_args()
    try:
        if args.android_return or args.volume_down_return:
            result = android_return(volume_down=args.volume_down_return)
        else:
            original = baseline(adb, registry)
            print("Ready to observe disconnect", flush=True)
            result = wait_entry(*original)
    except ValueError as exc:
        raise SystemExit("Check stopped: " + str(exc)) from None
    print(json.dumps(result, indent=2, sort_keys=True))
