"""Read-only cable round trip in normal Android. Never query a bootloader."""
import json
import re
import subprocess
import sys
import time

from device import adb, require, usb_shell
from usb_watch import at_port, interface, registry, verify_android


def transport(run, serial=None):
    listing = run("devices", "-l")
    rows = [line.split() for line in listing.splitlines() if "usb:" in line]
    if serial is not None and not rows:
        return None
    require(len(rows) == 1 and len(rows[0]) >= 2, "expected one USB phone")
    row = rows[0]
    if serial is not None:
        require(row[0] == serial, "different USB phone")
        if row[1] in ("offline", "unauthorized"):
            return None
    shell = usb_shell(lambda *args: listing if args == ("devices", "-l") else run(*args))
    token = next(v for v in row if re.fullmatch(r"transport_id:[0-9]+", v))
    return row[0], token, shell


def check_node(node, serial):
    state = interface(node)
    require(state in ("adb_interface", "other", "absent"), "unexpected USB mode")
    if node is not None:
        require(node.get("USB Serial Number") in (None, serial), "different USB identity")
    return state


def rejoin(run=adb, scan=registry, clock=time.monotonic, pause=time.sleep, ready=lambda: None):
    serial, first, shell = transport(run)
    nodes = scan()
    matches = [n for n in nodes if n.get("USB Serial Number") == serial]
    require(len(matches) == 1, "ambiguous initial device")
    port = matches[0].get("locationID")
    require(type(port) is int and port > 0, "invalid USB location")
    initial = at_port(nodes, port)
    require(check_node(initial, serial) == "adb_interface", "missing initial interface")
    verify_android(shell)
    bound = at_port(scan(), port)
    require(check_node(bound, serial) == "adb_interface" and bound.get("USB Serial Number") == serial
            and bound["IORegistryEntryID"] == initial["IORegistryEntryID"], "initial registry changed")
    ready()
    start = clock()
    missing = stable = 0
    candidate = None
    while clock() - start < 180:
        node = at_port(scan(), port)
        state = check_node(node, serial)
        if node is None:
            missing += 1
            stable = 0
        elif missing < 2:
            missing = 0
            require(node["IORegistryEntryID"] == initial["IORegistryEntryID"], "missed disconnect")
        elif state == "adb_interface" and node.get("USB Serial Number") == serial:
            instance = node["IORegistryEntryID"]
            require(instance != initial["IORegistryEntryID"], "same USB instance")
            stable = stable + 1 if candidate == instance else 1
            candidate = instance
            if stable >= 3:
                current = transport(run, serial)
                if current and current[1] != first:
                    verify_android(current[2])
                    final = at_port(scan(), port)
                    require(check_node(final, serial) == "adb_interface"
                            and final.get("USB Serial Number") == serial
                            and final["IORegistryEntryID"] == candidate, "USB changed during check")
                    return dict(model="PJD110", slot="b", normal_android_verified=True,
                                absent_samples=missing, same_port_and_serial=True,
                                new_usb_instance=True, new_adb_transport=True,
                                fastboot_exchange_verified=False, native_boot_verified=False,
                                independent_recovery_verified=False)
        else:
            stable = 0
        pause(0.25)
    raise ValueError("no verified cable round trip")


if __name__ == "__main__":
    try:
        report = rejoin(ready=lambda: print("Ready for cable round trip", file=sys.stderr, flush=True))
        print(json.dumps(report, indent=2, sort_keys=True))
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        sys.exit("USB round trip unverified: " + (str(exc) if type(exc) is ValueError else "read failed"))
