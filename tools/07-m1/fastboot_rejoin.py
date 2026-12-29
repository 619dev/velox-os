"""Read-only cable test for a phone already in bootloader Fastboot on macOS."""
import json
import sys
import time

from device import require
from entry import capture, run
from rehearse import record
from usb_watch import at_port, interface, registry


def identify(command, scan):
    listing = command("devices")
    rows = [row.split() for row in listing.stdout.splitlines() if row.strip()]
    require(listing.returncode == 0 and len(rows) == 1 and rows[0][1:] == ["fastboot"],
            "expected one Fastboot phone")
    serial = rows[0][0]
    nodes = scan()
    matches = [n for n in nodes if n.get("USB Serial Number") == serial]
    require(len(matches) == 1, "cannot bind Fastboot serial")
    port = matches[0].get("locationID")
    require(type(port) is int and port > 0, "missing USB port")
    node = at_port(nodes, port)
    require(interface(node) == "fastboot_interface", "unexpected Fastboot interface")
    return serial, port, node["IORegistryEntryID"]


def query(command, scan, identity):
    def pinned(*args):
        if args != ("devices",):
            require(args[:3] == ("-s", identity[0], "getvar"), "wrong Fastboot target")
        return command(*args)

    require(identify(command, scan) == identity, "device changed before queries")
    result = capture(pinned)
    require(result == record("recovery-entry"), "different bootloader state")
    require(identify(command, scan) == identity, "device changed during queries")


def verify(command=run, scan=registry, clock=time.monotonic, pause=time.sleep, ready=lambda: None):
    first = identify(command, scan)
    query(command, scan, first)
    serial, port, old = first
    ready()
    start = clock()
    absent = stable = 0
    candidate = None
    while clock()-start < 180:
        node = at_port(scan(), port)
        state = interface(node)
        require(state in ("absent", "other", "fastboot_interface"), "unexpected USB mode")
        if node is None:
            absent += 1
            stable = 0
        else:
            require(node.get("USB Serial Number") in (None, serial), "different device")
            instance = node["IORegistryEntryID"]
            if absent < 2:
                require(instance == old, "missed disconnect")
                absent = 0
            elif state == "fastboot_interface" and node.get("USB Serial Number") == serial:
                require(instance != old, "same USB instance")
                stable = stable+1 if candidate == instance else 1
                candidate = instance
                if stable >= 3:
                    query(command, scan, (serial, port, instance))
                    return dict(absent_samples=absent, new_usb_instance=True, same_port_and_serial=True,
                                bootloader_queries_match=True, fastboot_exchange_verified=True,
                                slot="b", independent_recovery_verified=False, native_boot_verified=False,
                                temporary_boot_attempted=False)
            else:
                stable = 0
        pause(0.25)
    raise ValueError("Fastboot cable rejoin timed out")


if __name__ == "__main__":
    print(json.dumps(verify(ready=lambda: print("Ready for cable round trip", file=sys.stderr, flush=True)),
                     indent=2, sort_keys=True))
