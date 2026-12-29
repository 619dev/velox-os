"""Bind once to the authorized PJD110, then only sample the macOS USB registry."""
import argparse
import json
import plistlib
import subprocess
import sys
import time

from device import adb, require, usb_shell
from rehearse import record


def registry():
    result = subprocess.run(["/usr/sbin/ioreg", "-a", "-r", "-c", "IOUSBHostDevice", "-l"],
                            capture_output=True, timeout=4)
    require(result.returncode == 0, "USB registry unavailable")
    # ioreg may emit an empty stream when there are no matching objects.
    nodes = plistlib.loads(result.stdout) if result.stdout.strip() else []
    require(type(nodes) is list and all(type(n) is dict for n in nodes), "invalid registry")
    return nodes


def interface(node):
    if node is None:
        return "absent"
    name = str(node.get("USB Product Name", "")).upper()
    if "QUSB_BULK" in name or (node.get("idVendor"), node.get("idProduct")) == (0x05c6, 0x9008):
        return "emergency_candidate"
    codes = {(c.get("bInterfaceClass"), c.get("bInterfaceSubClass"), c.get("bInterfaceProtocol"))
             for c in node.get("IORegistryEntryChildren", [])}
    adb_seen, fast_seen = (255, 66, 1) in codes, (255, 66, 3) in codes
    if adb_seen and fast_seen:
        return "ambiguous"
    if adb_seen:
        return "adb_interface"
    return "fastboot_interface" if fast_seen else "other"


def at_port(nodes, port):
    matches = [n for n in nodes if n.get("locationID") == port]
    require(len(matches) <= 1, "ambiguous USB port")
    if not matches:
        return None
    require(type(matches[0].get("IORegistryEntryID")) is int, "missing USB instance")
    return matches[0]


def verify_android(shell):
    for key, value in (("ro.product.model", "PJD110"), ("ro.build.fingerprint", record("receipt")["build"]),
                       ("ro.boot.slot_suffix", "_b"), ("ro.bootmode", "normal"), ("sys.boot_completed", "1")):
        require(shell("getprop", key) == value, "unexpected " + key)


def observe(seconds, run=adb, scan=registry, clock=time.monotonic, pause=time.sleep):
    require(type(seconds) is int and 1 <= seconds <= 300, "duration must be 1 to 300 seconds")
    listing = run("devices", "-l")
    shell = usb_shell(lambda *args: listing if args == ("devices", "-l") else run(*args))
    serial = next(row.split()[0] for row in listing.splitlines() if "usb:" in row)
    matches = [n for n in scan() if n.get("USB Serial Number") == serial]
    require(len(matches) == 1, "cannot match authorized phone to USB registry")
    port = matches[0].get("locationID")
    require(type(port) is int and port > 0, "missing USB port")
    initial = at_port(matches, port)
    require(interface(initial) == "adb_interface", "missing initial ADB interface")
    verify_android(shell)

    start = clock()
    previous = (interface(initial), initial["IORegistryEntryID"])
    events = []
    samples = 0
    while True:
        node = at_port(scan(), port)
        samples += 1
        state = interface(node)
        current = (state, node["IORegistryEntryID"] if node else None)
        elapsed = clock() - start
        if current != previous:
            events.append(dict(elapsed_ms=int(elapsed*1000), interface=state,
                               instance_changed=current[1] != previous[1]))
            previous = current
        if state in ("emergency_candidate", "ambiguous") or elapsed >= seconds:
            break
        pause(min(0.25, seconds-elapsed))
    return dict(initial_model="PJD110", initial_slot="b", initial_interface="adb_interface",
                events=events, last_interface=state, samples=samples, elapsed_ms=int(elapsed*1000),
                fastboot_exchange_verified=False, independent_recovery_verified=False,
                native_boot_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=10)
    try:
        print(json.dumps(observe(parser.parse_args().seconds), sort_keys=True, indent=2))
    except (ValueError, OSError, subprocess.TimeoutExpired, plistlib.InvalidFileException):
        sys.exit("Unable to verify initial phone or sample USB registry")
