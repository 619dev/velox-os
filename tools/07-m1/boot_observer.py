# SPDX-License-Identifier: AGPL-3.0-only
"""Observe a boot request, including USB arrival before client exit. Never issue boot, restart or partition commands."""
import subprocess
import time

from acm import mac
from acm.live import label
from cold_return import endpoint
from device import adb, require
from entry import run
from fastboot_rejoin import query
from usb_rejoin import transport
from usb_watch import at_port, interface, registry


def returned(before, instance, read, scan):
    current = transport(read, before.serial)
    if not current:
        return False
    _, token, shell = current
    require(token != before.token, "old Android transport")
    if shell("getprop", "sys.boot_completed") != "1":
        return False
    require(shell("getprop", "ro.bootmode") in ("normal", "reboot"), "unexpected Android mode")
    # endpoint checks the recorded inventory, build and slot across two USB scans.
    after = endpoint(read, scan)
    require((after.serial, after.port, after.instance, after.token) ==
            (before.serial, before.port, instance, token), "different Android endpoint")
    return True


def observe(before, loader, token, *, read=adb, command=run, scan=registry,
            clock=time.monotonic, pause=time.sleep, seconds=120, client_done=lambda: True):
    """Use the pre-boot Android endpoint and Bootloader identity, never a saved serial."""
    label(token)
    serial, port, initial = loader
    require(type(port) is int and port > 0 and port == before.port and type(initial) is int
            and initial > 0 and initial != before.instance and type(seconds) is int
            and 1 <= seconds <= 300, "invalid start state")
    end = clock() + seconds
    receipt = "not_seen"

    def report(outcome):
        return dict(outcome=outcome, receipt=receipt, android_return_verified=outcome == "crdroid",
                    fastboot_exchange_verified=outcome == "bootloader", native_boot_verified=False)

    while True:
        node = at_port(scan(), port)
        last = interface(node)
        if last in ("emergency_candidate", "ambiguous"):
            return report(last)
        if node and mac.candidate(node) and last != "other":
            return report("ambiguous")
        instance = node["IORegistryEntryID"] if node else None
        if last == "fastboot_interface":
            require(node.get("USB Serial Number") == serial, "different Bootloader")
            # Do not race a departing loader with queries on its old interface.
            if (instance != initial or clock() >= end) and client_done() is True:
                try:
                    query(command, scan, (serial, port, instance))
                except (ValueError, OSError, subprocess.TimeoutExpired):
                    return report("fastboot_unverified")
                return report("bootloader")
        elif last == "adb_interface":
            require(node.get("USB Serial Number") == before.serial and instance not in (before.instance, initial),
                    "unexpected Android device")
            try:
                if returned(before, instance, read, scan):
                    return report("crdroid")
            except (ValueError, OSError, subprocess.TimeoutExpired):
                return report("android_unverified")
        elif node and mac.candidate(node):
            last = "acm_candidate"
            require(instance not in (before.instance, initial), "stale USB instance")
            if receipt == "not_seen":
                try:
                    target = mac.find([node], port, token)
                except ValueError:
                    return report("ambiguous")
                if target:
                    try:
                        result = mac.receive(target, token, scan)
                        require(result == dict(run_matched=True, challenge_matched=True,
                                               ack_confirmed=True, close_sent=True,
                                               close_accepted=True, release_sent=True), "partial receipt")
                        receipt = "close_accepted"
                    except (ValueError, EOFError, OSError, subprocess.TimeoutExpired):
                        # A rejected exchange must not obscure a subsequent Android return.
                        receipt = "failed"
        if clock() >= end:
            return report("timeout_" + last)
        pause(min(0.1, max(0, end-clock())))


def monitor(before, loader, token, client, **options):
    """Observe immediately after client launch. Never wait for its final USB reply first."""
    def finished():
        return client.poll() is not None

    state = observe(before, loader, token, client_done=finished, **options)
    code = client.poll()
    # Firmware can release USB before the SDK receives its final response.
    # Keep that status independent of the device receipt and Android return.
    status = "pending" if code is None else "accepted" if code == 0 else "error"
    return dict(state, sdk_status=status)
