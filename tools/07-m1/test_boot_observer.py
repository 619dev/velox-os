# SPDX-License-Identifier: AGPL-3.0-only
import json
import os
import select
from pathlib import Path
from subprocess import CompletedProcess, PIPE, Popen, run
import tempfile
import termios
import time
import tty
import unittest
from unittest.mock import Mock, patch

from acm import mac
from boot_observer import monitor, observe
from cold_return import Endpoint
from entry import KEYS
from rehearse import record
import test_bootloader_return
from test_usb_watch import node

PORT = 678912
RUN = "a" * 32
BEFORE = Endpoint("device-id", PORT, 80, "transport_id:8")
LOADER = ("private-id", PORT, 90)
CHILDREN = "IORegistryEntryChildren"
CLOSE = dict(run_matched=True, challenge_matched=True, ack_confirmed=True, close_sent=True,
             close_accepted=True, release_sent=True)


def gadget():
    def channel(cls, sub, protocol):
        return dict(bInterfaceClass=cls, bInterfaceSubClass=sub, bInterfaceProtocol=protocol)
    control = channel(2, 2, 1)
    data = channel(10, 0, 0)
    data[CHILDREN] = [{CHILDREN: [dict(IORegistryEntryID=103, IOCalloutDevice="/dev/cu.usbmodemABC1",
                                     IODialinDevice="/dev/tty.usbmodemABC1")]}]
    return dict({"USB Serial Number": "VX" + RUN[:16]}, locationID=PORT, IORegistryEntryID=102, idVendor=0x1d6b, idProduct=0x0104,
                IORegistryEntryChildren=[control, data])


class MacReceipt(unittest.TestCase):
    def test_discovery(self):
        target = mac.find([gadget()], PORT, RUN)
        self.assertEqual(target, mac.Callout(PORT, 102, 103, "/dev/cu.usbmodemABC1"))
        self.assertNotIn("usbmodem", repr(target))
        incomplete = gadget()
        incomplete[CHILDREN].pop()
        self.assertIsNone(mac.find([incomplete], PORT, RUN))
        for change in (dict(idProduct=5), dict(locationID=PORT+1), {"USB Product Name": "QUSB_BULK"}):
            self.assertRaises(ValueError, mac.find, [{**gadget(), **change}], PORT, RUN)
        self.assertRaises(ValueError, mac.find, [gadget(), gadget()], PORT, RUN)
        for path in ("/dev/cu.other", "/dev/cu.usbmodem/../other", "/dev/cu.usbmodemB"):
            bad = gadget()
            bad[CHILDREN][1][CHILDREN][0][CHILDREN][0]["IOCalloutDevice"] = path
            self.assertRaises(ValueError, mac.find, [bad], PORT, RUN)
        bad = gadget()
        services = bad[CHILDREN][1][CHILDREN][0][CHILDREN]
        services.append(services[0])
        self.assertRaises(ValueError, mac.find, [bad], PORT, RUN)
        with patch("acm.mac.os.open") as opened:
            self.assertRaises(ValueError, mac.receive, target, RUN, lambda: [dict(gadget(), IORegistryEntryID=220)])
            opened.assert_not_called()

    def test_descriptor_pins_run_before_open(self):
        target = mac.find([gadget()], PORT, RUN)
        without = gadget()
        del without["USB Serial Number"]
        self.assertIsNone(mac.find([without], PORT, RUN))
        with patch("acm.mac.os.open") as opened:
            self.assertRaises(ValueError, mac.receive, target, "b"*32, lambda: [gadget()])
            opened.assert_not_called()

    def test_role_loss_while_waiting(self):
        source = r"""
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>
#include "live_receipt.h"

static bool connected(void *context) {
    int *samples = context;
    return ++*samples == 1;
}

int main(void) {
    int samples = 0;
    long long start = live_clock();
    bool result = live_session(0, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                               start + 2500, connected, &samples);
    long long elapsed = live_clock() - start;
    return result || samples != 2 || elapsed < 90 || elapsed > 1000;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "loss"
            root = Path(__file__).resolve().parents[2]
            run(["cc", "-Wall", "-Werror", "-I", str(root/"platform/oneplus12/ram"),
                 "-x", "c", "-", "-o", str(exe)], input=source.encode(), check=True)
            # Leave the writer open. Neither EOF nor a complete frame wakes poll.
            for prefix in (b"", b"VX1 OP"):
                with self.subTest(prefix=prefix), Popen([str(exe)], stdin=PIPE) as proc:
                    proc.stdin.write(prefix)
                    proc.stdin.flush()
                    self.assertEqual(proc.wait(timeout=3), 0)

    def test_native_session(self):
        source = r"""
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>
#include "live_receipt.h"
static bool connected(void *context) { return context == NULL; }
int main(void) {
    return !live_session(0, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", live_clock()+2500, connected, NULL);
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "session"
            root = Path(__file__).resolve().parents[2]
            run(["cc", "-Wall", "-Werror", "-I", str(root/"platform/oneplus12/ram"),
                 "-x", "c", "-", "-o", str(exe)], input=source.encode(), check=True)
            self.replay_terminal(exe)
            for fault in ("none", "old-run", "same-prefix", "changed-before-close", "changed-before-release"):
                master, slave = os.openpty()
                with self.subTest(fault=fault), os.fdopen(master, "rb") as peer, os.fdopen(slave, "rb") as host:
                    tty.setraw(slave, termios.TCSANOW)
                    os.set_blocking(slave, False)
                    os.set_blocking(master, False)
                    checks = []

                    def check():
                        checks.append(True)
                        if len(checks) == {"changed-before-close": 4, "changed-before-release": 5}.get(fault):
                            raise ValueError("service changed")

                    with Popen([str(exe)], stdin=peer) as proc:
                        peer.close()
                        end = time.monotonic() + 2
                        if fault == "none":
                            # A slow host must not lose a greeting before it is ready.
                            self.assertFalse(select.select([slave], [], [], 0.15)[0])
                            self.assertIsNone(proc.poll())
                            self.assertEqual(mac.session(slave, RUN, end, check), CLOSE)
                            self.assertEqual(len(checks), 5)
                            self.assertEqual(proc.wait(timeout=3), 0)
                        else:
                            token = {"old-run": "b"*32, "same-prefix": RUN[:16]+"b"*16}.get(fault, RUN)
                            self.assertRaises((ValueError, EOFError, OSError), mac.session, slave, token, end, check)
                            self.assertEqual(len(checks), {"changed-before-close": 4, "changed-before-release": 5}.get(fault, 1))
                            host.close()
                            self.assertNotEqual(proc.wait(timeout=3), 0)

    def replay_terminal(self, exe):
        # Simulate the USB tree and Android return around a real PTY exchange.
        phone = test_bootloader_return.ReturnTests()
        phone.setUp()
        master, slave = os.openpty()
        path = os.ttyname(slave)
        tty.setraw(slave, termios.TCSANOW)
        os.set_blocking(master, False)
        android = dict(node(), **{"USB Serial Number": "device-id"})
        original_open, original_lstat = os.open, os.lstat

        def mapped_open(name, flags):
            self.assertEqual(name, "/dev/cu.usbmodemABC1")
            return original_open(path, flags)

        def mapped_stat(name):
            self.assertEqual(name, "/dev/cu.usbmodemABC1")
            return original_lstat(path)

        def fixture(key):
            return {"android_inventory_sha256": phone.baseline} if key == "roundtrip" else record(key)

        with os.fdopen(master, "rb") as peer, os.fdopen(slave, "rb"), Popen([str(exe)], stdin=peer) as proc:
            peer.close()

            def scan():
                return [gadget()] if proc.poll() is None else [android]

            with patch("cold_entry.record", side_effect=fixture), patch("acm.mac.os.open", mapped_open), \
                    patch("acm.mac.os.lstat", mapped_stat):
                client = Mock()
                client.poll.return_value = None
                report = monitor(BEFORE, LOADER, RUN, client, scan=scan, read=phone.fake_adb,
                                 command=self.fail, seconds=4)
                self.assertEqual(report["sdk_status"], "pending")
                client.wait.assert_not_called()
            self.assertEqual(proc.wait(timeout=3), 0)
            self.assertEqual(report["receipt"], "close_accepted")
            self.assertTrue(report["android_return_verified"])


class Observation(unittest.TestCase):
    def replay(self, frames, *, receipt=CLOSE, change=None):
        phone = test_bootloader_return.ReturnTests()
        phone.setUp()
        now = [0]
        calls = []
        values = record("recovery-entry")

        def command(*args):
            if args == ("devices",):
                return CompletedProcess(args, 0, "private-id fastboot\n", "")
            self.assertEqual(args[:3], ("-s", "private-id", "getvar"))
            key = args[3]
            calls.append(key)
            if key == "supports-boot":
                return CompletedProcess(args, 1, "", "variable not found")
            return CompletedProcess(args, 0, "", key + ": " + (change or {}).get(key, values[key]))

        def fixture(key):
            return {"android_inventory_sha256": phone.baseline} if key == "roundtrip" else record(key)

        def pause(delta):
            now[0] += delta
            if len(frames) > 1:
                frames.pop(0)

        with patch("cold_entry.record", side_effect=fixture), patch("acm.mac.receive") as receive:
            receive.side_effect = [receipt]
            report = observe(BEFORE, LOADER, RUN, read=phone.fake_adb, command=command,
                             scan=lambda: frames[0], clock=lambda: now[0], pause=pause, seconds=1)
            self.assertFalse(report["native_boot_verified"])
            self.assertEqual(calls, list(KEYS) if report["outcome"] in ("bootloader", "fastboot_unverified") else [])
            for secret in (RUN, "private-id", "device-id", "transport_id", str(PORT), "usbmodem"):
                self.assertNotIn(secret, json.dumps(report))
            return report

    def test_android_with_and_without_receipt(self):
        android = dict(node(), **{"USB Serial Number": "device-id"})
        for receipt, status in ((CLOSE, "close_accepted"),
                                ({k: v for k, v in CLOSE.items() if k not in ("close_accepted", "release_sent")}, "failed"),
                                (EOFError(), "failed"), ({}, "failed")):
            result = self.replay([[], [gadget()], [gadget()], [], [android]], receipt=receipt)
            self.assertEqual(result["receipt"], status)
            self.assertTrue(result["android_return_verified"])
        self.assertEqual(self.replay([[android]])["receipt"], "not_seen")
        self.assertRaises(ValueError, self.replay, [[dict(android, IORegistryEntryID=80)]])
        self.assertRaises(ValueError, self.replay, [[node()]])

    def test_unconfirmed_devices(self):
        device = gadget()
        device[CHILDREN].pop()
        missing = self.replay([[device]])
        self.assertEqual(missing["outcome"], "timeout_acm_candidate")
        self.assertEqual(missing["receipt"], "not_seen")
        conflict = gadget()
        conflict[CHILDREN].extend(node(3)[CHILDREN])
        self.assertEqual(self.replay([[conflict]])["outcome"], "ambiguous")
        android = dict(node(), **{"USB Serial Number": "device-id"})
        with patch("boot_observer.endpoint", side_effect=ValueError("changed inventory")):
            changed = self.replay([[gadget()], [android]])
        self.assertEqual(changed["receipt"], "close_accepted")
        self.assertEqual(changed["outcome"], "android_unverified")
        self.assertFalse(changed["android_return_verified"])

    def test_bootloader_and_unknown(self):
        for instance in (90, 101):
            self.assertEqual(self.replay([[node(3, instance)]])["outcome"], "bootloader")
        wrong = self.replay([[node(3)]], change={"is-userspace": "yes"})
        self.assertEqual(wrong["outcome"], "fastboot_unverified")
        self.assertFalse(wrong["fastboot_exchange_verified"])
        result = self.replay([[gadget()], []])
        self.assertEqual(result["receipt"], "close_accepted")
        self.assertEqual(result["outcome"], "timeout_absent")
        self.assertFalse(result["android_return_verified"])
        self.assertEqual(self.replay([[dict(node(), idVendor=0x05c6, idProduct=0x9008)]])["outcome"],
                         "emergency_candidate")
