# SPDX-License-Identifier: AGPL-3.0-only
import unittest

import images  # Include the shared M1 helpers.
import package_lab as lab


def trace(events):
    return "".join(f"[   12.123] VXPKG {e}\n" for e in events)


class PackageLabTests(unittest.TestCase):
    def test_detect_overwrite_attempt(self):
        report = lab.classify(trace(lab.EXPECTED))
        self.assertTrue(report["overwrite_fallback_attempted"])
        for key in ("installed", "safe_to_install", "payload_fully_verified", "snapshot_prepared"):
            self.assertFalse(report[key])

    def test_fail_closed(self):
        good = trace(lab.EXPECTED)
        for event in lab.EXPECTED:
            with self.subTest(event=event), self.assertRaises(ValueError):
                lab.classify(good.replace("VXPKG " + event, "missing"))
        for other in ("target_b", "bad_signature", "ignored", "stopped", "unknown"):
            with self.subTest(other=other), self.assertRaises(ValueError):
                lab.classify(good + trace([other]))
        with self.assertRaises(ValueError):
            lab.classify(good + "Kernel panic")

    def test_stock_progress_is_not_acceptance(self):
        report = lab.classify(trace(lab.EXPECTED), stock=True)
        self.assertEqual(report["recovery"], "stock")
        self.assertFalse(report["whole_zip_verification_observed"])
        self.assertFalse(report["safe_to_install"])
        with self.assertRaises(ValueError):
            lab.classify(trace(lab.EXPECTED + ("bad_zip",)), stock=True)

    def test_synthetic_bcb(self):
        self.assertEqual(lab.MESSAGE[:64], b"boot-recovery".ljust(64, b"\0"))
        self.assertEqual(lab.MESSAGE[64:], b"recovery\n--update_package=/tmp/ota/rom.zip\n")
        self.assertEqual(lab.MISC, b"/dev/block/ram15")


class USBPackageTests(unittest.TestCase):
    def test_requires_real_transport_steps(self):
        events = """VXMENU input
VXBCB state=1
VXBCB marker=enabled
VXPKG boot_b
VXBCB state=0
VXMENU key=25
VXMENU key=45
VXBCB state=3
VXMENU key=80
init: processing action (sys.usb.config=sideload
usb 1-1: new high-speed USB device number 3 using dummy_hcd
VXMENU interface
VXMENU sideload_banner
VXUSB open size=1939521129
VXUSB ack requests=1 unique=1 first=0 last=1
VXUSB ack requests=2 unique=2 first=1 last=1
""" + trace(lab.EXPECTED[2:]) + "VXUSB rejected requests=2 unique=2\n"
        size = 1939521129
        report = lab.classify_usb(events, size)
        self.assertEqual(report["acknowledged_unique"], 2)
        self.assertEqual(report["sideload_reply"], "FAILFAIL")
        done = lab.classify_usb(events.replace("VXUSB rejected", "VXUSB done"), size)
        self.assertEqual(done["sideload_reply"], "DONEDONE")
        self.assertFalse(done["installed"])
        self.assertFalse(done["payload_fully_verified"])
        for bad in ("done requests=1 unique=1", "rejected requests=2 unique=3", "done"):
            with self.subTest(reply=bad), self.assertRaises(ValueError):
                lab.classify_usb(events.replace("rejected requests=2 unique=2",bad), size)
        self.assertFalse(report["safe_to_install"])
        for line in events.splitlines():
            with self.subTest(line=line), self.assertRaises(ValueError):
                lab.classify_usb(events.replace(line+"\n",""), size)
        for fault in ("VXUSB error=17", "VXPKG target_b", "VXPKG local_fuse", "VXMENU cancel",
                      "VXUSB ack requests=4 unique=5 first=1 last=1", "Kernel panic"):
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                lab.classify_usb(events+fault, size)
        with self.assertRaises(ValueError):
            lab.classify_usb(events, size+1)
