# SPDX-License-Identifier: AGPL-3.0-only
import unittest

import images  # Set up M1 imports outside the guest.
import bcb_lab as lab


LOG = """Run /velox-init as init process
[drm] Initialized vkms 1.0.0
VXMENU input
VXBCB state=1
started service 'recovery' has pid 42
VXBCB marker=boot_once
VXBCB marker=ui
VXBCB marker=enabled
VXBCB marker=starting
VXBCB marker=command
VXBCB state=0
VXMENU key=25
recovery: --reason=update_in_progress
VXMENU key=45
VXBCB state=3
usb 1-1: USB disconnect, device number 2
VXMENU key=80
init: processing action (sys.usb.config=sideload
usb 1-1: new high-speed USB device number 3 using dummy_hcd
VXMENU interface
VXMENU sideload_banner
VXMENU cancel
usb 1-1: USB disconnect, device number 3
recovery: Clearing BCB
VXBCB state=0
usb 1-1: new high-speed USB device number 4 using dummy_hcd
USB_STATE=CONFIGURED
VXBCB done
"""


class MenuTests(unittest.TestCase):
    def test_cycle(self):
        report = lab.classify_menu(LOG)
        self.assertTrue(report["usb_sideload_handshake"])
        self.assertFalse(report["package_sent"])
        for marker in LOG.splitlines():
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                lab.classify_menu(LOG.replace(marker, ""))
        for fault in ("Kernel panic", "VXBCB marker=wipe", "VXBCB state=2", "VXMENU cancel"):
            with self.assertRaises(ValueError):
                lab.classify_menu(LOG.replace("VXMENU interface", fault+"\nVXMENU interface"))


class WitnessTests(unittest.TestCase):
    def test_fallback_and_transport_change(self):
        import recovery_witness as witness

        def run(*args):
            if args == ("devices", "-l"):
                return next(listings)
            self.assertEqual(args[:3], ("-t", "7", "shell"))
            if args[3] == "getprop":
                return witness.EXPECTED[args[4].removeprefix("ro.boot.")]
            if args[3:] == ("uname", "-r"):
                return release
            self.assertEqual(args[3:], ("sha256sum", "/system/etc/security/otacerts.zip"))
            return archive+"  "+args[4]

        row = "test recovery usb:1 transport_id:7"
        release = witness.RELEASE
        archive = "a"*64
        listings = iter([row, row])
        self.assertFalse(witness.identify(archive, run)["install_verified"])
        for other in (row[:-1]+"8", row.replace("recovery", "device"), row+"\n"+row):
            listings = iter([row, other])
            with self.assertRaises(ValueError):
                witness.identify(archive, run)
        listings = iter([row, row])
        with self.assertRaises(ValueError):
            witness.identify("b"*64, run)
        release = "stock"
        with self.assertRaises(ValueError):
            witness.identify(archive, run)


class TransportTests(unittest.TestCase):
    def test_new_connections(self):
        from cold_return import Endpoint
        from sideload_visit import observe, returned
        rec, side, back = (Endpoint("test", 4, n, "transport_id:"+str(n)) for n in range(3))
        self.assertEqual(observe(rec, lambda: (side, "sideload"), lambda _: None), side)
        self.assertFalse(returned(rec, side, back, "recovery")["package_transfer_verified"])
        for other in (rec, side, Endpoint("other", 4, 3, "transport_id:3"),
                      Endpoint("test", 8, 3, "transport_id:3"),
                      Endpoint("test", 4, 1, "transport_id:3")):
            with self.assertRaises(ValueError):
                returned(rec, side, other, "recovery")
        for mode in ("recovery", "unauthorized", "device"):
            with self.assertRaises(ValueError):
                observe(rec, lambda: (side, mode), lambda _: None)
        readings = iter([(side, "sideload"), (back, "sideload")])
        with self.assertRaises(ValueError):
            observe(rec, lambda: next(readings), lambda _: None)
