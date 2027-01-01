# SPDX-License-Identifier: AGPL-3.0-only
import json
import re
import unittest

from rehearse import record
from target import adsp_usb, loader_lab, receipt_lab
from target.adsp_embedded import space


class EmbeddedObserver(unittest.TestCase):
    def test_manifest(self):
        names = record("adsp-usb")["order"]
        for observer in (False, True):
            manifest = adsp_usb.manifest(names, observer=observer)
            paths = [json.loads(path) for path in re.findall(r'"/[^"]+\.ko"', manifest)]
            self.assertEqual(paths, loader_lab.modules(observer))
        names[35], names[36] = names[36], names[35]
        self.assertRaises(ValueError, adsp_usb.manifest, names, observer=True)

    def test_without_delay(self):
        before = "VXDET removing ucsi_glink\n"
        after = "VXOBS write acknowledged\n"
        barrier = "VXRX draining\nVXRX drained\n"
        self.assertFalse(receipt_lab.rx_overlap(before+barrier+after, "device", delay=False))
        for bad in ("", barrier*2, "VXRX callback begin\n"+barrier):
            self.assertRaises(ValueError, receipt_lab.rx_overlap, before+bad+after, "device", delay=False)

    def test_report(self):
        proof = record("adsp-observer")
        previous = record("adsp-entry")
        self.assertEqual(proof["cases"], previous["cases"])
        self.assertRegex(proof["embedded_kernel_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(proof["headroom_bytes"], space(proof["transport"]["runtime_bytes"], record("initrd-range")))
        self.assertGreater(min(proof["headroom_bytes"].values()), 0)
        self.assertTrue(proof["virtual_hardware"])
        for key in ("image_exported", "native_boot_verified", "physical_usb_verified", "adsp_started"):
            self.assertIs(proof[key], False)
        archive = proof["archive"]
        self.assertEqual(archive["files"], 56)
        self.assertFalse(archive["callback_delay"])
        baseline = record("ucsi-observer")
        self.assertCountEqual(archive["diagnostic_modules"], baseline["diagnostic_modules"])
        fixture = proof["fixture"]
        self.assertTrue(fixture["external_test_init"])
        self.assertFalse(fixture["diagnostic_overlay"])
        self.assertEqual(set(fixture["cases"]), {"device", "refused", "no_ack"})
        for name, case in fixture["cases"].items():
            self.assertEqual(case, dict(baseline["cases"][name], callback_overlap=False))
