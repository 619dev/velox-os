import json
import unittest
from dataclasses import replace
from unittest.mock import patch

import test_bootloader_return
from cold_return import Endpoint, verify_return
from rehearse import record
from test_usb_watch import node


class ColdReturnTests(unittest.TestCase):
    def setUp(self):
        self.phone = test_bootloader_return.ReturnTests()
        self.phone.setUp()
        self.phone.state = record("cold-fastboot")["android_return"]["properties"]
        self.before = Endpoint("device-id", 678912, 99, "transport_id:8")
        self.android = dict(node(), **{"USB Serial Number": "device-id"})

    def verify(self):
        def fixture(key):
            return {"android_inventory_sha256": self.phone.baseline} if key == "roundtrip" else record(key)

        with patch("cold_entry.record", side_effect=fixture), patch("cold_return.record", side_effect=fixture):
            return verify_return(self.before, self.phone.fake_adb, lambda: [self.android])

    def test_bound_return(self):
        result = self.verify()
        self.assertTrue(result["same_android_serial"])
        self.assertEqual(result["slot"], "b")
        self.assertNotIn("device-id", json.dumps(result))
        self.assertNotIn("transport_id:", json.dumps(result))

    def test_wrong_or_stale_connection(self):
        original = self.before
        for change in (dict(serial="other"), dict(instance=100), dict(port=1), dict(token="transport_id:9")):
            self.before = replace(original, **change)
            self.assertRaises(ValueError, self.verify)

    def test_wrong_reason_or_inventory(self):
        with patch.dict(self.phone.state, {"ro.boot.bootreason": "bootloader"}):
            self.assertRaises(ValueError, self.verify)
        self.phone.inventory["kernel"] = "different"
        self.assertRaises(ValueError, self.verify)


class WitnessTests(unittest.TestCase):
    def setUp(self):
        from cold_return import witnessed_visit
        self.check = witnessed_visit
        self.fastboot = record("cold-fastboot")["fastboot"]
        self.android = dict(properties=record("cold-fastboot")["android_return"]["properties"],
                            slot="b", same_android_serial=True, same_port=True,
                            new_android_transport=True, new_android_instance=True,
                            android_inventory_sha256=record("roundtrip")["android_inventory_sha256"],
                            build=record("receipt")["build"])
        self.flags = dict(owner_power_off=True, owner_menu=True, owner_data=True,
                          backup_available=True, reboot_accepted=True)

    def test_witness_is_required(self):
        for flag in self.flags:
            for invalid in (False, None, 1):
                self.assertRaises(ValueError, self.check, self.fastboot, self.android,
                                  **(self.flags | {flag: invalid}))

    def test_partial_evidence_rejected(self):
        for change in (dict(query_rounds=1), dict(absent_samples=True), dict(absent_samples=1),
                       dict(fastboot_exchange_verified=1), dict(slot="a")):
            self.assertRaises(ValueError, self.check, self.fastboot | change, self.android, **self.flags)
        for change in (dict(same_port=1), dict(build="other"), dict(new_android_instance=False)):
            self.assertRaises(ValueError, self.check, self.fastboot, self.android | change, **self.flags)

    def test_visit_does_not_claim_restore(self):
        result = self.check(self.fastboot, self.android, **self.flags)
        self.assertFalse(result["native_boot_verified"] or result["temporary_boot_attempted"]
                         or result["backup_restore_verified"])

    def test_offline_review_does_not_upgrade_evidence(self):
        from cold_return import verify_receipt
        visit = self.check(self.fastboot, self.android, **self.flags)
        self.assertEqual(verify_receipt(visit), visit)
        for key in ("backup_restore_verified", "temporary_boot_attempted", "native_boot_verified"):
            self.assertRaises(ValueError, verify_receipt, visit | {key: True})
        self.assertRaises(ValueError, verify_receipt, visit | {"owner": visit["owner"] | {"data_spot_check": False}})

    def test_first_h1_receipt(self):
        from cold_return import verify_receipt
        first = verify_receipt(record("h1-01"))
        self.assertEqual(first["fastboot"]["absent_samples"], 117)
        self.assertTrue(first["owner"]["data_spot_check"])
