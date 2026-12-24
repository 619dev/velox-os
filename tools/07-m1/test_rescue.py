import io
import json
import struct
import unittest
from unittest.mock import patch

from ota_trust import footer
from rescue import assess, check_entry
from test_roundtrip import ROOT
import test_roundtrip


class RescueTests(unittest.TestCase):
    def setUp(self):
        base = test_roundtrip.RoundTrip()
        base.setUp()
        self.data = base.data
        self.entry = json.loads((ROOT / "recovery-entry.json").read_text())
        self.trust = json.loads((ROOT / "ota-trust.json").read_text())
        self.receipt = base.receipt

    def test_reject_pending_or_unknown_merge(self):
        for value in ("merging", "snapshotted", None):
            self.assertRaises(ValueError, check_entry, self.data, self.data,
                              self.entry | {"snapshot-update-status": value})

    def test_reject_wrong_return(self):
        self.assertRaises(ValueError, check_entry, self.data, self.data | {"kernel": "different"}, self.entry)
        for key, value in (("current-slot", "a"), ("slot-unbootable:b", "yes"), ("is-userspace", "yes")):
            self.assertRaises(ValueError, check_entry, self.data, self.data, self.entry | {key: value})

    def test_reject_unrelated_signature(self):
        for key, value in (("zip_sha256", "other"), ("installed_system_cert_match", False),
                           ("whole_file_signature_verified", False)):
            self.assertRaises(ValueError, assess, self.data, self.data, self.entry, self.receipt,
                              self.trust | {key: value}, ROOT, True, "normal")

    @patch("rescue.inspect_ramdisk", return_value=[])
    @patch("rescue.layout", return_value=json.loads((ROOT / "layout.json").read_text()))
    def test_menu_is_not_full_recovery(self, *_):
        result = assess(self.data, self.data, self.entry, self.receipt, self.trust, ROOT, True, "normal")
        self.assertTrue(result["boot_fits_download_limit"])
        for key in ("independent_recovery_verified", "temporary_boot_verified", "recovery_has_own_kernel",
                    "backup_restore_verified", "boot_contains_ramdisk"):
            self.assertFalse(result[key])

    def test_signature_boundaries(self):
        end = b"PK\x05\x06" + bytes(16) + struct.pack("<H", 9)
        raw = end + b"CMS" + struct.pack("<HHH", 9, 65535, 9)
        self.assertEqual(footer(io.BytesIO(raw)), (20, b"CMS"))
        for broken in (raw[:-1], raw[:-4] + bytes(4), b"BAD!" + raw[4:],
                       raw[:4] + raw[:4] + raw[8:]):
            self.assertRaises(ValueError, footer, io.BytesIO(broken))

class EntryTests(unittest.TestCase):
    def test_allowlist(self):
        from entry import capture
        from subprocess import CompletedProcess
        entry = json.loads((ROOT / "recovery-entry.json").read_text())

        def run(*args):
            if args == ("devices",):
                return CompletedProcess(args, 0, "SECRET fastboot\n", "")
            self.assertEqual(args[:3], ("-s", "SECRET", "getvar"))
            key = args[3]
            if key == "supports-boot":
                return CompletedProcess(args, 1, "", "FAILED (remote: 'GetVar Variable Not found')")
            return CompletedProcess(args, 0, "", f"{key}: {entry[key]}\nFinished. Total time: 0.01s")
        self.assertEqual(capture(run), entry)
        for rows in ("", "one fastboot\ntwo fastboot", "thing unauthorized"):
            self.assertRaises(ValueError, capture, lambda *a: CompletedProcess(a, 0, rows, ""))
