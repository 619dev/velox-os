import gzip
import hashlib
import stat
import unittest
from unittest.mock import patch

from modified_init import decode, entries, observe
from rehearse import record
from target.modified_replay import archive


class ModifiedInit(unittest.TestCase):
    def test_inert_fixture(self):
        files = entries(archive(603072))
        self.assertEqual(set(files), {b"proc", b"init"})
        self.assertEqual(files[b"init"], (stat.S_IFREG | 0o400, 603072,
                                          hashlib.sha256(bytes(603072)).digest()))
        for size in (0, (1 << 20)+1):
            with self.assertRaises(ValueError):
                archive(size)

    def test_invalid_archives(self):
        raw = archive(7)
        for data in (raw[:100], raw[:-8], raw+raw, raw[:94]+b"ffffffff"+raw[102:]):
            with self.assertRaises(ValueError):
                entries(data)
        self.assertEqual(decode(gzip.compress(raw)), ("gzip", raw))
        for data in (gzip.compress(raw)[:-5], gzip.compress(raw)+b"x", b""):
            with self.assertRaises(ValueError):
                decode(data)

    def test_invalid_ota_does_not_touch_usb(self):
        with self.assertRaisesRegex(ValueError, "wrong OTA"):
            observe(b"", lambda *args: self.fail("unexpected adb"))

    def test_wrong_capacity_stops_before_read(self):
        calls = []
        def shell(*args):
            calls.append(args)
            if args[0] == "readlink":
                return "/dev/block/sde1"
            return "4096"
        stock = bytes(8388608)
        receipt = {"partitions": {"init_boot": {"size": len(stock),
                    "sha256": hashlib.sha256(stock).hexdigest()}}}
        with patch("modified_init.record", return_value=receipt), patch("modified_init.check_identity"), \
                patch("modified_init.usb_shell", return_value=shell):
            with self.assertRaisesRegex(ValueError, "capacity"):
                observe(stock)
        self.assertEqual(len(calls), 2)
        self.assertIn("blockdev --getsize64 /dev/block/by-name/init_boot_b", calls[-1][0])

    def test_observed_delta(self):
        sample = record("modified-init")
        self.assertTrue(sample["init_regular"] and sample["chosen_matches_previous"])
        self.assertFalse(sample["velox_entry_present"] or sample["init_matches_ota"])
        self.assertEqual(sample["copy_growth_bytes"], -record("initrd-range")["start_delta_bytes"])
        self.assertEqual(sample["start_delta_after_growth"], 0)
        self.assertEqual(sample["remaining_bytes_after_vendor_and_generic"], 1346)

    def test_target_results(self):
        replay = record("modified-replay")
        self.assertEqual(replay["synthetic_init_bytes"], record("modified-init")["init_bytes"])
        self.assertFalse(replay["external_init_executed"] or replay["direct"]["native_boot_verified"])
        self.assertTrue(replay["direct"]["worker_ready"])
        self.assertTrue(replay["silent"]["run_id_matched"] and replay["wrong_size"]["run_id_matched"])
        self.assertEqual(replay["silent"]["pid1_status"], "root-ro worker-ready")
        self.assertEqual(replay["wrong_size"]["pid1_status"], "reject split inputs")
        self.assertEqual(replay["unexplained_bytes"], 995)
