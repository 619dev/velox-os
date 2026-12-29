import copy
import unittest

from boot_selection import assess, review
from ram.start import validate
from rehearse import record


class SelectionTests(unittest.TestCase):
    def test_selection_is_not_boot_authorization(self):
        headers = record("layout")
        report = assess(headers, {"init"})
        self.assertEqual(report, record("boot-selection"))
        self.assertTrue(report["split_header_conditions_met"])
        self.assertFalse(report["stock_has_velox_init"])
        self.assertTrue(report["slot_metadata_update_possible"])
        self.assertFalse(report["temporary_boot_verified"])
        for part, field, value in (("boot", "version", 3), ("init_boot", "version", 3),
                                   ("init_boot", "ramdisk_bytes", 0)):
            altered = copy.deepcopy(headers)
            altered[part][field] = value
            self.assertFalse(assess(altered, set())["split_header_conditions_met"])

    def test_strings_alone_do_not_establish_a_boot_handler(self):
        self.assertRaises(ValueError, review, b"boot\0getvar:\0download:\0" + bytes(900000))

    def test_missing_payload_is_a_negative_control(self):
        lines = ["Linux version 6.1.174-gf870a38a2536 (lab)", "Machine model: linux,dummy-virt",
                 "Load bootconfig: 232 bytes", "rdinit=/velox-init",
                 "Kernel panic - not syncing: VFS: Unable to mount root fs"]
        log = "\n".join(lines)
        validate("stock-only", log)
        self.assertRaises(ValueError, validate, "stock-first", log)
        for line in lines:
            self.assertRaises(ValueError, validate, "stock-only", log.replace(line, ""))
        for line in ("Run /init as init process", "Decoding failed", "VELOX07 ready", "Oops:"):
            self.assertRaises(ValueError, validate, "stock-only", log + "\n" + line)
