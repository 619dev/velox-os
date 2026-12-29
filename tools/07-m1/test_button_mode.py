import unittest

from rehearse import record
from target.button_mode import BUTTONS, MODE, lock_reason, pressed_reason


class ButtonModeTests(unittest.TestCase):
    def test_only_low_byte_selects_reason(self):
        for high in (0, 1, 2**56 - 1):
            for low in range(256):
                self.assertEqual(pressed_reason(high << 8 | low), 2 if low else 1)

    def test_lookup_failure_and_invalid_results(self):
        self.assertEqual(pressed_reason(None), 1)
        for invalid in (-1, True, 1.0, "0", 2**64):
            self.assertRaises(ValueError, pressed_reason, invalid)

    def test_lock_callback_uses_last_byte_only(self):
        for value in range(256):
            self.assertEqual(lock_reason(bytes([255])*13 + bytes([value])), 2 if value else 1)
        self.assertEqual(lock_reason(None), 1)
        for bad in (False, 14, bytes(13), bytes(15), "0"*14):
            self.assertRaises(ValueError, lock_reason, bad)

    def test_record_is_static_only(self):
        report = record("window")["button_mode"]
        self.assertEqual(report["module_sha256"], BUTTONS)
        self.assertEqual(report["callback_module_sha256"], MODE)
        self.assertEqual(report["synthetic_pressed_reason"], dict(locked=1, unlocked=2, vb_error=1))
        self.assertIs(report["project_guid_matches"], True)
        self.assertEqual((report["setter_offset"], report["shared_reason_offset"]), (48, 56))
        self.assertEqual(report["synthetic_vol_down_pressed"],
                         dict(lookup_failure=pressed_reason(None),
                              callback_low_zero=pressed_reason(0),
                              callback_low_nonzero=pressed_reason(255)))
        for key in ("live_callback_verified", "final_boot_mode_verified",
                    "independent_recovery_verified"):
            self.assertIs(report[key], False)
