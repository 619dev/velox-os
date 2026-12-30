import unittest

from android_console import analyze, observe
from rehearse import record
from target.console_replay import replay
from target.outcomes import ROOT_PANIC, STOP_CPUS
from target.quiet import CONSOLE_SIZE


LABEL = "ab" * 16
ENTRY = f"VELOX07 waffle pid1 root-ro worker-ready run={LABEL}\n"
STOP = "reboot: Power down\n"


class AndroidConsole(unittest.TestCase):
    def test_measured_availability_is_not_boot_evidence(self):
        report = record("android-console")
        self.assertEqual(report["console_capacity"], CONSOLE_SIZE)
        self.assertEqual([r["boot_completed_before_sample"] for r in report["samples"]],
                         [True, False, True])
        self.assertTrue(all(r["pstore_mounted"] and not r["readable"] for r in report["samples"]))
        self.assertFalse(report["velox_boot_verified"] or report["retention_after_poweroff_verified"])
        self.assertFalse(replay(None, CONSOLE_SIZE)["readable"])

    def test_only_counts_and_categories(self):
        raw = ("Linux version private-text\n" + ENTRY + STOP).encode()
        result = replay(raw, CONSOLE_SIZE, LABEL)
        self.assertEqual(result["previous_pid1_category"], "board")
        self.assertTrue(result["run_id_matched"])
        self.assertFalse(result["velox_boot_verified"])
        self.assertNotIn("private-text", str(result))
        self.assertNotIn(LABEL, str(result))
        self.assertEqual(result["console_bytes"], len(raw))
        self.assertEqual(result["kernel_lines"], 1)
        for label in (None, "00"*16):
            self.assertFalse(replay(raw, CONSOLE_SIZE, label)["run_id_matched"])

    def test_ordinary_reboot_and_panic_are_not_success(self):
        plain = replay(b"Linux version test\nreboot: Restarting system\n", CONSOLE_SIZE)
        self.assertEqual(plain["previous_pid1_category"], "absent")
        self.assertEqual(plain["restart_lines"], 1)
        panic = replay((ROOT_PANIC+"\n"+STOP_CPUS+"\n").encode(), CONSOLE_SIZE, LABEL)
        self.assertEqual(panic["previous_fault"], "root-mount-panic")
        self.assertFalse(panic["run_id_matched"])

    def test_incomplete_conflicting_or_stale(self):
        for lines in (ENTRY, ENTRY+ENTRY+STOP, STOP+ENTRY):
            self.assertEqual(replay(lines.encode(), CONSOLE_SIZE, LABEL)["previous_pid1_category"],
                             "ambiguous")
        with self.assertRaises(ValueError):
            replay(("reboot: Restarting system\n"+ENTRY+STOP).encode(), CONSOLE_SIZE, LABEL)
        with self.assertRaises(ValueError):
            analyze("00 04 00 00\n40\n1\n1\n0\n0\n1\nboard\nunavailable\n41", LABEL)
        with self.assertRaises(ValueError):
            observe(lambda *args: self.fail("USB accessed"), run_id="bad")
