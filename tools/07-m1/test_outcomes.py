# SPDX-License-Identifier: AGPL-3.0-only
import subprocess
import unittest

from rehearse import record
from target.outcomes import PREFIX, STATUS, console_filter, verify_status
from target.quiet import evidence

STOP = "reboot: Power down"


def classify(text):
    # Same shell and stdin boundary as the Recovery command, no ADB.
    return subprocess.run(["/bin/sh", "-c", "( " + console_filter() + " )"], input=text,
                          text=True, capture_output=True, check=True, timeout=5).stdout.strip()


class Outcomes(unittest.TestCase):
    def test_categories(self):
        for mode, status in STATUS.items():
            with self.subTest(mode=mode):
                log = f"[ 1] {PREFIX}{status}\n[ 2] {STOP}\n"
                self.assertEqual(classify(log), mode)
                self.assertEqual(evidence(log.encode(), mode)["pid1_status"], status)
                with self.assertRaises(ValueError):
                    verify_status(log, "wrong-soc")

    def test_silent_rejection_needs_specific_reason(self):
        for mode in ("wrong-slot", "wrong-overlay", "missing-identity"):
            for actual in ("wrong-slot", "wrong-overlay", "missing-identity"):
                if actual != mode:
                    with self.assertRaises(ValueError):
                        evidence(f"{PREFIX}{STATUS[actual]}\n{STOP}".encode(), mode)
            with self.assertRaises(ValueError):
                evidence(STOP.encode(), mode)

    def test_ambiguous_or_incomplete(self):
        marker = PREFIX + STATUS["board"]
        for log in (marker, marker + " extra\n" + STOP, STOP + "\n" + marker,
                    marker + "\n" + marker + "\n" + STOP, marker + marker + "\n" + STOP,
                    marker + "\nKernel panic\n" + STOP, marker + "\n" + STOP + "\n" + STOP,
                    marker + "\n" + PREFIX + STATUS["wrong-slot"] + "\n" + STOP):
            with self.subTest(log=log):
                self.assertEqual(classify(log), "ambiguous")
                with self.assertRaises(ValueError):
                    evidence(log.encode(), "board")

    def test_storage_rejection_cannot_signal_readiness(self):
        line = PREFIX + "reject storage"
        self.assertEqual(classify(line + "\n" + STOP), "storage")
        for bad in (line, "VELOX07 reject storage\n" + STOP,
                    line + "\n" + PREFIX + STATUS["board"] + "\n" + STOP):
            self.assertNotEqual(classify(bad), "storage")
            with self.assertRaises(ValueError):
                evidence(bad.encode(), "storage")
        with self.assertRaises(ValueError):
            evidence((line + "\n" + STOP).encode(), "board")

    def test_virtual_disk_stops_worker_with_matched_identity(self):
        identity = record("modified-replay")["identity"]
        storage = identity["storage"]
        self.assertTrue(identity["direct"]["worker_ready"])
        self.assertFalse(storage["worker_ready"] or storage["native_boot_verified"])
        for field in ("kernel", "dtb", "initrd", "initrd_end"):
            self.assertEqual(storage[field], identity["direct"][field])
        silent = storage["silent"]
        self.assertEqual(silent["pid1_status"], "reject storage")
        self.assertEqual(silent["marker_count"], 0)
        for flag in ("run_id_matched", "different_id_rejected", "unbound_rejected"):
            self.assertTrue(silent[flag])
        for case in (storage, silent):
            self.assertTrue(case["shutdown"])
            self.assertEqual(case["poweroff"]["qmp_reason"], "guest-shutdown")

    def test_recorded_silent_outcomes(self):
        direct = record("direct")
        regular = record("image-v4")["cases"]
        for mode in ("board", "wrong-slot", "missing-init"):
            self.assertEqual(direct[mode]["silent"]["pid1_status"], STATUS[mode])
        for mode in ("board", "wrong-overlay", "missing-identity"):
            self.assertEqual(regular[mode]["pid1_status"], STATUS[mode])

    def test_privacy(self):
        self.assertEqual(classify("private data\n" + STOP), "absent")
        text = PREFIX + "private $(echo injected)\\value\n" + STOP
        self.assertEqual(classify(text), "ambiguous")
