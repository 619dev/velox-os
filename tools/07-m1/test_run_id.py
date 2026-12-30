# SPDX-License-Identifier: AGPL-3.0-only
import subprocess
import unittest

from recovery_logs import observe
from rehearse import record
from target.image_v4 import encode, trial_args, trial_payload
from target.outcomes import PREFIX, STATUS, console_filter
from target.quiet import evidence
from target.return_probe import check_serial
from test_image_v4 import flip, image


RUN = "0123456789abcdef" * 2
OTHER = "f" * 32


def classify(text, expected):
    return subprocess.check_output(["/bin/sh", "-c", console_filter(expected)],
                                   input=text, text=True, timeout=5).strip()


class RunIdentity(unittest.TestCase):
    def test_tag_changes_only_command_field(self):
        clean = encode(image(), 123)
        tagged = trial_payload(clean, RUN)
        self.assertEqual(tagged[:44], clean[:44])
        self.assertEqual(tagged[86:], clean[86:])
        self.assertEqual(trial_args(tagged, clean, RUN, "ro"), "ro VELOX_RUN=" + RUN)
        for bad in (flip(tagged, 0), flip(tagged, 86), flip(tagged, 4096), tagged[:-1]):
            self.assertRaises(ValueError, trial_args, bad, clean, RUN, "ro")
        for args in ("ro -- init", "VELOX_RUN=" + OTHER):
            self.assertRaises(ValueError, trial_args, tagged, clean, RUN, args)
        self.assertRaises(ValueError, trial_payload, tagged, RUN)
        self.assertRaises(ValueError, trial_args, tagged, clean, OTHER, "ro")

    def test_return_request_bound_to_header(self):
        clean = encode(image(), 123)
        tagged = trial_payload(clean, RUN, return_id=RUN)
        self.assertEqual(trial_args(tagged, clean, RUN, "ro", return_id=RUN),
                         f"ro VELOX_RUN={RUN} VELOX_RETURN={RUN}")
        self.assertEqual(clean[1580:], tagged[1580:])
        for wrong in (None, OTHER):
            self.assertRaises(ValueError, trial_args, tagged, clean, RUN, "ro", return_id=wrong)
        extra = "VELOX_RETURN=" + OTHER
        for before, after in ((extra, ""), ("ro", extra)):
            self.assertRaises(ValueError, trial_args, tagged, clean, RUN, before, after, return_id=RUN)
        for invalid in ("", RUN.upper(), RUN + " ro"):
            self.assertRaises(ValueError, trial_payload, clean, RUN, return_id=invalid)

    def test_reset_requires_ordered_serial_evidence(self):
        start = "Run /velox-init as init process"
        ready = PREFIX + STATUS["board"] + " run=" + RUN
        reset = "reboot: Restarting system"
        log = "\n".join((start, ready, reset))
        check_serial(log, RUN)
        for bad in (log.replace(RUN, OTHER), log.replace(RUN, RUN + "0"),
                    log.replace(ready, ""), log + ready,
                    log + "Kernel panic", log + "reboot: Power down", start + reset + ready):
            self.assertRaises(ValueError, check_serial, bad, RUN)

    def test_recorded_return_probe(self):
        cases = record("modified-replay")["identity"]["return_probe"]
        self.assertEqual(set(cases), {"serial", "matched", "default", "mismatch", "storage"})
        for name, test in cases.items():
            reason = "guest-reset" if name in ("serial", "matched") else "guest-shutdown"
            self.assertEqual(test["qmp_reason"], reason)
            self.assertTrue(test["terminal_psci_smc"])
            self.assertEqual(test["serial_marker_verified"], name == "serial")
            self.assertFalse(test["pstore_used"] or test["native_boot_verified"])
            self.assertEqual(test["panic_timeout"], 0)

    def test_invalid_labels_fail_before_usb(self):
        for bad in ("", RUN[:-1], RUN+"1", RUN.upper(), RUN+"\n", "é"*32, "';echo x;#"):
            with self.subTest(bad=bad):
                self.assertRaises(ValueError, observe, lambda *args: self.fail("USB access"), run_id=bad)
                self.assertRaises(ValueError, trial_payload, encode(image(), 123), bad)

    def test_recorded_run_binding(self):
        for result in record("direct").values():
            silent = result["silent"]
            self.assertTrue(silent["run_id_matched"])
            self.assertTrue(silent["different_id_rejected"])
            self.assertTrue(silent["unbound_rejected"])
            self.assertFalse(result["native_boot_verified"])
            self.assertNotIn("run_id", silent)

    def test_cross_run_and_unbound(self):
        for mode in ("board", "wrong-slot", "missing-init", "storage"):
            marker = PREFIX + STATUS[mode]
            log = f"[1] {marker} run={RUN}\n[2] reboot: Power down\n"
            self.assertEqual(classify(log, RUN), mode)
            self.assertTrue(evidence(log.encode(), mode, RUN)["shutdown"])
            for other in (None, OTHER):
                self.assertEqual(classify(log, other), "ambiguous")
                self.assertRaises(ValueError, evidence, log.encode(), mode, other)
            for bad in (log.replace(" run="+RUN, ""), log.replace(RUN, RUN+"x"),
                        log.replace(marker, marker+" run="+RUN), log+log.replace(RUN, OTHER)):
                self.assertEqual(classify(bad, RUN), "ambiguous")
                self.assertRaises(ValueError, evidence, bad.encode(), mode, RUN)
