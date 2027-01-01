import unittest

from target.quiet import strict_stop
from target.console_replay import replay


class StrictStop(unittest.TestCase):
    shutdown = dict(qmp_reason="guest-shutdown", terminal_psci_smc=True)
    log = (b"Kernel command line: rdinit=/velox-init init=/init ro panic=1 rdinit=/missing\n"
           b"Velox PID 1 unavailable, refusing fallback\nreboot: Power down\n")

    def test_default_and_explicit_timeout(self):
        for timed in (True, False):
            log = self.log if timed else self.log.replace(b" panic=1", b"")
            result = strict_stop(log, self.shutdown, timed=timed)
            self.assertFalse(result["pid1_started"])
            self.assertTrue(result["fallback_refused"])
            with self.assertRaises(ValueError):
                strict_stop(log, self.shutdown, timed=not timed)

    def test_conflicting_outcomes(self):
        for item in (b"Run /init as init process", b"Run /velox-init as init process",
                     b"VELOX07 board checks complete", b"Kernel panic", b"reboot: Power down",
                     b"reboot: Restarting system", b"VFS: Unable to mount", b"Oops:", b"BUG:"):
            with self.subTest(item=item), self.assertRaises(ValueError):
                strict_stop(self.log + item, self.shutdown, timed=True)
        for change in (dict(qmp_reason="guest-reset"), dict(terminal_psci_smc=False)):
            with self.assertRaises(ValueError):
                strict_stop(self.log, self.shutdown | change, timed=True)

    def test_must_observe_injection_and_shutdown(self):
        lines = self.log.splitlines(keepends=True)
        for bad in (lines[0]+lines[2]+lines[1], lines[1]+lines[2]+lines[0],
                    self.log.replace(b"/missing", b"/init"), self.log.replace(b"init=/init ", b""),
                    self.log.replace(b"refusing fallback", b"ignored"), lines[0]+self.log):
            with self.assertRaises(ValueError):
                strict_stop(bad, self.shutdown, timed=True)

    def test_filter_does_not_claim_pid1(self):
        attempt = b"Run /velox-init as init process\nFailed to execute /velox-init (error -8)\n"
        for prefix in (b"", attempt):
            for restart in (True, False):
                result = replay(prefix + self.log, 262144, "a"*32, restart=restart)
                self.assertEqual(result["previous_fault"], "strict-init-stop")
                self.assertFalse(result["run_id_matched"] or result["velox_boot_verified"])

    def test_filter_rejects_partial_or_mixed_logs(self):
        for bad in (self.log.split(b"reboot:")[0], self.log + self.log,
                    b"Run /init as init process\n" + self.log,
                    self.log + b"Kernel panic\n", self.log + b"reboot: Restarting system\n"):
            self.assertEqual(replay(bad, 262144)["previous_fault"], "inconclusive")

    def test_recorded_candidate(self):
        from rehearse import record
        report = record("strict-ota")
        for key in ("kernel_sha256", "payload_sha256", "payload_bytes"):
            self.assertEqual(report[key], record("strict-v4")[key])
        for key in ("kernel_gap_bytes", "larger_tree_gap_bytes"):
            self.assertEqual(report[key], record("placement-replay")[key])
        self.assertTrue(report["slot_metadata_update_possible"])
        self.assertFalse(report["native_boot_verified"] or report["physical_placement_verified"]
                         or report["android_return_verified"])
        for case in report["independent_starts"].values():
            self.assertTrue(case["separate_guests"])
            self.assertFalse(case["first"]["pid1_started"])
        self.assertEqual(report["ready_pair"]["events"]["prior_reset"], "guest-reset")
