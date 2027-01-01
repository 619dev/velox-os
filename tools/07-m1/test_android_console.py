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

    def test_requested_restart_requires_complete_current_sequence(self):
        command = f"Kernel command line: bootconfig VELOX_RUN={LABEL} VELOX_RETURN={LABEL} ro\n"
        reset = "reboot: Restarting system\n"
        good = command + ENTRY + reset

        def inspect(text):
            return replay(text.encode(), CONSOLE_SIZE, LABEL, restart=True)

        result = inspect(good)
        self.assertTrue(result["run_id_matched"])
        self.assertEqual(result["previous_pid1_category"], "board")
        self.assertEqual((result["poweroff_lines"], result["restart_lines"]), (0, 1))
        self.assertFalse(result["velox_boot_verified"])
        self.assertNotIn(LABEL, str(result))
        self.assertFalse(replay(good.encode(), CONSOLE_SIZE, LABEL)["run_id_matched"])
        other = "00"*16
        for bad in (reset, ENTRY+reset, command+reset, command+ENTRY, command+ENTRY+STOP,
                    command+reset+ENTRY, ENTRY+command+reset, command+good, good+reset,
                    good+STOP, good+"Oops: failure\n", good+"Kernel panic\n",
                    good.replace(ENTRY, ENTRY+ENTRY), good.replace(ENTRY, ENTRY.replace(LABEL, other)),
                    good.replace("worker-ready", "worker-ready extra"),
                    good.replace("root-ro worker-ready", "reject storage"),
                    good.replace("Restarting system", "Restarting system with command 'recovery'"),
                    good.replace("bootconfig", "--"), good.replace(" ro", f" VELOX_RETURN={LABEL}"),
                    good.replace("VELOX_RETURN="+LABEL, "VELOX_RETURN="+other),
                    good.replace("VELOX_RUN="+LABEL, "VELOX_RUN="+other)):
            with self.subTest(case=bad):
                self.assertFalse(inspect(bad)["run_id_matched"])

    def test_exact_module_free_restart_request(self):
        args = f"VELOX_RUN={LABEL} VELOX_RETURN={LABEL} VELOX_PMSG={LABEL}"

        def check(request, pmsg=True):
            text = f"Kernel command line: bootconfig {request} ro\n" + ENTRY + "reboot: Restarting system\n"
            return replay(text.encode(), CONSOLE_SIZE, LABEL, restart=True, pmsg=pmsg)["run_id_matched"]

        self.assertTrue(check(args))
        self.assertFalse(check(args, False))
        wrap = " " + chr(92) + "\n[    0.000000] Kernel command line: "
        self.assertTrue(check(wrap.join(args.split())))
        self.assertTrue(check(args + wrap + "loglevel=6"))
        for bad in (args + wrap + "VELOX_RUN=" + LABEL, args + wrap + "--",
                    args + wrap.replace(chr(92), "") + "ro",
                    args + wrap.replace("[", "unrelated\n[") + "ro",
                    args + " " + chr(92) + "\n"):
            self.assertFalse(check(bad))
        for bad in (args.split(" VELOX_PMSG")[0], args[:-2]+"ff", args+" VELOX_USB="+LABEL,
                    args+" VELOX_PMSG="+LABEL, args.replace("PMSG", "USB")):
            self.assertFalse(check(bad))
        self.assertRaises(ValueError, observe, self.fail, run_id=LABEL, pmsg=True)

    def test_unbound_restart_fails_before_usb(self):
        for label in (None, "", "invalid"):
            self.assertRaises(ValueError, observe, lambda *args: self.fail("USB accessed"),
                              run_id=label, restart=True)
        self.assertRaises(ValueError, analyze,
                          "00 04 00 00\n40\n1\n1\n0\n0\n1\nboard\nunavailable\n40",
                          LABEL, restart=True)

    def test_virtual_ready_pair(self):
        pair = record("modified-replay")["identity"]["ready_pair"]
        self.assertEqual(pair["events"], dict(prior_reset="guest-reset", qmp_reason="guest-shutdown",
                                              terminal_psci_smc=True))
        for key in ("first_ready_restart", "second_ready_poweroff", "stale_labels_rejected",
                    "virtual_hardware"):
            self.assertTrue(pair[key])
        self.assertFalse(pair["native_boot_verified"] or pair["android_return_verified"])
