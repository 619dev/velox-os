import json
from pathlib import Path
import unittest

from target import poweroff

TRACE = """Taking exception 13 [Secure Monitor Call] on CPU 0
...from EL2 to EL3
...with ESR 0x17/0x5e000000
...handled as PSCI call
"""
START = """psci: PSCIv1.1 detected in firmware.
CPU: All CPU(s) started at EL2
kvm [1]: Protected nVHE mode initialized successfully
Run /velox-init as init process
reboot: Power down
"""


def events(guest=True, reason="guest-shutdown"):
    return b"\r\n".join(json.dumps(row).encode() for row in (
        {"QMP": {"capabilities": []}}, {"return": {}},
        {"event": "SHUTDOWN", "data": {"guest": guest, "reason": reason}}))


class PoweroffTests(unittest.TestCase):
    def test_machine_isolation(self):
        original = poweroff.COMMAND.copy()
        self.assertIn(",virtualization=on", ",".join(poweroff.command()))
        self.assertEqual(original, poweroff.COMMAND)

    def test_guest_only(self):
        self.assertEqual(poweroff.check_exit(events(), TRACE)["qmp_reason"], "guest-shutdown")
        for data in (events(False), events(1), events(False, "host-qmp-quit"),
                     events(True, "guest-reset"), events() + b'\n{"event":"RESET"}',
                     events().rsplit(b"\n", 1)[0]):
            with self.subTest(data=data), self.assertRaises(ValueError):
                poweroff.check_exit(data, TRACE)

    def test_only_terminal_psci_counts(self):
        for tail in ("", TRACE.replace("Secure Monitor Call", "Hypervisor Call"),
                     TRACE.replace("EL2", "EL1"), TRACE.replace("0x17", "0x16"),
                     TRACE + "Taking exception 5\n", TRACE.replace("PSCI", "unknown")):
            with self.subTest(trace=tail), self.assertRaises(ValueError):
                poweroff.check_exit(events(), (TRACE if tail else "") + tail)

    def test_serial_order(self):
        poweroff.check_start(START)
        for log in (START.replace("EL2", "EL1"), START + START,
                    START.replace("Protected", "Disabled"), "\n".join(START.splitlines()[::-1])):
            with self.assertRaises(ValueError):
                poweroff.check_start(log)

    def test_direct_record(self):
        record = Path(__file__).resolve().parents[2] / "docs/07-m1/direct.json"
        boots = json.loads(record.read_text())
        self.assertEqual(set(boots), {"board", "wrong-slot", "missing-init"})
        cases = [boots["board"]["dropped_label"]]
        for mode, boot in boots.items():
            self.assertTrue(boot["el2_protected_kvm"])
            self.assertFalse(boot["native_boot_verified"])
            self.assertEqual(boot["worker_ready"], mode == "board")
            cases.extend([boot, boot["silent"]])
        for case in cases:
            self.assertEqual(case["poweroff"], poweroff.check_exit(events(), TRACE))


class EarlyFaultTests(unittest.TestCase):
    def test_reset_is_not_shutdown(self):
        reset = poweroff.check_exit(events(True, "guest-reset"), TRACE, reset=True)
        self.assertEqual(reset["qmp_reason"], "guest-reset")
        with self.assertRaises(ValueError):
            poweroff.check_exit(events(), TRACE, reset=True)

    def test_fault_evidence(self):
        from target.outcomes import ROOT_PANIC, COUNTDOWN, STOP_CPUS
        from target.quiet import fault_evidence
        reset = poweroff.check_exit(events(True, "guest-reset"), TRACE, reset=True)
        log = ("Kernel command line: rdinit=/velox-init init=/init rdinit=/missing\n"
               + ROOT_PANIC + "\n" + STOP_CPUS + "\n")
        timed = log.replace(" rdinit=/missing", " panic=1 rdinit=/missing") + COUNTDOWN + "\n"
        for data, timer in ((log, False), (timed, True)):
            result = fault_evidence(data.encode(), reset, timed=timer)
            self.assertFalse(result["android_return_verified"])
            self.assertEqual(result["previous_pid1_category"], "ambiguous")
            with self.assertRaises(ValueError):
                fault_evidence(data.encode(), reset, timed=not timer)
        for bad in (log + STOP_CPUS, log + COUNTDOWN, log.replace(STOP_CPUS, ""),
                    log + "VELOX07 waffle pid1 root-ro worker-ready", log + "reboot: Power down",
                    log + ROOT_PANIC, log.replace("/missing", "/init"), log + "Run /init as init process"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                fault_evidence(bad.encode(), reset, timed=False)


class ReentryTests(unittest.TestCase):
    def test_single_guest_reset(self):
        init, shutdown = events().rsplit(b"\r\n", 1)
        reset = b'{"event":"RESET","data":{"guest":true,"reason":"guest-reset"}}'

        def check(*rows):
            return poweroff.check_exit(b"\n".join((init, *rows)), TRACE, restart=True)

        result = check(reset, shutdown)
        self.assertEqual(result["prior_reset"], "guest-reset")
        self.assertEqual(result["qmp_reason"], "guest-shutdown")
        for rows in ((shutdown,), (reset,), (shutdown, reset), (reset, reset, shutdown),
                     (reset.replace(b"true", b"false"), shutdown),
                     (reset.replace(b"guest-reset", b"host-qmp-system-reset"), shutdown),
                     (reset, shutdown.replace(b"guest-shutdown", b"guest-reset"))):
            self.assertRaises(ValueError, check, *rows)

    def test_separate_consoles(self):
        from target.reentry import validate
        from target.outcomes import ROOT_PANIC, STOP_CPUS, PREFIX, STATUS
        label = "ab" * 16
        before = ("Kernel command line: rdinit=/velox-init init=/init rdinit=/missing\n"
                  + ROOT_PANIC + "\n" + STOP_CPUS + "\n").encode()
        for mode in ("board", "missing-init"):
            after = ("Kernel command line: rdinit=/velox-init sysctl.kernel.firmware_config.force_sysfs_fallback=1 "
                     f"bootconfig VELOX_RUN={label} loglevel=6 init=/init ro panic=1\n"
                     f"{PREFIX}{STATUS[mode]} run={label}\nreboot: Power down\n").encode()
            result = validate(before, after, mode, label)
            self.assertEqual(result["second_pid1"], STATUS[mode])
            self.assertFalse(result["android_return_verified"] or result["independent_recovery_verified"])
            for a, b in ((before, before), (after, before), (before + after, after),
                         (before, before + after), (before, after.replace(b"Power down", b"failed")),
                         (before + b"VELOX_RUN=" + label.encode(), after)):
                self.assertRaises(ValueError, validate, a, b, mode, label)
            self.assertRaises(ValueError, validate, before, after, mode, "ff" * 16)
            self.assertRaises(ValueError, validate, before, after, "wrong-slot", label)
