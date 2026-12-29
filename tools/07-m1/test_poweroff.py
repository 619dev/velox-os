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
