# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from rehearse import record
from target.role_lab import CASES, classify


def trace(case):
    role, device, sink, partner = {
        "device": (2, 1, 1, 1), "late": (2, 1, 1, 1), "power": (0, 1, 1, 1),
        "host": (1, 0, 0, 1), "missing": (-1, 0, 0, 0), "unplugged": (0, 1, 1, 0),
    }[case]
    port = int(role >= 0)
    lines = ["VXSN before 1 0 0 0 1", "VXSW probed", "VXCH created", "VXCH command 6"]
    if port:
        lines.append("VXSW registered")
    if case in ("missing", "late"):
        lines.append("PPM init failed (-517)")
    if port:
        lines.extend(["VXCH command 7", "VXCH command 18", f"VXSW role {role}"])
    lines.extend([f"VXSN active 1 1 1 {port} {1-port}", f"VXROLE {role} {device} {sink} {partner}",
                  "VXCH removed", f"VXSN after 1 0 1 {port} {1-port}"])
    return "\n".join(lines)


class RoleLab(unittest.TestCase):
    def test_roles(self):
        proof = record("role-lab")
        self.assertTrue(proof["virtual_hardware"])
        self.assertEqual(proof["vendor_modules"], 81)
        self.assertFalse(proof["usb_verified"])
        self.assertEqual(set(proof["cases"]), set(CASES))
        for case in CASES:
            expected = dict(record("loader-lab")["cases"]["normal"], **classify(trace(case), case))
            self.assertEqual(proof["cases"][case], expected)

    def test_pending_retry(self):
        log = trace("missing")
        self.assertEqual(classify(log, "missing"), classify(log+"\nPPM init failed (-107)", "missing"))

        deferred = "\nPPM init failed (-517)"
        pending = log.replace("VXCH removed", "VXCH command 6\nVXCH command 1\nVXCH removed")
        self.assertEqual(classify(log, "missing"), classify(pending + deferred, "missing"))
        for bad in (log + deferred, pending + deferred * 2, pending + "\nVXCH command 6" + deferred):
            self.assertRaises(ValueError, classify, bad, "missing")

    def test_invalid_traces(self):
        for case, old, new in (
            ("missing", "before 1 0 0 0 1", "before 1 0 0 1 0"),
            ("missing", "VXCH removed", "PPM init failed (-107)\nVXCH removed"),
            ("power", "VXSW role 0", "VXSW role 2"),
            ("device", "VXSW role 2", "VXSW role 2\nVXSW role 2"),
            ("late", "PPM init failed (-517)", ""),
            ("late", "VXCH command 6\nVXSW registered", "VXSW registered\nVXCH command 6"),
            ("host", "VXROLE 1", "VXROLE 2"),
        ):
            with self.subTest(case=case, old=old), self.assertRaises(ValueError):
                classify(trace(case).replace(old, new), case)
