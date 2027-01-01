# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from acm.board_check import supplier_events
from rehearse import record
from target.stages import measured_plan
from usb_suppliers import KEYS, analyze, script


class UsbSuppliers(unittest.TestCase):
    def setUp(self):
        self.report = record("usb-suppliers")
        self.early = record("phy")["early_order"]
        lines = []
        for key in KEYS:
            rows = self.report["direct_suppliers"][key]
            lines.extend(f"{key}|{r['driver']}|{r['module']}" for r in rows)
            lines.append(f"{key}|end|{len(rows)}")
        self.raw = "\n".join(lines)

    def test_measured_links(self):
        self.assertEqual(analyze(self.raw), self.report)
        self.assertEqual(sum(map(len, self.report["direct_suppliers"].values())), 39)
        self.assertEqual(script().count("\ninspect "), 6)
        plan = measured_plan(self.early, self.report)
        self.assertEqual(plan[:63], tuple(self.early))
        self.assertEqual(plan[63:], ("nvmem_qcom-spmi-sdam", "eud"))
        self.assertFalse(set(plan).intersection(record("phy")["controller_modules"]))

    def test_bad_capture(self):
        for bad in (self.raw.split("\n", 1)[1], self.raw + "\nextra",
                    self.raw.replace("controller|end|11", "controller|end|10"),
                    self.raw.replace("msm-eud", "/sys/device"), self.raw.rsplit("\n", 1)[0]):
            with self.assertRaises(ValueError):
                analyze(bad)
        for change in ("other", "arm_smmu"):
            with self.assertRaises(ValueError):
                measured_plan(self.early, analyze(self.raw.replace("|eud", "|" + change)))

    def test_registration_required(self):
        prior = record("board-suppliers")["cases"]["board"]
        modules = measured_plan(self.early, self.report)
        lines = [f"PHY /lib/modules/{m}.ko errno=0" for m in modules]
        lines.append("PHY SDAM and EUD registered")
        lines.extend("WAIT " + key for key in prior["unbound"])
        lines.extend(["WAIT sdam", "WAIT eud"])
        lines.append("PHY USB rails 0/7 bound")
        lines.extend(["ACM controller absent", "ACM partial setup released",
                      "ACM port 0 unbound released", "ACM port 0 reused released"])
        _, counts = supplier_events("\n".join(lines), "board", True)
        cases = record("strict-suppliers")["cases"]
        self.assertEqual(counts["loaded"], 65)
        for key, value in counts.items():
            self.assertEqual(cases["board"][key], value)
        for key, case in cases.items():
            self.assertFalse(case["receipt_sent"])
            self.assertEqual(case["qmp_reason"], "guest-shutdown")
            self.assertEqual(case["additional_registered"],
                             ["qcom,spmi-sdam", "msm-eud"] if key == "board" else [])
        for i in (63, 64, 65, lines.index("PHY USB rails 0/7 bound")):
            with self.assertRaises(ValueError):
                supplier_events("\n".join(lines[:i] + lines[i+1:]), "board", True)
