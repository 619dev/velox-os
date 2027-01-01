# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest

from panel_power import analyze, probe
from rehearse import record
from target.panel_rails import checks, header, supplies


class DisplayRails(unittest.TestCase):
    def test_parent(self):
        audit = record("panel-resources")
        direct = supplies(audit["routes"])
        self.assertEqual(len(direct), 7)
        child, = audit["rail_parents"]
        parent = audit["rail_parents"][child]
        self.assertIn(child, direct)
        self.assertTrue(child.endswith("/regulator-pm-v8-s1-level"))
        self.assertTrue(parent.endswith("/regulator-pm-v8-s8-mmcx-sup-level"))
        self.assertEqual(len(checks(audit)), 8)
        self.assertEqual(sum(v["compatible"] == "qcom,rpmh-arc-regulator"
                             for v in audit["candidates"].values()), 3)
        for key, wrong in (("module", "qcom_rpmh"), ("node", "/soc/rsc@17a00000"),
                           ("compatible", "qcom,rpmh-rsc"), ("ancestor", False)):
            changed = record("panel-resources")
            changed["candidates"][child][key] = wrong
            self.assertRaises(ValueError, checks, changed)
        audit["rail_parents"][child] = child
        self.assertRaises(ValueError, checks, audit)

    def test_compiled_rails(self):
        audit = record("panel-resources")
        include = Path(__file__).resolve().parents[2] / "platform/oneplus12/ram"
        src = '#include "rail_check.h"\n' + header(audit).replace('"/sys/', '"sys/') + """
int main(void) {
    return 1 + rail_count("sys/class/regulator", panel_rails, sizeof(panel_rails)/sizeof(*panel_rails));
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            subprocess.run(["cc", "-Wall", "-Werror", "-I", str(include), "-x", "c", "-", "-o", "probe"],
                           input=src, text=True, cwd=root, check=True)
            cls = root/"sys/class/regulator"
            cls.mkdir(parents=True)

            def count():
                result = subprocess.run(["./probe"], cwd=root).returncode - 1
                script = probe().replace("/sys/", str(root)+"/sys/")
                raw = subprocess.check_output(["sh", "-c", script], text=True)
                report = analyze(raw)
                self.assertEqual(report["unique"], result == 8)
                if result == 8:
                    self.assertEqual(report["counts"], record("panel-live")["rails"])
                if result >= 0:
                    self.assertEqual(report["counts"].count([1, 1]), result)
                return result

            for i, row in enumerate(checks(audit)):
                node, provider, driver, owner = [root/s[1:] for s in row]
                dev = root/"devices"/str(i)
                for path in (node, provider, driver, owner, dev/"device"):
                    path.mkdir(parents=True, exist_ok=True)
                for path, dest in ((dev/"subsystem", cls), (dev/"of_node", node),
                                   (dev/"device/of_node", provider), (dev/"device/driver", driver),
                                   (cls/f"regulator.{99-i}", dev)):
                    path.symlink_to(dest)
                if not i:
                    (driver/"module").symlink_to(owner)
                self.assertEqual(count(), i+1)
            (cls/"duplicate").symlink_to(dev)
            self.assertEqual(count(), -1)
            (cls/"duplicate").unlink()
            (dev/"device/of_node").unlink()
            (dev/"device/of_node").symlink_to(root)
            self.assertEqual(count(), -1)

    def test_redaction(self):
        for row in ("2 3", "1 1 extra", "", "1 1\n1 1"):
            self.assertRaises(ValueError, analyze, "1 1\n"*7 + row)
        self.assertFalse(analyze("1 1\n"*7+"2 1")["unique"])
