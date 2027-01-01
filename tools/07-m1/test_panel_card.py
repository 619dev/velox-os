# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest

from panel_card import PROBE, analyze
from rehearse import record


class PanelCard(unittest.TestCase):
    def test_sysfs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            sys = root / "sys"
            card = sys / "devices/mdp/drm/card0"
            device = card.parents[1]
            driver = sys / "bus/platform/drivers/msm_drm"
            node = sys / "firmware/devicetree/base/soc/qcom,mdss_mdp@ae00000"
            module = sys / "module/msm_drm"
            drm = sys / "class/drm"
            char = sys / "dev/char"
            for path in (card, driver, node, module, drm, char):
                path.mkdir(parents=True)
            for link, dest in ((card/"device", device), (device/"driver", driver),
                               (driver/"mdp", device), (device/"of_node", node),
                               (driver/"module", module), (char/"226:0", card),
                               (drm/"card0", card), (drm/"card0-DSI-1", node),
                               (drm/"renderD128", node)):
                link.symlink_to(dest)
            (card/"dev").write_text("226:0\n")
            include = Path(__file__).resolve().parents[2] / "platform/oneplus12/ram"
            src = '#include "board_card.h"\nint main(void) {return !board_card();}\n'
            subprocess.run(["cc", "-Wall", "-Werror", "-I", str(include), '-DCARD_SYS="'+str(sys)+'"',
                            "-x", "c", "-", "-o", str(root/"check")], input=src, text=True, check=True)

            def check(expected):
                raw = subprocess.check_output(["sh", "-c", PROBE.replace("/sys/", str(sys)+"/")], text=True)
                self.assertEqual(analyze(raw)["unique"], expected)
                if expected:
                    self.assertEqual(analyze(raw), record("panel-live")["card"])
                self.assertEqual(subprocess.run([root/"check"]).returncode, int(not expected))

            check(True)
            for path, dest in ((drm/"card1", card), (driver/"duplicate", device)):
                path.symlink_to(dest)
                check(False)
                path.unlink()
            for path in (device/"driver", device/"of_node", driver/"module", card/"device",
                         char/"226:0", driver/"mdp"):
                target = path.readlink()
                path.unlink()
                path.symlink_to(root)
                check(False)
                path.unlink()
                path.symlink_to(target)
            (card/"dev").write_text("226:1\n")
            check(False)

    def test_invalid(self):
        for raw in ("0 1 1", "1 0 1", "1 1 1 private", "1 1 1\n1 1 1"):
            self.assertRaises(ValueError, analyze, raw)

    def test_board_replay(self):
        from target.panel_split import BOARD_CASES, QUIET
        report = record("panel-board")
        self.assertTrue(report["virtual_hardware"] and report["synthetic_generic"])
        self.assertFalse(report["native_boot_verified"] or report["display_verified"])
        self.assertEqual(report["external_bytes"], record("initrd-range")["initrd_bytes"])
        self.assertEqual(set(report["cases"]), set(BOARD_CASES) | set(QUIET))
        self.assertGreater(report["cases"]["selected"]["project_lookup_failures"], 0)
        for key, (expected, count) in BOARD_CASES.items():
            case = report["cases"][key]
            self.assertEqual((case["outcome"], case["loaded"]), (expected, count))
            self.assertFalse(case["display_committed"])
            self.assertTrue(case["terminal_psci_smc"])
            self.assertEqual(case["qmp_reason"], "guest-shutdown")

    def test_missing_project(self):
        from target.panel_split import project_evidence
        last = "VXBOARD loaded /last.ko"
        error = "unable to acquire smem SMEM_PROJECT entry"
        stop = "VELOX07 waffle pid1 reject panel project"
        self.assertEqual(project_evidence("\n".join([last, error, error, stop])), 2)
        for wrong in ([last, stop], [error, last, stop], [last, stop, error], [error, stop]):
            self.assertRaises(ValueError, project_evidence, "\n".join(wrong))
