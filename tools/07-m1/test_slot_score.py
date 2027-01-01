# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from slot_pcb import COMMAND, observe
from target.slot_score import GROUPS, rank


class ScoreTests(unittest.TestCase):
    def setUp(self):
        self.rows = [[] for _ in range(12)]
        for i in range(12):
            self.rows[i] = [[557, 131072 if i%2 else 65536, 577, 131072 if i%2 else 65536],
                            [8, 0], [22825 if i < 6 else 22877], list(GROUPS[(1, 3, 5, 5, 1, 3)[i//2]])]
        self.pcb = dict(slot="b", project_matches=True, pcb_group="group5")
        self.bits = dict(project_bit=8, hardware_bit=4)

    def test_scores(self):
        report = rank(self.rows, self.pcb, self.bits)
        self.assertEqual(report["vendor_scores"], {"1":8, "3":8, "5":12, "7":4, "9":0, "11":0})
        self.assertEqual(report["project_only_ties"], ["1", "3", "5"])
        self.assertFalse(report["abl_hardware_value_verified"])

    def test_reject_ambiguous_and_partial(self):
        for key, value in (("slot", "a"), ("project_matches", False), ("pcb_group", "unlisted")):
            self.assertRaises(ValueError, rank, self.rows, dict(self.pcb, **{key:value}), self.bits)
        self.rows[7][2] = [22825]
        self.assertRaises(ValueError, rank, self.rows, self.pcb, self.bits)
        self.rows[7][3].pop()
        self.assertRaises(ValueError, rank, self.rows, self.pcb, self.bits)

    def test_phone_filter(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            script = COMMAND.replace("/proc/oplusVersion", tmp)
            (path/"prjName").write_text("22825")
            for i, values in GROUPS.items():
                for value in values:
                    (path/"pcbVersion").write_text(str(value))
                    self.assertEqual(subprocess.check_output(["sh", "-c", script], text=True), f"group{i}\n")
            (path/"prjName").write_text("22877")
            self.assertEqual(subprocess.check_output(["sh", "-c", script], text=True), "wrong_project\n")

    @patch("slot_pcb.check_identity")
    @patch("slot_pcb.usb_shell")
    def test_root_is_opt_in(self, usb, identity):
        shell = usb.return_value
        shell.return_value = "unavailable"
        self.assertRaises(ValueError, observe)
        shell.assert_called_once_with(COMMAND)
        shell.side_effect = ["unavailable", "group5"]
        self.assertTrue(observe(allow_su=True)["used_su"])
        self.assertTrue(shell.call_args.args[0].startswith("su -c "))
        shell.side_effect = ["group5"]
        self.assertFalse(observe(allow_su=True)["used_su"])
