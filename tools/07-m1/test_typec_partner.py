# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from typec_partner import SCRIPT, analyze


class PartnerProbe(unittest.TestCase):
    def test_sample(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base/"typec"
            port = root/"port3"
            (port/"device").mkdir(parents=True)
            (port/"device/of_node").symlink_to(base)
            (port/"subsystem").symlink_to(root)
            child = port/"port3-partner"
            child.mkdir()
            (child/"subsystem").symlink_to(root)
            alias = root/"port3-partner"
            alias.symlink_to(child)
            script = SCRIPT.replace("root=/sys/class/typec", 'root="$PWD/typec"\nucsi="$PWD"')
            # Test fixtures run on both macOS and Linux.
            if sys.platform == "darwin":
                script = script.replace("stat -Lc '%d:%i'", "stat -Lf '%d:%i'")
            script = script.replace("sleep 1", ":")

            def read():
                return subprocess.check_output(["sh", "-ec", script], cwd=base, text=True)

            self.assertEqual(read(), "1 1 1 1 1\n1 1 1 1 1\n1\n")
            self.assertTrue(analyze(read())["same_partner"])
            alias.unlink()
            alias.symlink_to(base)
            self.assertFalse(analyze(read())["class_alias_matches"])
            child.rename(port/"old")
            self.assertFalse(analyze(read())["direct_child"])

    def test_reject_bad_samples(self):
        for sample in ("1 1 1 1 1\n1 1 0 0 0\n0", "1 1 0 0 0\n1 1 0 0 0\n1",
                       "2 1 1 1 1\n2 1 1 1 1\n1", "1 1 1 1 1\n1 1 1 1 1\n1\nextra"):
            with self.assertRaises(ValueError):
                analyze(sample)
