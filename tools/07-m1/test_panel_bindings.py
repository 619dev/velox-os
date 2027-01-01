# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest

from panel_bindings import analyze, probe
from rehearse import record
from target.panel_resources import prerequisites


class DisplayLinks(unittest.TestCase):
    def test_reverse_links(self):
        checks = prerequisites(record("panel-resources")["candidates"],
                               record("crdroid-pins"), record("crdroid-bindings"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for key, driver, node, owner in checks:
                d, n, m = (root / p[1:] for p in (driver, node, owner))
                dev = root / key
                for path in (d, n, m, dev):
                    path.mkdir(parents=True)
                (dev/"of_node").symlink_to(n)
                (dev/"driver").symlink_to(d)
                (d/"module").symlink_to(m)
                (d/"device").symlink_to(dev)

            def result():
                raw = subprocess.check_output(["sh", "-c", probe().replace("/sys/", str(root)+"/sys/")],
                                              text=True)
                self.assertNotIn(str(root), raw)
                return analyze(raw)

            self.assertTrue(result()["unique"])
            self.assertEqual(result()["matches"], record("panel-live")["bindings"])
            (d/"duplicate").symlink_to(dev)
            self.assertEqual(result()["matches"]["dispcc"], 2)
            self.assertFalse(result()["unique"])
            (d/"duplicate").unlink()
            (dev/"driver").unlink()
            (dev/"driver").symlink_to(root)
            self.assertEqual(result()["matches"]["dispcc"], 0)
            (dev/"driver").unlink()
            (dev/"driver").symlink_to(d)
            (d/"module").unlink()
            (d/"module").symlink_to(root)
            self.assertFalse(result()["unique"])

    def test_invalid(self):
        for bad in ("", "pdc|1\n" * 5, "pdc|1\ntlmm|1\ngcc|1\nsmmu|1\ndispcc|private"):
            self.assertRaises(ValueError, analyze, bad)
