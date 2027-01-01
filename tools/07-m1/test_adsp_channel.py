# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest

from adsp_channel import DRIVERS, LINKS, analyze, probe


class Channel(unittest.TestCase):
    def test_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            header = (Path(__file__).resolve().parents[2]/"platform/oneplus12/ram/adsp_channel.h").read_text()
            for key, name in DRIVERS.items():
                owner, node, bus = LINKS[key]
                driver = root/"bus"/bus/"drivers"/name
                self.assertIn("/"+str(driver.relative_to(root)), header)
                dev = root/"devices"/key
                module = root/"module"/owner
                target = root/"firmware/devicetree/base"/node[1:]
                for path in (driver, dev, module, target):
                    path.mkdir(parents=True, exist_ok=True)
                (driver/"module").symlink_to(module)
                (driver/"bound").symlink_to(dev)
                (dev/"driver").symlink_to(driver)
                (dev/"of_node").symlink_to(target)
            parent = root/"devices/adsp"
            proc = parent/"remoteproc/remoteproc7"
            proc.mkdir(parents=True)
            cls = root/"class/remoteproc"
            cls.mkdir(parents=True)
            (cls/proc.name).symlink_to(proc)
            (proc/"device").symlink_to(parent)
            (proc/"subsystem").symlink_to(cls)
            (proc/"state").write_text("running\n")
            (proc/"firmware").write_text("adsp.mdt\n")

            def sample():
                cmd = probe().replace("/sys/", str(root)+"/")
                return analyze(subprocess.check_output(["sh", "-c", cmd], text=True))

            self.assertTrue(sample()["all_unique"])
            (proc/"state").write_text("running")
            self.assertFalse(sample()["all_unique"])
            (proc/"state").write_text("running\n")
            alias = cls/"remoteproc8"
            alias.symlink_to(proc)
            self.assertFalse(sample()["all_unique"])
            alias.unlink()
            (proc/"subsystem").unlink()
            self.assertEqual(sample()["counts"]["subsystem"], 0)
            (proc/"device").unlink()
            self.assertEqual(sample()["counts"]["processors"], 0)

    def test_invalid(self):
        for raw in ("unexpected", "1\n"*8, "1\n"*3+"0\n"+"1\n"*5, "0\n"+"1\n"*8):
            self.assertRaises(ValueError, analyze, raw)
