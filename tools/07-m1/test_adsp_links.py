# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest

from adsp_links import LINKS, analyze, probe
from rehearse import record


class AdspLinks(unittest.TestCase):
    def test_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for key, (module, path, bus) in LINKS.items():
                owner = root/"module"/module
                driver = root/"bus"/bus/"drivers"/key
                node = root/"firmware/devicetree/base"/path[1:]
                dev = root/"devices"/key
                for target in (owner/"drivers", driver, node, dev):
                    target.mkdir(parents=True, exist_ok=True)
                (owner/"drivers"/(bus+":"+key)).symlink_to(driver)
                (driver/"module").symlink_to(owner)
                (dev/"driver").symlink_to(driver)
                (dev/"of_node").symlink_to(node)
                (driver/"device").symlink_to(dev)
            proc = root/"devices/adsp/remoteproc/remoteproc3"
            proc.mkdir(parents=True)
            link = root/"class/remoteproc/remoteproc3"
            link.parent.mkdir(parents=True)
            link.symlink_to(proc)
            (proc/"state").write_text("running\n")
            (proc/"firmware").write_text("adsp.mdt\n")

            def sample():
                shell = probe().replace("/sys/", str(root)+"/")
                return analyze(subprocess.check_output(["sh", "-c", shell], text=True))

            self.assertEqual(sample(), record("adsp-links"))
            (proc/"state").write_text("offline\n")
            self.assertFalse(sample()["route_matches"])
            (proc/"state").write_text("running\n")
            (proc/"firmware").write_text("other.mdt\n")
            self.assertFalse(sample()["route_matches"])
            (proc/"firmware").write_text("adsp.mdt\n")
            channel = root/"bus/rpmsg/drivers/channel"
            (channel/"duplicate").symlink_to(root/"devices/channel")
            self.assertFalse(sample()["route_matches"])
            (channel/"duplicate").unlink()
            (channel/"module").unlink()
            self.assertEqual(sample()["bindings"]["channel"], 0)
            link.unlink()
            self.assertEqual(sample()["processors"], 0)

    def test_reject(self):
        for line in ("private", "1 0 1 1", "0 1 1 1", "1 1 2 0", "1 1 1 1 1"):
            self.assertRaises(ValueError, analyze, line+"\n"+"1 0 0 0\n"*4)
        self.assertRaises(ValueError, analyze, "1 1 1 1\n"*5)
