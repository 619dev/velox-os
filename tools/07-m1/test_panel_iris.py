# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest

from panel_iris import LINKS, analyze, header, probe
from rehearse import record


class IrisLinks(unittest.TestCase):
    def setUp(self):
        self.live = record("panel-iris-links")
        self.sources = record("panel-resources")["candidates"]
        self.binary = b"pw-i3c\0pixelworks-i2c\0pxlw-iris\0"

    def test_providers(self):
        for key, _, driver, path, module in LINKS:
            bad = record("panel-iris-links")
            bad["matches"][key] = 0
            self.assertRaises(ValueError, header, self.sources, bad, self.binary)
            changed = record("panel-resources")["candidates"]
            changed[path]["module"] = "wrong"
            self.assertRaises(ValueError, header, changed, self.live, self.binary)
            if module == "msm_drm":
                self.assertRaises(ValueError, header, self.sources, self.live,
                                  self.binary.replace(driver.encode(), b""))
        self.live["project"] = "mismatch"
        self.assertRaises(ValueError, header, self.sources, self.live, self.binary)

    def test_two_phases(self):
        include = Path(__file__).resolve().parents[2] / "platform/oneplus12/ram"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            project = root/"project"
            project.write_text("22825")
            script = probe().replace("/sys/", str(root)+"/").replace("/proc/oplusVersion/prjName", str(project))
            code = '#include "iris_links.h"\n' + header(self.sources, self.live, self.binary).replace(
                "/sys/", str(root)+"/") + """
#include <stdio.h>
int main(void) {
    printf("%u %u", iris_missing(iris_links, false), iris_missing(iris_links, true));
}
"""
            binary = root/"links"
            subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-I", str(include), "-x", "c",
                            "-", "-o", str(binary)], input=code, text=True, check=True)

            def check(before, after):
                result = subprocess.check_output([binary], text=True)
                self.assertEqual(result, f"{before} {after}")

            def sample():
                raw = subprocess.check_output(["sh", "-c", script], text=True)
                self.assertNotIn("22825", raw)
                self.assertNotIn("private", raw)
                return analyze(raw)

            check(3, 31)
            self.assertTrue(all(n is None for n in sample()["matches"].values()))
            drivers = []
            for i, (key, bus, name, node, module) in enumerate(LINKS):
                d = root/"bus"/bus/"drivers"/name
                n = root/("firmware/devicetree/base"+node)
                dev = root/"devices"/key
                for p in (d, n, dev):
                    p.mkdir(parents=True, exist_ok=True)
                (d/"entry").symlink_to(dev)
                (dev/"driver").symlink_to(d)
                (dev/"of_node").symlink_to(n)
                if module != "-":
                    owner = root/"module"/module
                    owner.mkdir(parents=True, exist_ok=True)
                    (d/"module").symlink_to(owner)
                drivers.append(d)
                remaining = 31 & ~((1 << (i+1))-1)
                check(remaining & 3, remaining)
            self.assertEqual(sample(), self.live)
            for i, d in enumerate(drivers):
                (d/"extra").symlink_to((d/"entry").resolve())
                check((1 << i) & 3, 1 << i)
                self.assertFalse(sample()["unique"])
                (d/"extra").unlink()
            (drivers[0]/"module").symlink_to(root/"module/msm_drm")
            check(1, 1)
            self.assertFalse(sample()["unique"])
            for value in ("22825\n", "private", "22824"):
                project.write_text(value)
                self.assertEqual(sample()["project"], "mismatch")
            project.unlink()
            self.assertEqual(sample()["project"], "unavailable")
