# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest

from rehearse import record
from usb_rails import DRIVERS, KEYS, analyze, describe, rail_header, rails


class UsbRails(unittest.TestCase):
    def setUp(self):
        self.audit = record("usb-resources")
        self.expected = rails(self.audit)
        self.report = record("usb-rails")

    def test_links(self):
        baseline = record("usb-suppliers")
        lines = []
        for key in KEYS:
            refs = [label for label in self.expected if label.startswith(key + "|")]
            rows = baseline["direct_suppliers"][key]
            self.assertEqual(len(refs), sum(r["order"] == "no-driver-link" for r in rows))
            lines.extend(refs + [f"{key}|end|{len(rows)}"])
        raw = "\n".join(lines)
        self.assertEqual(analyze(raw, self.expected, baseline), self.report)
        for bad in (lines[1:], lines[:1] + lines, lines[:-1], lines + ["extra"]):
            with self.assertRaises(ValueError):
                analyze("\n".join(bad), self.expected, baseline)
        self.assertEqual(describe(self.expected).count("\nmatch "), 9)

    def test_provider_change(self):
        self.report["verified"]["hs|vdd-supply"] = "gdsc_regulator"
        with self.assertRaises(ValueError):
            rail_header(self.audit, self.report)
        self.audit["candidates"][self.expected["ss|core-supply"][0]]["node"] = "/soc"
        with self.assertRaises(ValueError):
            rails(self.audit)

    def test_regulator_class(self):
        include = Path(__file__).resolve().parents[2] / "platform/oneplus12/ram"
        manifest = rail_header(self.audit, self.report).replace('"/sys/', '"sys/')
        src = '#include "rail_check.h"\n' + manifest + """
int main(void) {
    return 1 + rail_count("sys/class/regulator", usb_rails, sizeof usb_rails / sizeof *usb_rails);
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            subprocess.run(["cc", "-Wall", "-Werror", "-I", str(include), "-x", "c", "-", "-o", "probe"],
                           input=src, text=True, cwd=root, check=True)

            def check(n):
                self.assertEqual(subprocess.run(["./probe"], cwd=root).returncode, n + 1)

            check(-1)
            cls = root / "sys/class/regulator"
            cls.mkdir(parents=True)
            check(0)
            for i, (path, parent, module) in enumerate(sorted(set(self.expected.values()))):
                dev = root / "devices" / str(i)
                dev.mkdir(parents=True)
                (cls / f"regulator.{90-i}").symlink_to(dev)
                (dev / "subsystem").symlink_to(cls)
                base = root / "sys/firmware/devicetree/base"
                (base / path[1:]).mkdir(parents=True)
                (dev / "of_node").symlink_to(base / path[1:])
                provider = dev / "device"
                provider.mkdir()
                (provider / "of_node").symlink_to(base / parent[1:])
                driver = root / "sys/bus/platform/drivers" / DRIVERS[module]
                driver.mkdir(parents=True, exist_ok=True)
                (provider / "driver").symlink_to(driver)
                owner = root / "sys/module" / module
                if not owner.exists():
                    owner.mkdir(parents=True)
                    (driver / "module").symlink_to(owner)
                check(i + 1)
            (cls / "duplicate").symlink_to(dev)
            check(-1)
            (cls / "duplicate").unlink()
            for link in (dev / "subsystem", provider / "of_node", provider / "driver", driver / "module"):
                target = link.readlink()
                link.unlink()
                link.symlink_to(root)
                check(-1)
                link.unlink()
                link.symlink_to(target)
            check(7)
            # Use the same links to exercise the phone-side classifier locally.
            command = describe(self.expected).replace("/sys/", str(root) + "/sys/")
            key, prop = next(label.split("|") for label, ref in self.expected.items() if ref[0] == path)
            result = subprocess.run(["sh", "-ec", command + 'describe "$1" "$2"', "probe", key, str(dev)],
                                    capture_output=True, text=True, check=True)
            self.assertEqual(result.stdout, f"{key}|{prop}\n")
            bad = subprocess.run(["sh", "-ec", command + 'describe core "$1"', "probe", str(dev)])
            self.assertEqual(bad.returncode, 6)
