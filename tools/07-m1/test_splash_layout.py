# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from splash_layout import PROBE, analyze


class SplashTests(unittest.TestCase):
    def test_mixed_width_and_redaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, n in (("soc", 1), ("reserved-memory", 2)):
                (root/name).mkdir()
                for key in ("address", "size"):
                    (root/name/("#"+key+"-cells")).write_bytes(struct.pack(">I", n))
            node = root/"chosen/framebuffer@0"
            node.mkdir(parents=True)
            (node/"compatible").write_bytes(b"private\0simple-framebuffer\0")
            a = root/"reserved-memory/splash_region"
            d = root/"soc/disp_rdump_region@123"
            a.mkdir()
            d.mkdir()
            start = 3574595584
            (a/"reg").write_bytes(struct.pack(">QQ", start, 43 << 20))

            def run():
                return subprocess.run(["sh", "-c", PROBE.replace("/sys/firmware/devicetree/base", ".")],
                                      cwd=root, text=True, capture_output=True)
            for offset, state in ((0, "same"), (1, "inside"), (-1, "overlap"), (43 << 20, "separate")):
                (d/"reg").write_bytes(struct.pack(">II", start+offset, 8 << 20))
                result = run()
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stdout, f"45088768 8388608 {state} 1\n")
                self.assertEqual(analyze(result.stdout.strip())["dump_contained"], offset in (0, 1))
            (d/"reg").write_bytes(bytes(16))
            self.assertNotEqual(run().returncode, 0)
            (d/"reg").write_bytes(struct.pack(">II", start, 8 << 20))
            (root/"soc/disp_rdump_region").mkdir()
            self.assertNotEqual(run().returncode, 0)

    def test_reject_extra_fields(self):
        for text in ("1 2 inside 0", "100 10 same 0 raw", "1 4294967296 same 0"):
            with self.assertRaises(ValueError):
                analyze(text)


class RetainedSplashTests(unittest.TestCase):
    def test_abi(self):
        from target.splash_contract import compare
        old = dict(required={"memblock_free": 10, "other": 20}, exported={"sym": 30})
        new = dict(required={"other": 20}, exported={"sym": 30})
        compare(old, new)
        for changed in (old, dict(new, required={}), dict(new, required={"other": 25}),
                        dict(new, exported={"sym": 31})):
            with self.assertRaises(ValueError):
                compare(old, changed)
        with self.assertRaises(ValueError):
            compare(new, new)

    def test_source_guard(self):
        from target.retain_splash import patch
        with self.assertRaises(ValueError):
            patch(b"unreviewed source")

    def test_records(self):
        from rehearse import record
        layout, contract = record("splash-layout"), record("splash-contract")
        self.assertEqual(layout, analyze("45088768 8388608 same 0"))
        self.assertEqual(layout["splash_bytes"], record("display-status")["splash_bytes"])
        self.assertEqual(contract["modeled_release_bytes"], layout["splash_bytes"]-layout["dump_bytes"])
        self.assertEqual(contract["removed_imports"], ["memblock_free"])
        self.assertFalse(contract["actual_release_observed"] or contract["physical_display_verified"])
        before, after = record("panel-build"), record("panel-retained-build")
        self.assertEqual(before["target_imports"], after["target_imports"]+1)
        self.assertEqual(before["target_modules"], after["target_modules"])
        self.assertNotEqual(before["module_sha256"], after["module_sha256"])
        lab = record("panel-retained-lab")
        self.assertEqual(lab["module_sha256"], after["module_sha256"])
        self.assertTrue(lab["virtual_hardware"])
        for field in ("memblock_free_imported", "physical_binding_verified", "physical_handoff_verified",
                      "flashable", "display_verified", "native_boot_verified"):
            self.assertIs(lab[field], False)
        for field in ("cases", "load_order"):
            self.assertEqual(lab[field], record("panel-suppliers")[field])
