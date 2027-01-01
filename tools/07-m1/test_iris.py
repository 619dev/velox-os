# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import unittest

from rehearse import record
from target.iris import FILES, PANEL, validate


class IrisFirmware(unittest.TestCase):
    def test_pinned_firmware(self):
        root = Path(__file__).parent / "target"
        rows = (root / "iris.sha256").read_text().splitlines()
        self.assertEqual([row.split()[1] for row in rows], list(FILES))
        self.assertEqual(len(set(rows)), 6)
        self.assertEqual(PANEL, "pxlw_i7_panel_AA545_P_3_A0005_dsc_cmd.fw")
        report = record("iris")
        self.assertEqual(report["firmware_bytes"], sum(FILES.values()))
        self.assertTrue(report["virtual_hardware"])
        self.assertFalse(report["physical_display_verified"] or report["native_boot_verified"])

    def test_loader(self):
        for case, count, status in (("full", 6, 0), ("missing", 0, 2), ("damaged", 5, 74)):
            lines = ["Linux version 6.1.174-velox-target test", "Machine model: linux,dummy-virt",
                     "Run /velox-init as init process"]
            lines.extend(f"[1] VXIRIS matched {i}" for i in range(count))
            lines.extend([f"VXIRIS result {status}", "reboot: Power down"])
            log = "\n".join(lines)
            self.assertEqual(validate(log, case), record("iris")["cases"][case])
            for bad in (log+"\nKernel panic", log.replace("VXIRIS result", "VXIRIS other"),
                        log+"\nVXIRIS matched 0", log.replace("Power down", "restart")):
                self.assertRaises(ValueError, validate, bad, case)

    def test_combined(self):
        result = record("panel-iris")
        self.assertEqual(result["load_order"], record("panel-suppliers")["load_order"])
        self.assertTrue(result["probe_before_display"])
        self.assertFalse(result["display_verified"] or result["physical_binding_verified"]
                         or result["native_boot_verified"])
        for name, loaded, matched in (("selected", 66, 6), ("unbound", 65, 6), ("no-config", 64, 0)):
            case = result["cases"][name]
            self.assertEqual(case["loaded"], loaded)
            self.assertEqual(case["firmware_matched"], matched)
            self.assertEqual(case["registered"], 2 if name == "selected" else 0)
            self.assertTrue(case["powered_down"])

    def test_primary_only(self):
        from target.panel_lab import synthetic_primary, options
        from panel_args import patterns
        primary, secondary = patterns(record("panel-live")["selectors"], record("panel-modes"))
        value = synthetic_primary(primary)
        result = record("panel-primary")
        self.assertEqual(result["synthetic_selectors"], [value, ""])
        self.assertEqual(secondary, "")
        self.assertEqual(result["cases"], record("panel-iris")["cases"])
        self.assertTrue(result["virtual_hardware"])
        self.assertFalse(result["display_verified"] or result["physical_binding_verified"]
                         or result["native_boot_verified"])
        for key in ("parameter_matched", "secondary_matched"):
            self.assertTrue(result["cases"]["selected"][key])
        inputs = options(value, secondary)
        self.assertEqual(inputs["selected"], "msm_drm.dsi_display0="+value)
        self.assertEqual(len(set(inputs.values())), 4)
        self.assertEqual(record("panel-board")["cases"]["full-command"]["selector_bytes"],
                         len(inputs["selected"]))

    def test_missing_stops_before_display(self):
        from target.panel_lab import iris_result
        files = ["/provider.ko", "/iris_probe.ko", "/panel.ko"]
        log = """Linux version 6.1.174-velox-target test
Machine model: linux,dummy-virt
Load bootconfig: 232 bytes
Run /velox-init as init process
VXPANEL load /provider.ko 0
VXPANEL load /iris_probe.ko 2
VXPANEL rejected
reboot: Power down
"""
        self.assertEqual(iris_result(log, files, "no-config")["loaded"], 1)
        for bad in ("VXIRIS matched 0", "VXPANEL load /panel.ko 0"):
            self.assertRaises(ValueError, iris_result, log+bad, files, "no-config")

    def test_embedded_entry(self):
        proof = record("panel-embedded")
        self.assertTrue(proof["virtual_hardware"] and proof["synthetic_generic"])
        self.assertFalse(proof["external_test_overlay"] or proof["native_boot_verified"] or proof["display_verified"])
        self.assertEqual(proof["external_bytes"], record("initrd-range")["initrd_bytes"])
        self.assertGreater(proof["kernel_bytes"], record("strict-target")["kernel_bytes"])
        transport = proof["transport"]
        self.assertEqual(transport["payload_bytes"], 4096 + ((proof["kernel_bytes"] + 4095)//4096)*4096)
        self.assertLess(transport["payload_bytes"], transport["limit_bytes"])
        self.assertGreater(min(transport["gaps"].values()), 0)
        self.assertFalse(transport["bootloader_acceptance_verified"] or transport["physical_forwarding_verified"])
        for name, count in (("selected", 66), ("unbound", 65), ("missing-secondary", 0),
                            ("wrong-init", 0), ("driver-stall", 10)):
            case = proof["cases"][name]
            self.assertEqual(case["loaded"], count)
            self.assertEqual(case["firmware_matched"], 6 if count >= 65 else 0)
            self.assertTrue(case["terminal_psci_smc"] and case["powered_down"])
            self.assertEqual(case["qmp_reason"], "guest-shutdown")
            self.assertEqual(case["registered"], 2 if count == 66 else 0)

    def test_stalled_provider(self):
        from target.panel_lab import iris_result
        files = [f"/p{i}.ko" for i in range(10)] + [
            "/lib/modules/gh_arm_drv.ko", "/iris_probe.ko", "/panel.ko"]
        log = "\n".join(["Linux version 6.1.174-velox-target test",
                         "Machine model: linux,dummy-virt", "Load bootconfig: 331 bytes",
                         "[    2.100000] Run /velox-init as init process",
                         *["VXPANEL load "+name+" 0" for name in files[:10]],
                         "VXPANEL driver timeout", "VXPANEL rejected",
                         "[   12.100000] reboot: Power down"])
        result = iris_result(log, files, "driver-stall", config_bytes=331)
        self.assertEqual((result["loaded"], result["firmware_matched"], result["registered"]), (10, 0, 0))
        for bad in (log.replace("12.100000", "12.099999"), log.replace("12.100000", "22.100000"),
                    log.replace("driver timeout", "error"), log+"\nVXPANEL load /panel.ko 0",
                    log+"\nVXIRIS matched 0", log.replace("2.100000]", "unknown]")):
            self.assertRaises(ValueError, iris_result, bad, files, "driver-stall", config_bytes=331)

    def test_place_initrd_before_measuring(self):
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        from target.panel_split import place_initrd
        with TemporaryDirectory() as folder:
            path = Path(folder, "test.initrd")
            with patch("target.panel_split.Path", return_value=path), patch("target.direct.Path", return_value=path):
                for data in (b"first", b"second", b"third"):
                    _, _, start, end = place_initrd(record("window"), data)
                    self.assertEqual(end-start, len(data))
                    self.assertEqual(path.read_bytes(), data)
