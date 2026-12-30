# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from rehearse import record
from target.phy import MODULES, PROVIDERS, SUPPLIERS, CONTROLLER, validate
from target.stages import CHECKS, header, plan


class BootStages(unittest.TestCase):
    def setUp(self):
        self.early = plan(MODULES, PROVIDERS, SUPPLIERS, CONTROLLER)
        self.bindings = record("crdroid-bindings")
        self.pins = record("crdroid-pins")
        self.audit = record("usb-resources")

    def test_order(self):
        self.assertEqual(len(self.early), 63)
        for source, consumer in (("qcom-pdc", "pinctrl-pineapple"),
                                 ("pinctrl-msm", "pinctrl-pineapple"),
                                 ("pinctrl-pineapple", "i2c-msm-geni"),
                                 ("pinctrl-pineapple", "phy-msm-ssusb-qmp"),
                                 ("msm_gpi", "i2c-msm-geni"), ("qcom_rpmh", "rpmh-regulator"),
                                 ("clk-rpmh", "phy-msm-ssusb-qmp"),
                                 ("qcom-spmi-pmic", "repeater-qti-pmic-eusb2"),
                                 ("repeater-qti-pmic-eusb2", "phy-msm-snps-eusb2")):
            self.assertLess(self.early.index(source), self.early.index(consumer))
        generated = header(self.early, CONTROLLER, self.bindings, self.audit, self.pins)
        self.assertIn("/sys/module/msm_gpi", generated)
        self.assertNotIn("oplus_chg_v2", generated.split("late_files")[0])
        with self.assertRaises(ValueError):
            plan(MODULES, PROVIDERS, SUPPLIERS[1:], CONTROLLER)

    def test_wrong_pin_data(self):
        for field, name, bad in (("driver_modules", "tlmm", "pinctrl_msm"),
                                 ("modules", "qcom_pdc", "unknown"),
                                 ("drivers", "pdc", "../other")):
            pins = record("crdroid-pins")
            pins[field][name] = bad
            with self.assertRaises(ValueError):
                header(self.early, CONTROLLER, self.bindings, self.audit, pins)

    def test_wrong_routes(self):
        for key in ("interrupts", "states", "candidates"):
            audit = record("usb-resources")
            routes = audit["pin_routes"]
            if key == "interrupts":
                routes[key]["ss_phy_irq"]["path"] = routes["interrupt_parent"]
            elif key == "states":
                routes[key]["i2c"]["default"][0] = "/soc/wrong"
            else:
                routes[key]["tlmm"]["ancestor"] = True
            with self.assertRaises(ValueError):
                header(self.early, CONTROLLER, self.bindings, audit, self.pins)

    def test_wrong_board_data(self):
        for field, key, val in (("driver_modules", "gpi", "i2c_msm_geni"),
                                ("drivers", "smmu", "../other"), ("driver_modules", "hs", None)):
            data = record("crdroid-bindings")
            data[field][key] = val
            with self.assertRaises(ValueError):
                header(self.early, CONTROLLER, data, self.audit, self.pins)
        self.audit["resources"]["switch_bus"]["dmas"]["rx"][0]["path"] = "/soc/other"
        with self.assertRaises(ValueError):
            header(self.early, CONTROLLER, self.bindings, self.audit, self.pins)

    def test_stop_before_charging(self):
        lines = ["Linux version 6.1.174-velox-target test", "Machine model: linux,dummy-virt",
                 "Load bootconfig: 232 bytes", "Run /velox-init as init process"]
        lines.extend(f"PHY /lib/modules/{m}.ko errno=0" for m in self.early)
        lines.extend("WAIT " + k for k in CHECKS)
        lines.extend(["VELOX07 stopped before charger", "reboot: Power down"])
        log = "\n".join(lines)
        validate(log, "target", "wait-board")
        for bad in (log.replace("WAIT gcc", "WAIT hs"), log.replace("msm_gpi.ko", "other.ko"),
                    log + "\nPHY /lib/modules/oplus_chg_v2.ko errno=0", log + "\nkernel_fw_update_init"):
            with self.assertRaises(ValueError):
                validate(bad, "target", "wait-board")

    @unittest.skipUnless(shutil.which("cc"), "requires a host C compiler")
    def test_real_link_walker_on_fixture(self):
        include = Path(__file__).resolve().parents[2] / "platform/oneplus12/ram"
        source = """
#define _GNU_SOURCE
#include "bound_link.h"
int main(void) {
    const struct link_check check = {"fixture", "driver", "node", "owner"};
    return bound_link(&check) ? 0 : 1;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["cc", "-I", str(include), "-x", "c", "-", "-o", "check"],
                           input=source, text=True, cwd=root, check=True)
            for name in ("driver", "node", "owner", "other", "device"):
                (root / name).mkdir()
            for path, target in (("driver/module", "owner"), ("driver/dev", "device"),
                                 ("device/driver", "driver"), ("device/of_node", "node")):
                (root / path).symlink_to("../" + target)

            def result():
                return subprocess.run(["./check"], cwd=root).returncode

            self.assertEqual(result(), 0)
            for path in ("driver/module", "device/driver", "device/of_node"):
                link = root / path
                original = link.readlink()
                link.unlink()
                self.assertEqual(result(), 1)
                link.symlink_to("../other")
                self.assertEqual(result(), 1)
                link.unlink()
                link.symlink_to(original)
            (root / "driver/duplicate").symlink_to("../device")
            self.assertEqual(result(), 1)
