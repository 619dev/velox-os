# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from target.phy import CONTROLLER, DRIVERS, MODULES, PROVIDERS, frontier, validate


class PhyEvidence(unittest.TestCase):
    prefix = ("Linux version 6.1.174-gf870a38a2536 test\nMachine model: linux,dummy-virt\n"
              "Load bootconfig: 232 bytes\nRun /velox-init as init process\n")

    def test_registration(self):
        lines = [self.prefix]
        for module in MODULES:
            lines.append(f"PHY /lib/modules/{module}.ko errno=0")
            if module in DRIVERS:
                lines.append(f"PHY {module.replace('-', '_')} platform:{DRIVERS[module]}")
        lines.extend("BTF_FILE " + m.replace("-", "_") for m in MODULES)
        lines.extend(["BTF_FILE vmlinux", "VELOX07 phy drivers registered", "reboot: Power down"])
        log = "\n".join(lines)
        validate(log, "stock", "phy")
        for bad in (log.replace(lines[1], ""), log.replace(lines[1], lines[3], 1),
                    log.replace("errno=0", "errno=2", 1), log + "\nPHY extra",
                    log.replace("BTF_FILE repeater\n", ""), log + "\nWARNING: fault",
                    log.replace("platform:eusb2-repeater", "platform:other")):
            with self.assertRaises(ValueError):
                validate(bad, "stock", "phy")
        with self.assertRaises(ValueError):
            validate(log, "stock", "providers")

    def test_control_needs_both_missing_symbols(self):
        log = self.prefix + ("Unknown symbol usb_add_repeater_dev (err -2)\n"
                             "Unknown symbol usb_remove_repeater_dev (err -2)\n"
                             "PHY /lib/modules/repeater-qti-pmic-eusb2.ko errno=2\n"
                             "VELOX07 phy dependency rejected\nreboot: Power down\n")
        validate(log, "stock", "orphan")
        with self.assertRaises(ValueError):
            validate(log.replace("usb_add_repeater_dev", "unrelated"), "stock", "orphan")

    def test_role_driver_requires_glink_and_logging(self):
        symbols = ("pmic_glink_register_client", "ipc_log_context_create",
                   "ipc_log_context_destroy", "pmic_glink_unregister_client",
                   "ipc_log_string", "pmic_glink_write")
        log = self.prefix + "".join(f"ucsi_glink: Unknown symbol {s} (err -2)\n" for s in symbols)
        log += ("PHY /lib/modules/ucsi_glink.ko errno=2\n"
                "VELOX07 role dependency rejected\nreboot: Power down\n")
        validate(log, "stock", "no-pmic")
        for bad in (log.replace("ipc_log_string", "other"), log.replace("errno=2", "errno=0"),
                    log + "PHY ucsi_glink platform:ucsi_glink\n"):
            with self.assertRaises(ValueError):
                validate(bad, "stock", "no-pmic")

    def role_lines(self):
        lines = [self.prefix]
        for module in MODULES + PROVIDERS:
            lines.append(f"PHY /lib/modules/{module}.ko errno=0")
            if module in DRIVERS:
                lines.append(f"PHY {module.replace('-', '_')} platform:{DRIVERS[module]}")
        lines += ["PHY pmic_glink platform:pmic_glink", "PHY ucsi_glink platform:ucsi_glink"]
        return lines

    def test_role_registration(self):
        lines = self.role_lines()
        lines.extend("BTF_FILE " + m.replace("-", "_") for m in MODULES + PROVIDERS)
        lines += ["BTF_FILE vmlinux", "VELOX07 phy drivers registered", "reboot: Power down"]
        log = "\n".join(lines)
        validate(log, "stock", "providers")
        for name in ("pmic_glink", "ucsi_glink"):
            with self.assertRaises(ValueError):
                validate(log.replace("platform:" + name, "platform:other"), "stock", "providers")

    def test_unbound_controller(self):
        lines = self.role_lines()
        for module in CONTROLLER:
            if module == "oplus_chg_v2":
                lines.append("find 60 oplus chg module")
            lines.append(f"PHY /lib/modules/{module}.ko errno=0")
        lines.extend(["PHY wcd_usbss_i2c i2c:wcd-usbss-i2c-driver",
                      "PHY dwc3_msm platform:msm-dwc3", "PHY unbound no-udc"])
        lines.extend("BTF_FILE " + m.replace("-", "_") for m in MODULES + PROVIDERS + CONTROLLER)
        lines += ["BTF_FILE vmlinux", "VELOX07 phy drivers registered", "reboot: Power down"]
        log = "\n".join(lines)
        validate(log, "stock", "controller")
        for marker in ("unbound no-udc", "platform:msm-dwc3", "i2c:wcd-usbss-i2c-driver",
                       "find 60", "oplus_chg_v2.ko errno=0", "BTF_FILE dwc3_msm"):
            with self.assertRaises(ValueError):
                validate(log.replace(marker, "missing"), "stock", "controller")

    def test_no_charger_stops_both_drivers(self):
        lines = self.role_lines()
        lines.extend(["wcd_usbss_i2c: Unknown symbol unregister_chg_glink_notifier (err -2)",
                      "wcd_usbss_i2c: Unknown symbol register_chg_glink_notifier (err -2)",
                      "PHY /lib/modules/wcd_usbss_i2c.ko errno=2",
                      "dwc3_msm: Unknown symbol wcd_usbss_switch_update (err -2)",
                      "dwc3_msm: Unknown symbol wcd_usbss_dpdm_switch_update (err -2)",
                      "PHY /lib/modules/dwc3-msm.ko errno=2",
                      "VELOX07 controller dependency rejected", "reboot: Power down"])
        log = "\n".join(lines)
        validate(log, "stock", "no-charger")
        for bad in (log.replace("errno=2", "errno=0"), log.replace("unregister_chg", "register_chg"),
                    log.replace("dwc3_msm:", "other:"), log + "\nPHY unbound no-udc"):
            with self.assertRaises(ValueError):
                validate(bad, "stock", "no-charger")

    def test_controller_dependency(self):
        exports = {"wcd_usbss_dpdm_switch_update": 1, "wcd_usbss_switch_update": 2}
        modules = {"dwc3_msm": dict(required=exports, exported={}),
                   "wcd_usbss_i2c": dict(exported=exports)}
        group = {m.replace("-", "_") for m in MODULES + PROVIDERS} | set(modules)
        self.assertEqual(frontier(modules, group)["remaining_including_controller"], 2)
        with self.assertRaises(ValueError):
            frontier(modules, group - {"wcd_usbss_i2c"})
