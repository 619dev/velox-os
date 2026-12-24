import unittest

from rehearse import compare_inventory, record
from usb_report import dependencies, kernel_settings, observe
import test_roundtrip


class UsbTests(unittest.TestCase):
    def setUp(self):
        base = test_roundtrip.RoundTrip()
        base.setUp()
        self.data = base.data
        self.data["properties"]["ro.crdroid.display.version"] = "v12.11-20260703"
        self.data["kernel"] = record("usb")["kernel"]

    def test_inventory(self):
        receipt = record("receipt")
        compare_inventory(self.data, self.data, receipt)
        self.assertRaises(ValueError, compare_inventory, self.data,
                          self.data | {"kernel": "other"}, receipt)
        self.assertRaises(ValueError, compare_inventory, self.data, self.data, receipt | {"slot": "_a"})

    def test_dependency_closure(self):
        graph = ["/lib/modules/dwc3-msm.ko: /lib/modules/phy.ko",
                 "phy.ko: common.ko", "other.ko: common.ko", "common.ko:", "ufs_qcom.ko:"]
        self.assertEqual(dependencies(graph, {"dwc3_msm", "other"}), {"dwc3_msm", "phy", "other", "common"})
        self.assertIn("ufs_qcom", dependencies(graph + ["more.ko: ufs_qcom.ko"], {"more"}))

    def test_invalid_graph(self):
        for graph in (["a.ko: b.ko"], ["a.ko: b.ko", "b.ko: a.ko"],
                      ["a.ko:", "a.ko:"], ["a.ko: ../b.ko"], ["a.ko"]):
            self.assertRaises(ValueError, dependencies, graph, {"a"})

    def test_wrong_kernel(self):
        self.assertRaises(ValueError, kernel_settings, b"Android", self.data["kernel"])

    def test_read_only(self):
        report = record("usb")
        observed = self.data["properties"].copy()
        observed.update({"sys.boot_completed": "1", "ro.bootmode": "normal"})
        commands = {("uname", "-r"): report["kernel"],
                    ("zcat /proc/config.gz | sha256sum",): report["config_sha256"] + "  -",
                    ("ls", "-1", "/sys/module"): "\n".join(report["vendor_usb_set"] + ["unrelated"])}

        def run(*args):
            if args == ("devices", "-l"):
                return "PRIVATE device usb:0-1 transport_id:12"
            self.assertEqual(args[:3], ("-t", "12", "shell"))
            return observed[args[4]] if args[3] == "getprop" else commands[args[3:]]

        offline = {k: v for k, v in report.items() if k not in
                   ("boot_completed", "boot_mode", "live_config_matches", "usb_set_not_in_sys_module")}
        self.assertEqual(observe(self.data, offline, run), report)
        for key, value in (("sys.boot_completed", "0"), ("ro.bootmode", "recovery"),
                           ("ro.boot.slot_suffix", "_a")):
            old = observed[key]
            observed[key] = value
            self.assertRaises(ValueError, observe, self.data, offline, run)
            observed[key] = old
        self.assertRaises(ValueError, observe, self.data, offline | {"config_sha256": "different"}, run)
        commands[("ls", "-1", "/sys/module")] = "unrelated"
        self.assertRaises(ValueError, observe, self.data, offline, run)

    def test_limits(self):
        report = record("usb")
        self.assertNotIn("ufs_qcom", report["vendor_usb_set"])
        self.assertTrue(report["recovery_list_includes_ufs"])
        self.assertFalse(report["storage_isolation_verified"])
        self.assertFalse(report["temporary_boot_verified"])
        self.assertFalse(record("rebuild")["independent_recovery_verified"])
