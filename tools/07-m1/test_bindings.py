import unittest
from unittest.mock import patch

from rehearse import record
from target.bindings import NODES, binding, observe


class BindingTests(unittest.TestCase):
    def setUp(self):
        self.props = {"ro.product.model": "PJD110", "ro.crdroid.device": "waffle",
                      "ro.build.fingerprint": record("receipt")["build"], "ro.boot.slot_suffix": "_b",
                      "sys.boot_completed": "1", "ro.bootmode": "normal", "ro.boot.dtb_idx": "2",
                      "ro.boot.dtbo_idx": "11", "ro.boot.prjname": "22825"}
        self.link = ("../../../devices/platform/soc/a600000.ssusb|"
                     "../../../../firmware/devicetree/base/soc/ssusb@a600000|"
                     "../../../../bus/platform/drivers/msm-dwc3|../../../../module/dwc3_msm")

    def run_adb(self, *args):
        if args == ("devices", "-l"):
            return "private device usb:1 transport_id:7"
        self.assertEqual(args[:3], ("-t", "7", "shell"))
        if args[3] == "getprop":
            return self.props[args[4]]
        if args[3:] == ("uname", "-r"):
            return record("usb")["kernel"]
        if args[3].startswith("if [ -d /sys/module/"):
            return "visible"
        self.assertIn('readlink "$d/of_node"', args[3])
        return self.link if '/devices/a600000.*' in args[3] else ""

    def test_pins_only(self):
        calls = []

        def query(*args):
            if args[:3] == ("-t", "7", "shell"):
                calls.append(args[3])
            return self.run_adb(*args)

        data = observe(query, pins=True)
        self.assertEqual(set(data["drivers"]), {"pdc", "tlmm"})
        self.assertEqual(data["modules"], record("crdroid-pins")["modules"])
        paths = [s.split("/devices/")[1].split(";")[0] for s in calls if s.startswith("for d")]
        self.assertEqual(paths, ["b220000.*", "f000000.*"])
        self.assertFalse(any("su " in s or ">" in s.replace("2>/dev/null", "") for s in calls))

    def test_filtered(self):
        data = observe(self.run_adb)
        self.assertEqual(data["drivers"]["controller"], "msm-dwc3")
        self.assertIsNone(data["drivers"]["switch"])
        self.assertNotIn("private", str(data))

    def test_raw_links(self):
        bus, _, path = NODES["controller"]
        self.assertEqual(binding(self.link, bus, path), ("msm-dwc3", "dwc3_msm"))
        self.assertEqual(binding(self.link, bus, NODES["core"][2]), (None, None))
        self.assertEqual(binding(self.link.rsplit("|", 1)[0] + "|", bus, path), ("msm-dwc3", None))
        for bad in ("bus/platform/drivers/other/extra", "bus/i2c/drivers/example"):
            self.assertRaises(ValueError, binding, self.link.replace("bus/platform/drivers/msm-dwc3", bad),
                              bus, path)

    def test_recorded_bindings(self):
        data = record("crdroid-bindings")
        self.assertEqual(set(data["drivers"]), set(NODES))
        self.assertTrue(all(data["drivers"].values()))
        self.assertFalse(data["native_boot_verified"])
        resources = record("usb-resources")
        dma = resources["resources"]["switch_bus"]["dmas"]
        for name in ("rx", "tx"):
            self.assertEqual(dma[name][0]["path"], NODES["gpi"][2])
        for key in ("gcc", "tcsr", "i2c", "gpi", "smmu"):
            self.assertEqual(resources["candidates"][NODES[key][2]]["module"], data["driver_modules"][key])

    def test_ambiguous(self):
        self.link += "\n" + self.link
        self.assertRaises(ValueError, observe, self.run_adb)

    def test_wrong_board(self):
        with patch.dict(self.props, {"ro.boot.dtbo_idx": "7"}):
            self.assertRaises(ValueError, observe, self.run_adb)
