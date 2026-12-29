import unittest
from unittest.mock import patch

from rehearse import record
from target.bindings import observe


class BindingTests(unittest.TestCase):
    def setUp(self):
        self.props = {"ro.product.model": "PJD110", "ro.crdroid.device": "waffle",
                      "ro.build.fingerprint": record("receipt")["build"], "ro.boot.slot_suffix": "_b",
                      "sys.boot_completed": "1", "ro.bootmode": "normal", "ro.boot.dtb_idx": "2",
                      "ro.boot.dtbo_idx": "11", "ro.boot.prjname": "22825"}
        self.link = "../../../../bus/platform/drivers/msm-dwc3"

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
        self.assertIn('readlink -f "$d/of_node"', args[3])
        return self.link if 'ssusb@a600000" ]' in args[3] else ""

    def test_filtered(self):
        data = observe(self.run_adb)
        self.assertEqual(data["drivers"]["controller"], "msm-dwc3")
        self.assertIsNone(data["drivers"]["switch"])
        self.assertNotIn("private", str(data))

    def test_ambiguous(self):
        self.link += "\n" + self.link
        self.assertRaises(ValueError, observe, self.run_adb)

    def test_wrong_board(self):
        with patch.dict(self.props, {"ro.boot.dtbo_idx": "7"}):
            self.assertRaises(ValueError, observe, self.run_adb)
