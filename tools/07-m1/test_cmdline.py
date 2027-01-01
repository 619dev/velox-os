# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from rehearse import record
from target.cmdline import CAPACITY, audit, merge, vendor_args, verify_guest
from target.image_v4 import encode, trial_args, trial_payload
from test_image_v4 import image


RUN = "a1" * 16
VENDOR = "sysctl.kernel.firmware_config.force_sysfs_fallback=1 bootconfig"
SUFFIX = "loglevel=6 init=/init ro panic=1"
TOKEN = "VELOX_RUN=" + RUN


class CommandLine(unittest.TestCase):
    def test_header_order(self):
        plain = encode(image(), 1)
        tagged = trial_payload(plain, RUN)
        actual = trial_args(tagged, plain, RUN, VENDOR, SUFFIX)
        self.assertEqual(actual.split(), VENDOR.split() + [TOKEN] + SUFFIX.split())
        for bad in ("-- init", TOKEN, "ro\n", "ro\0"):
            self.assertRaises(ValueError, trial_args, tagged, plain, RUN, VENDOR, bad)

    def test_panel_profile(self):
        plain = encode(image(), 1)
        tagged = trial_payload(plain, RUN, panel_id=RUN)
        args = trial_args(tagged, plain, RUN, VENDOR, SUFFIX, panel_id=RUN)
        self.assertEqual(args.split(), VENDOR.split() + [TOKEN, "VELOX_PANEL="+RUN] + SUFFIX.split())
        for extra in (dict(usb_id=RUN), dict(return_id=RUN), dict(pmsg_id=RUN)):
            self.assertRaises(ValueError, trial_payload, plain, RUN, panel_id=RUN, **extra)
        self.assertRaises(ValueError, trial_payload, plain, RUN, panel_id="f"*32)
        self.assertRaises(ValueError, trial_args, tagged, plain, RUN, VENDOR)
        self.assertRaises(ValueError, trial_args, tagged, plain, RUN, VENDOR, "VELOX_PANEL="+RUN, panel_id=RUN)

    def test_termination_and_capacity(self):
        vendor = bytes(28) + b"x"*2047 + b"\0"
        boot = b"y"*1535 + b"\0"
        prefix = vendor_args(vendor)
        self.assertEqual(len(merge(prefix, boot, "")) + 1, CAPACITY)
        self.assertRaises(ValueError, merge, prefix+"x", boot, "")
        self.assertRaises(ValueError, merge, prefix, b"y"*1536, "")
        self.assertRaises(ValueError, vendor_args, vendor[:-1]+b"x")
        self.assertRaises(ValueError, vendor_args, vendor[:-1])

    def test_kernel_observation(self):
        def log(*args):
            return ("[0] Kernel command line: rdinit=/velox-init " + " ".join(args) + "\n").encode()
        correct = log(VENDOR, TOKEN, SUFFIX)
        verify_guest(correct, RUN)
        verify_guest(log(VENDOR, SUFFIX), None)
        self.assertRaises(ValueError, verify_guest, correct, None)
        for bad in (log(VENDOR, SUFFIX, TOKEN), log(VENDOR, SUFFIX), correct*2, b"",
                    log(VENDOR, TOKEN, SUFFIX, "panic=0"), log(VENDOR, TOKEN, SUFFIX, "rdinit=/missing"),
                    log(VENDOR, TOKEN, SUFFIX, "--"),
                    log(TOKEN, VENDOR, TOKEN, SUFFIX), log(VENDOR, TOKEN+"a", SUFFIX)):
            self.assertRaises(ValueError, verify_guest, bad, RUN)

    def test_unknown_firmware(self):
        self.assertRaises(ValueError, audit, b"unknown")

    def test_observed_delivery(self):
        for case in record("direct").values():
            self.assertTrue(case["silent"]["guest_order_verified"])
        lost = record("direct")["board"]["dropped_label"]
        self.assertTrue(lost["dropped_label_rejected"])
        self.assertFalse(lost["run_id_matched"])
        self.assertEqual(lost["marker_count"], 1)
        self.assertFalse(record("download")["command_line"]["physical_forwarding_verified"])
