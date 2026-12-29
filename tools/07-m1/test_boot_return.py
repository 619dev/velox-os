"""Synthetic branch fixtures only. No firmware or phone is required."""
import struct
import unittest

from rehearse import record
from target.boot_return import audit, paths


def jump(pc, target):
    return 0x14000000 | (((target-pc)//4) & 0x3ffffff)


class BootReturnTests(unittest.TestCase):
    def test_command_order_and_no_second_reply(self):
        image = bytearray(0x29000)
        for pc, target in ((0x25c7c, 0x25c8c), (0x25c8c, 0x25c90),
                           (0x25c90, 0x25c54), (0x25c54, 0x28964), (0x25c50, 0x25c54)):
            struct.pack_into("<I", image, pc, jump(pc, target))
        self.assertEqual(paths(image, 0x25c7c, {}), {("OKAY", "BootLinux", "command_return")})
        self.assertEqual(paths(image, 0x25c50, {}), {("FAIL", "command_return")})
        struct.pack_into("<I", image, 0x25c90, jump(0x25c90, 0x25c7c))
        self.assertRaises(ValueError, paths, image, 0x25c7c, {})

    def test_ordinary_paths_remain_conditional(self):
        image = bytearray(0xf000)
        struct.pack_into("<I", image, 0xee58, 0x54000281)
        struct.pack_into("<II", image, 0xeeb0, 0xb7f80493, jump(0xeeb4, 0xeef0))
        struct.pack_into("<I", image, 0xef40, jump(0xef40, 0xef7c))
        self.assertEqual(paths(image, 0xee58, {}), {("policy_path",), ("spin",), ("fastboot_call",)})
        self.assertEqual(paths(image, 0xee58, {0xee58: False}), {("policy_path",)})
        self.assertEqual(paths(image, 0xee58, {0xee58: True, 0xeeb0: True}), {("spin",)})
        self.assertEqual(paths(image, 0xee58, {0xee58: True, 0xeeb0: False}), {("fastboot_call",)})

    def test_unreviewed_exit(self):
        for op in (0xd61f0100, 0xd63f0100, 0xd65f03c0, jump(0x25c90, 0x1000)):
            image = bytearray(0x29000)
            struct.pack_into("<I", image, 0x25c90, op)
            self.assertRaises(ValueError, paths, image, 0x25c90, {})
        self.assertRaises(ValueError, audit, image)

    def test_report_does_not_promote_reply_to_boot_or_recovery(self):
        report = record("download")["return_paths"]
        for key in ("incomplete", "over_limit", "load_error"):
            self.assertEqual(report["command"][key], ["FAIL", "command_return"])
        self.assertEqual(report["command"]["boot_linux_returns"], ["OKAY", "BootLinux", "command_return"])
        self.assertEqual(report["ordinary"]["boot_linux_returns"],
                         [["BootLinux"] + path for path in report["ordinary"]["load_error"]])
        self.assertTrue(report["assumes_calls_return"])
        for key in ("reply_delivery_verified", "independent_recovery_verified", "kernel_entry_verified"):
            self.assertIs(report[key], False)
