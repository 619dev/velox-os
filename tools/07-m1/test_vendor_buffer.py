# SPDX-License-Identifier: AGPL-3.0-only
import shlex
import subprocess
import unittest

from boot_storage import CONTROLLER, ROOT
from rehearse import record
from vendor_buffer import PREFIX, UFS_BLOCK, replay
from vendor_sample import comparison, observe


class BufferTests(unittest.TestCase):
    def test_every_single_byte_change(self):
        for size in (512, 4096):
            original = PREFIX + bytes([0xa5]) * (size-26)
            self.assertEqual(replay(size, original), original)
            for i in range(size):
                changed = bytearray(original)
                changed[i] ^= 1
                self.assertEqual(replay(size, bytes(changed)), original if i < 26 else bytes(changed))

    def test_partial_read_and_failure(self):
        model = record("vendor-io")["buffer_model"]
        self.assertFalse(model["runtime_buffer_verified"])
        self.assertEqual(model["ufs_candidate_block"], UFS_BLOCK)
        for size in (512, 4096):
            for length in (0, 1, 25, 26, 27, size-1):
                output = replay(size, bytes([0xaa])*length)
                self.assertEqual(output[:26], PREFIX)
                self.assertEqual(output[26:max(26, length)], bytes([0xaa])*max(0, length-26))
                self.assertEqual(output[max(26, length):], bytes(size-max(26, length)))
            case = model["synthetic_nonzero_tail"][str(size)]
            self.assertEqual(case["untouched_buffer_changes"], size-26)
        self.assertRaises(ValueError, replay, 8192, b"")
        self.assertRaises(ValueError, replay, 512, bytes(513))

    def test_phone_filter_with_local_synthetic_input(self):
        command = comparison("/dev/block/sda1", 4096)
        self.assertIn(f"bs=1 skip={1162*4096} count=26", command)
        # Execute only the aggregate filter. No block device or ADB required.
        pipeline = command.split(" | ", 1)[1]
        self.assertTrue(pipeline.startswith("od "))
        for data, expected in ((PREFIX, b"0"), (bytes(26), b"13"), (bytes([255])*26, b"26"),
                               (PREFIX[:13]+b"\0"+PREFIX[14:], b"1"), (PREFIX[:-1], None),
                               (PREFIX+b"x", None)):
            result = subprocess.run(["sh", "-c", pipeline], input=data, capture_output=True)
            self.assertEqual(result.returncode == 0, expected is not None)
            self.assertEqual(result.stdout.strip(), expected or b"")

    def test_one_block_filter_discloses_only_flags(self):
        for size in (512, 4096):
            cmd = comparison("/dev/block/sda1", size, check_tail=True)
            self.assertIn(f"bs={size} skip={UFS_BLOCK} count=1 ", cmd)
            pipeline = cmd.split(" | ", 1)[1]
            self.assertTrue(pipeline.startswith("od "))
            block = PREFIX + bytes(size-26)
            for data, flags in ((block, b"1 1"), (bytes(size), b"0 1"), (bytes([255])*size, b"0 0"),
                                (block[:-1]+b"x", b"1 0"), (PREFIX+b"x"+bytes(size-27), b"1 0"),
                                (block[:-1], None), (block+b"x", None)):
                result = subprocess.run(["sh", "-c", pipeline], input=data, capture_output=True)
                self.assertEqual(result.returncode == 0, flags is not None)
                self.assertEqual(result.stdout.strip(), flags or b"")
                if flags:
                    self.assertEqual(data == replay(size, b""), flags == b"1 1")
                    self.assertEqual(data == replay(size, data), flags.startswith(b"1"))
        self.assertRaises(ValueError, comparison, "/dev/block/sda1", 512, check_tail="yes")

    def test_reject_other_nodes(self):
        for path in ("/dev/block/sda", "/dev/block/sda1; echo", "/dev/block/by-name/boot_b"):
            self.assertRaises(ValueError, comparison, path, 4096)

    def test_identity_before_and_after(self):
        props = {"ro.product.model": "PJD110", "ro.boot.slot_suffix": "_b",
                 "ro.boot.bootdevice": CONTROLLER, "sys.boot_completed": "1",
                 "ro.build.fingerprint": record("receipt")["build"]}
        reads = []
        def fake(*args):
            if args == ("devices", "-l"):
                return "test device usb:1 transport_id:7"
            self.assertEqual(args[:3], ("-t", "7", "shell"))
            if args[3] == "getprop":
                return props[args[4]]
            cmd = shlex.split(args[3])[2]
            if cmd == comparison("/dev/block/sda1", 4096):
                reads.append(cmd)
                return "0"
            if cmd == comparison("/dev/block/sda1", 4096, check_tail=True):
                reads.append(cmd)
                return "0 1"
            return {"id -u": "0", "readlink -f /dev/block/by-name/oplusreserve1": "/dev/block/sda1",
                    "readlink -f /sys/class/block/sda1": ROOT+"/host0/target0:0:0/0:0:0:0/block/sda/sda1",
                    "grep -x PARTNAME=oplusreserve1 /sys/class/block/sda1/uevent": "PARTNAME=oplusreserve1",
                    "blockdev --getss /dev/block/sda1": "4096",
                    "blockdev --getsize64 /dev/block/sda1": "8388608"}[cmd]
        self.assertTrue(observe(fake)["matches"])
        self.assertEqual(len(reads), 1)
        self.assertEqual(observe(fake, check_tail=True), dict(prefix_matches=False, tail_all_zero=True))
        props["ro.boot.slot_suffix"] = "_a"
        self.assertRaises(ValueError, observe, fake)
        self.assertRaises(ValueError, observe, fake, check_tail=True)
        self.assertEqual(len(reads), 2)
