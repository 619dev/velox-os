# SPDX-License-Identifier: AGPL-3.0-only
import struct
import unittest

from builtin.check import digest
from target.entry_payload import pack, extract, headroom, check_command
from target.image_v4 import encode, trial_args, trial_payload
from test_image_v4 import image, flip


class EntryPayload(unittest.TestCase):
    token = "ab" * 16

    def test_packed_boundaries(self):
        kernel = image()
        plain = encode(kernel, 123)
        n = len(plain)
        stock = plain + b"AVB0" + bytes(252) + struct.pack(">4sIIQQQ28x", b"AVBf", 1, 0, n, n, 256)
        original = dict(size=len(stock), sha256=digest(stock))
        report = dict(kernel_bytes=len(kernel), kernel_sha256=digest(kernel))
        fast = {"partition-size:boot_b": hex(len(stock)), "current-slot": "b", "product": "pineapple",
                "max-download-size": str(n), "unlocked": "yes", "is-userspace": "no"}
        self.assertEqual(pack(stock, kernel, report, fast, original)[0], plain)
        for key, value in (("current-slot", "a"), ("unlocked", "no"), ("max-download-size", str(n-1)),
                           ("partition-size:boot_b", hex(n)), ("is-userspace", "yes")):
            self.assertRaises(ValueError, pack, stock, kernel, report, {**fast, key: value}, original)
        self.assertRaises(ValueError, pack, flip(stock, 123), kernel, report, fast, original)
        self.assertRaises(ValueError, pack, stock, flip(kernel, 1234), report, fast, original)

    def test_runtime_overlap(self):
        self.assertEqual(headroom(100, 73728, 73828, 12, 73840)["kernel_headroom_bytes"], 0)
        self.assertRaises(ValueError, headroom, 100, 73728, 73827, 12, 73840)
        self.assertRaises(ValueError, headroom, 100, 73728, 73828, 13, 73840)

    def test_arguments(self):
        token = self.token
        plain = encode(image(), 123)
        kernel, args = extract(plain, token, "bootconfig", "init=/init panic=1", token, token)
        self.assertEqual(kernel, image())
        self.assertEqual(args, f"bootconfig VELOX_RUN={token} VELOX_USB={token} VELOX_RETURN={token} init=/init panic=1")
        builtin = "rdinit=/velox-init"
        log = f"Kernel command line: {builtin} {args}\n"
        check_command(log, builtin, args)
        for bad in (log + log, log.replace("VELOX_USB=", "X="), log.replace("panic=1", "panic=0")):
            self.assertRaises(ValueError, check_command, bad, builtin, args)
        tagged = trial_payload(plain, token, usb_id=token)
        self.assertRaises(ValueError, trial_args, flip(tagged, 97), plain, token, "ro", usb_id=token)
        self.assertRaises(ValueError, trial_payload, plain, token, usb_id="bad")
        self.assertRaises(ValueError, trial_payload, plain, token, usb_id=token, return_id=token, pmsg_id=token)
        for prefix, suffix in (("VELOX_USB=old", "ro"), ("ro", "VELOX_USB=old")):
            self.assertRaises(ValueError, extract, plain, token, prefix, suffix, token, token)
