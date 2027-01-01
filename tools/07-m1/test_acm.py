# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from acm.check import validate


class SerialReceipt(unittest.TestCase):
    nonce = "a" * 32
    prefix = ("Machine model: linux,dummy-virt\nLoad bootconfig: 232 bytes\n"
              "Run /velox-init as init process\n")
    usb = ("new high-speed USB device number 2 using dummy_hcd\n"
           "UDC configured busy\nttyACM0: USB ACM device\n")
    host = "HOST ttyACM0 VELOX07 worker-ready " + nonce + "\n"
    drop = "USB disconnect, device number 2\nUDC released\n"
    end = "VELOX07 acm verified\nreboot: Power down\n"

    def test_order_and_freshness(self):
        log = self.prefix + self.usb + self.host + self.drop + self.end
        validate(log, "normal", self.nonce)
        for bad in (log.replace(self.nonce, "b" * 32), log + self.host, log.replace("UDC released", ""),
                    log.replace("UDC configured busy", ""),
                    log.replace(self.drop, ""), log.replace(self.usb, ""),
                    self.prefix + self.usb + self.drop + self.host + self.end,
                    log + "Kernel panic", log + "Run /init as init process"):
            with self.assertRaises(ValueError):
                validate(bad, "normal", self.nonce)

    def test_failed_worker_must_not_enumerate(self):
        end = "VELOX07 reject exec\nreboot: Power down\n"
        validate(self.prefix + end, "missing", self.nonce)
        with self.assertRaises(ValueError):
            validate(self.prefix + self.usb + end, "missing", self.nonce)
