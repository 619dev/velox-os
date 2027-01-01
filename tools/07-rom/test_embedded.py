# SPDX-License-Identifier: AGPL-3.0-only
import gzip
import shlex
import subprocess
import unittest
from unittest.mock import patch

from embedded_check import geometry, check_config
import recovery_pending as pending


class RecoveryStateTests(unittest.TestCase):
    def shell(self, data):
        def execute(command):
            script = shlex.split(command)[2]
            self.assertTrue(script.startswith(pending.IDENTITY))
            script = script[len(pending.IDENTITY):].replace(' "$node"', '')
            return subprocess.check_output(["sh", "-c", script], input=data).decode().strip()
        return execute

    def check(self, method, data):
        with patch.object(pending, "usb_shell", return_value=self.shell(data)), \
                patch.object(pending, "check_identity"):
            return method()

    def test_fields(self):
        for i in (0, 31, 32, 63, 64, 831, 832, 863, 864, 2047):
            data = bytearray(2048)
            data[i] = 1
            self.assertEqual(self.check(pending.observe, data),
                             dict(command_zero=i >= 32, recovery_zero=not 64 <= i < 832,
                                  stage_zero=not 832 <= i < 864))

    def test_command_categories(self):
        for value, expected in ((b"boot-recovery", "boot-recovery"), (b"bootloader", "bootloader"),
                                (b"bootonce-bootloader", "bootonce-bootloader"), (b"boot-rescue", "boot-rescue"),
                                (b"boot-fastboot", "boot-fastboot"), (b"bootloader!", "other"),
                                (b"\0residual", "empty"), (b"other input", "other"),
                                (b"\xff"*32, "other")):
            self.assertEqual(self.check(pending.classify_command, value.ljust(32, b"\0")), expected)

    def test_short_read(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self.check(pending.observe, bytes(2047))


class EmbeddedTests(unittest.TestCase):
    def test_geometry(self):
        span = {"fallback": (0x80000, 0x5600000)}
        args = (17275870, 3430657, 1346, 924349, span)
        self.assertEqual(geometry(63832064, *args)["fallback"]["kernel_headroom_bytes"], 3006464)
        with self.assertRaises(ValueError):
            geometry(63832064 + 3006465, *args)

    def test_required_config(self):
        config = (b'CONFIG_INITRAMFS_SOURCE="/work/recovery.cpio.zst"\n'
                  b'CONFIG_INITRAMFS_FORCE=y\nCONFIG_RD_ZSTD=y\n')
        def wrap(raw):
            return b"IKCFG_ST" + gzip.compress(raw) + b"IKCFG_ED"
        check_config(wrap(config))
        for wrong in (config.replace(b"FORCE=y", b"FORCE=n"), config+b"rdinit=/other"):
            with self.assertRaises(ValueError):
                check_config(wrap(wrong))
