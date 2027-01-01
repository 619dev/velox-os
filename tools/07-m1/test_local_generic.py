# SPDX-License-Identifier: AGPL-3.0-only
import io
import os
import struct
import unittest
from unittest.mock import patch

from local_generic import isolate, validate
from rehearse import record
from target.entry_ram import inert_archive
from target.generic_lab import expanded_config, receive, unpacked
from test_boot_overlay import vendor


class LocalGeneric(unittest.TestCase):
    def test_archive_paths(self):
        validate(inert_archive(8192, 32))
        for path in (b"other", b"other/item"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                validate(vendor([(path, 0o010600 if path == b"other" else 0o100644, 0)]))
        self.assertRaises(ValueError, validate, vendor([(b"alias", 0o120755, 2),
                                                       (b"alias/child", 0o100755, 2)]))

    @patch.dict(os.environ, {}, clear=True)
    @patch("local_generic.subprocess.check_output")
    def test_local_transport(self, context):
        cmd = ["docker", "run", "--rm", "--network", "none"]
        context.return_value = "ssh://remote"
        self.assertRaises(ValueError, isolate, cmd)
        context.return_value = "unix:///var/run/docker.sock"
        self.assertRaises(ValueError, isolate, cmd[:-1]+["host"])
        isolate(cmd)
        self.assertEqual(cmd[1:3], ["--host", context.return_value])
        self.assertIn("--read-only", cmd)
        self.assertIn("noexec", cmd[cmd.index("--tmpfs")+1])
        os.environ["DOCKER_HOST"] = "tcp://remote"
        self.assertRaises(ValueError, isolate, cmd)

    @patch("target.generic_lab.Path.read_text")
    def test_volatile_only(self, mounts):
        kernel = b"Velox PID 1 unavailable, refusing fallback"
        config = ('CONFIG_STATIC_USERMODEHELPER=y\nCONFIG_STATIC_USERMODEHELPER_PATH=""\n'
                  'CONFIG_RD_LZ4=y\nCONFIG_BLK_DEV_RAM=y\n# CONFIG_INITRAMFS_FORCE is not set')
        data = struct.pack("<II", 0x184c2102, 4)+bytes(4088)
        mounts.return_value = "tmpfs /tmp tmpfs rw,noexec 0 0"
        self.assertEqual(receive(io.BytesIO(data), kernel, config, 12), data)
        for bad in (data[:-1], data+b"x", data[:-1]+b"x", bytes(4096)):
            self.assertRaises(ValueError, receive, io.BytesIO(bad), kernel, config, 12)
        self.assertRaises(ValueError, receive, io.BytesIO(data), kernel, "", 12)
        self.assertRaises(ValueError, receive, io.BytesIO(data), b"", config, 12)
        mounts.return_value = "tmpfs /tmp tmpfs rw 0 0"
        self.assertRaises(ValueError, receive, io.BytesIO(data), kernel, config, 12)

    def test_refuse_legacy_initrd(self):
        good = ("Trying to unpack rootfs image as initramfs...\nFreeing initrd memory: 20220K\n"
                "Run /velox-init as init process")
        unpacked(good)
        for bad in ("rootfs image is not initramfs", "Run /init as init process", "/initrd.image",
                    "Initramfs unpacking failed", "Velox PID 1 unavailable"):
            self.assertRaises(ValueError, unpacked, good+"\n"+bad)

    def test_config(self):
        raw = b"".join((b"item%02d=" % i).ljust(29+(i == 0), b"v")+b"\n" for i in range(11))
        original = raw+struct.pack("<II", len(raw), sum(raw))+b"#BOOTCONFIG\n"
        observed = record("boot-identity")
        xbc = expanded_config(original, observed, 1346)
        self.assertEqual(len(xbc), 1346)
        self.assertEqual(struct.unpack("<II", xbc[-20:-12]), (1326, sum(xbc[:-20])))
        rendered = [key+b' = "'+value+b'"' for key, value in
                    (line.split(b"=") for line in xbc[:-20].rstrip().splitlines())]
        self.assertEqual((len(rendered), max(map(len, rendered)), sum(map(len, rendered))+len(rendered)),
                         (39, 54, 1477))
        self.assertRaises(ValueError, expanded_config, original, observed, 1345)

    def test_report(self):
        data = record("panel-local-generic")
        baseline = record("panel-memory")
        self.assertEqual(data["kernel_sha256"], baseline["kernel_sha256"])
        self.assertFalse(data["synthetic_generic"] or data["phone_contacted"] or data["flashable"]
                         or data["native_boot_verified"])
        self.assertEqual(set(data["cases"]), set(baseline["cases"]) | {"expanded-config"})
        for name, item in data["cases"].items():
            ref = baseline["cases"].get(name, baseline["cases"]["full-command"])
            self.assertEqual(item["outcome"], ref["outcome"])
            self.assertTrue(item["initramfs_unpacked"])
            self.assertEqual(item["sole_init"], "/velox-init")
            self.assertEqual(item["external_padding_bytes"], 0 if name == "expanded-config" else 995)
