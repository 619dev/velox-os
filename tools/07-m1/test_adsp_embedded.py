# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from rehearse import record
from target.adsp_embedded import space


class EmbeddedAdsp(unittest.TestCase):
    def test_windows(self):
        measured = record("initrd-range")
        for image in record("dispatch")["images"].values():
            layout = space(image["runtime_bytes"], measured)
            self.assertEqual(layout["dynamic_256m"], image["headroom_bytes"])
            limit = image["runtime_bytes"] + layout["fallback"]
            self.assertEqual(space(limit, measured)["fallback"], 0)
            self.assertEqual(space(limit+1, measured)["fallback"], -1)
        for change in (dict(slot="a"), dict(initrd_bytes=0), dict(end_margin_bytes=3809)):
            self.assertRaises(ValueError, space, 1, measured | change)

    def test_embedded_replay(self):
        info = record("adsp-embedded")
        self.assertTrue(info["virtual_hardware"])
        self.assertTrue(info["external_archive_unchanged_in_full"])
        self.assertEqual(info["headroom_bytes"], space(info["memory_bytes"], record("initrd-range")))
        self.assertGreater(info["headroom_bytes"]["fallback"], 0)
        self.assertGreater(info["memory_bytes"], info["kernel_bytes"])
        self.assertEqual(info["kernel_bytes"] - record("strict-target")["kernel_bytes"],
                         info["extra_kernel_bytes"])
        self.assertEqual(info["archive"]["files"], 56)
        self.assertGreater(info["archive"]["archive_bytes"], sum(
            image["load_bytes"] for image in record("adsp-firmware")["images"].values()))
        self.assertLess(info["archive"]["compressed_bytes"], info["kernel_bytes"])
        controls = record("adsp-lab")["cases"]
        self.assertEqual(info["full"], controls["full"])
        self.assertEqual(info["damaged_overlay"], controls["damaged"])
        for key in ("physical_placement_verified", "firmware_authentication_verified", "adsp_started",
                    "native_boot_verified", "image_exported"):
            self.assertIs(info[key], False)
