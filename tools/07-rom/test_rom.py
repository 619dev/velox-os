# SPDX-License-Identifier: AGPL-3.0-only
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import recovery_config
import zipfile

import audit
import payload
import rom
from payload import field, selected, sha
from verify_rom import ranges, replay


class TrustInputs(unittest.TestCase):
    def bundle(self, contents):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as z:
            for i, entry in enumerate(contents):
                z.writestr(str(i), entry)
        return data

    @patch("recovery_config.public", side_effect=lambda c: c)
    @patch("recovery_config.certificate", side_effect=lambda c: c)
    def test_exact_set(self, *_):
        expected = [b"stock", b"engineering"]
        recovery_config.check_bundle(self.bundle(expected[::-1]), expected)
        for wrong in ([b"stock"], [b"stock", b"stock"], [b"stock", b"other"],
                      expected + [b"other"]):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                recovery_config.check_bundle(self.bundle(wrong), expected)


class FullUpdate(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name) / "part.img"
        self.raw = b"Velox OS" * (payload.CHUNK // 8) + bytes(4096)
        self.path.write_bytes(self.raw)
        out = io.BytesIO()
        self.part = field(1, "system") + payload.replacement(self.path, out)
        self.blobs = out.getvalue()

    def apply(self, part, blobs, raw):
        return replay(io.BytesIO(blobs), field(13, part),
                      {"system": {"sha256": sha(raw).hexdigest()}}, sha())

    def test_split_image(self):
        self.assertEqual(self.apply(self.part, self.blobs, self.raw), (len(self.blobs), 2))

    def test_corrupted_compressed_data(self):
        with self.assertRaisesRegex(ValueError, "digest"):
            self.apply(self.part, bytes(len(self.blobs)), self.raw)

    def test_changed_target(self):
        with self.assertRaisesRegex(ValueError, "readback"):
            self.apply(self.part, self.blobs, b"wrong")

    def test_reject_postinstall(self):
        with self.assertRaisesRegex(ValueError, "postinstall"):
            self.apply(self.part + field(2, 1), self.blobs, self.raw)

    def test_missing_extent(self):
        with self.assertRaisesRegex(ValueError, "coverage"):
            self.apply(field(1, "system") + field(7, selected(self.part, {7: 2})[7]), b"", self.raw)

    def test_unaligned(self):
        self.path.write_bytes(b"x")
        with self.assertRaisesRegex(ValueError, "unaligned"):
            payload.replacement(self.path, io.BytesIO())

    def test_dynamic_bounds(self):
        names = "odm product system system_dlkm system_ext vendor vendor_dlkm".split()
        inner = field(1, "qti_dynamic_partitions") + field(2, 7 * 4096)
        raw = field(1, inner + b"".join(field(3, n) for n in names)) + field(2, 1)
        sizes = {name: {"size": 4096} for name in names}
        self.assertEqual(audit.group_size(raw, sizes)["group_image_bytes"], 7 * 4096)
        sizes["system"]["size"] += 4096
        with self.assertRaisesRegex(ValueError, "overflow"):
            audit.group_size(raw, sizes)

    def test_metadata_offsets(self):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as z:
            z.writestr("payload.bin", bytes(1024))
            z.writestr(rom.PROPS, b"test")
            rom.directory(z, {14: 1783099710, 18: b"2026-06-01"}, 300)
        with zipfile.ZipFile(data) as z:
            ranges(z, 300)
            with self.assertRaisesRegex(ValueError, "offsets"):
                ranges(z, 301)


if __name__ == "__main__":
    unittest.main()
