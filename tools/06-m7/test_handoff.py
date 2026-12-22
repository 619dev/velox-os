import hashlib
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "06-m6"))
from board import fixture
from handoff import preflight


class HandoffTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        images = {k: Path(k) for k in "AB"}
        self.hashes = {}
        for slot, path in images.items():
            data = slot.encode() * 1048576
            path.write_bytes(data)
            self.hashes[slot] = hashlib.sha256(data).hexdigest()
        self.ids = fixture(images)
        self.path = Path("gpt.raw")

    def test_both_roots(self):
        for i, slot in enumerate("AB", 1):
            number, stanza = preflight(self.path, slot, self.hashes[slot], "ttyS0")
            self.assertEqual(number, i)
            self.assertIn("root=PARTUUID=" + self.ids[slot], stanza)
            self.assertIn("console=ttyS0", stanza)

    def test_crc_and_truncation(self):
        original = self.path.read_bytes()
        for offset in (450, 512, 1024, -512, -1024):
            data = bytearray(original)
            data[offset] ^= 1
            self.path.write_bytes(data)
            with self.assertRaises(ValueError):
                preflight(self.path, "B", self.hashes["B"])
        self.path.write_bytes(original[:-1])
        with self.assertRaises(ValueError):
            preflight(self.path, "B", self.hashes["B"])

    def test_mismatched_root(self):
        with self.assertRaisesRegex(ValueError, "root digest"):
            preflight(self.path, "B", self.hashes["A"])

    def test_modified_partition(self):
        with self.path.open("r+b") as f:
            f.seek(2 * 1048576)
            f.write(b"x")
        with self.assertRaisesRegex(ValueError, "root digest"):
            preflight(self.path, "B", self.hashes["B"])

    def rewrite(self, field, value, both=True):
        data = bytearray(self.path.read_bytes())
        for header, entries in ((512, 1024), (len(data)-512, len(data)-33*512)):
            pos = entries + 128 + field
            data[pos:pos+len(value)] = value
            struct.pack_into("<I", data, header+88, zlib.crc32(data[entries:entries+16384]))
            struct.pack_into("<I", data, header+16, 0)
            struct.pack_into("<I", data, header+16, zlib.crc32(data[header:header+92]))
            if not both:
                break
        self.path.write_bytes(data)

    def test_conflicting_valid_tables(self):
        self.rewrite(16, b"x"*16, False)
        with self.assertRaisesRegex(ValueError, "conflicting GPT"):
            preflight(self.path, "B", self.hashes["B"])

    def test_overlap(self):
        self.rewrite(32, struct.pack("<Q", 2048))
        with self.assertRaisesRegex(ValueError, "root bounds"):
            preflight(self.path, "B", self.hashes["B"])

    def test_duplicate_guid(self):
        from uuid import UUID
        self.rewrite(16, UUID(self.ids["A"]).bytes_le)
        with self.assertRaisesRegex(ValueError, "invalid board"):
            preflight(self.path, "B", self.hashes["B"])


class BootFilesTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.boot = Path(tmp.name)
        self.pins = self.boot / "pins"
        self.dtb = self.boot / "board.dtb"
        self.dtb.write_bytes(struct.pack(">10I", 0xd00dfeed, 100, 56, 88, 40, 17, 16, 0, 12, 32)
                             + bytes(60))
        (self.boot / "Image").write_bytes(bytes(56) + b"ARM\x64")
        (self.boot / "initrd.img").write_bytes(b"test")
        self.record()

    def record(self):
        self.pins.write_text("".join(hashlib.sha256((self.boot / name).read_bytes()).hexdigest()
                                     + "  " + name + "\n"
                                     for name in ("Image", "initrd.img", "board.dtb")))

    def render(self):
        from handoff import with_dtb
        return with_dtb("  APPEND test", self.boot, self.pins)

    def test_changed_tree(self):
        self.assertIn("FDT /board.dtb", self.render())
        self.dtb.write_bytes(bytes(100))
        with self.assertRaisesRegex(ValueError, "boot digest"):
            self.render()
        self.record()
        with self.assertRaisesRegex(ValueError, "DTB header"):
            self.render()

    def test_missing_pin(self):
        self.pins.write_text(self.pins.read_text().splitlines()[0])
        with self.assertRaisesRegex(ValueError, "missing boot file"):
            self.render()

    def test_wrong_kernel(self):
        (self.boot / "Image").write_bytes(bytes(64))
        self.record()
        with self.assertRaisesRegex(ValueError, "ARM64 kernel"):
            self.render()
