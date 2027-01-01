# SPDX-License-Identifier: AGPL-3.0-only
import stat
import unittest

from boot_overlay import audit
from modified_init import decode, entries
from rehearse import record
from target.entry_ram import DEVICES, inert_archive, legacy_block


def vendor(extra=()):
    out = bytearray()
    for name, mode, size in [(b"lib", 0o40755, 0), (b"lib/modules", 0o40755, 0),
                             (b"lib/modules/modules.load", 0o100644, 1652),
                             (b"lib/modules/test.ko", 0o100644, 4), *extra, (b"TRAILER!!!", 0, 0)]:
        fields = (1, mode, 0, 0, 1, 0, size, 0, 0, 0, 0, len(name)+1, 0)
        out.extend(b"070701" + b"".join(b"%08x" % n for n in fields) + name + b"\0")
        out.extend(bytes(-len(out) % 4 + size))
        out.extend(bytes(-len(out) % 4))
    return bytes(out)


class BootOverlay(unittest.TestCase):
    def test_measured_block(self):
        proof = record("boot-overlay")
        sample = record("modified-init")
        raw = inert_archive(proof["generic_unpacked_bytes"], sample["init_bytes"])
        block = legacy_block(raw, sample["header"]["ramdisk_bytes"])
        self.assertEqual(len(block), proof["generic_compressed_bytes"])
        self.assertEqual(int.from_bytes(block[4:8], "little"), len(block)-8)
        self.assertEqual(decode(block), ("legacy-lz4", raw))
        meta = {}
        files = entries(raw, metadata=meta)
        self.assertEqual(files[b"init"][:2], (stat.S_IFREG | 0o755, sample["init_bytes"]))
        for key, dev in DEVICES.items():
            self.assertEqual(meta[key], (0, 0, 1, *dev))
        self.assertRaises(ValueError, decode, block, limit=len(raw)-1)
        self.assertRaises(ValueError, decode, block[:-1])
        self.assertRaises(ValueError, legacy_block, b"x"*len(raw), len(block))

    def test_overlay(self):
        raw = inert_archive(8192, 32)
        sample = {"init_bytes": 32}
        proof = audit(raw, vendor([(b"sys", 0o40755, 0)]), sample, ["test"])
        self.assertEqual(proof["shared_directories"], 1)
        for name, mode in [(b"init", 0o100755), (b"velox-init", 0o100755), (b"run", 0o40755),
                           (b"../dev", 0o40755), (b"dev", 0o120777), (b"dev/kmsg", 0o20755)]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                audit(raw, vendor([(name, mode, 0)]), sample, ["test"])
        self.assertRaises(ValueError, audit, raw, vendor(), sample, ["missing"])
        for node in ("wrong-minor", "regular"):
            with self.subTest(node=node), self.assertRaises(ValueError):
                audit(inert_archive(8192, 32, log_node=node), vendor(), sample, ["test"])
        self.assertRaises(ValueError, audit, raw, vendor(), {"init_bytes": 33}, ["test"])

    def test_display_collisions(self):
        raw = inert_archive(8192, 32)
        modules = [(b"lib/modules/"+key.encode()+b".ko", 0o100644, 1)
                   for key in record("panel-suppliers")["load_order"][:-1]]

        def check(extra):
            return audit(raw, vendor(modules + extra), {"init_bytes": 32}, ["test"], panel=True)

        self.assertEqual(check([])["generic_entries"], len(entries(raw)))
        for path in (b"panel.ko", b"iris_probe.ko", b"vkms.ko", b"card", b"lib/firmware", b"lib/firmware/iris7.fw",
                     b"lib/firmware/iris7_ccf1.fw/sub", b"lib/modules/qcom-pdc.ko"):
            with self.subTest(path=path):
                self.assertRaises(ValueError, check, [(path, 0o100644, 4)])
