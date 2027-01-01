# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from unittest.mock import patch

from rehearse import record
import slot_compare as sc


class SlotPairs(unittest.TestCase):
    def setUp(self):
        self.tables = {1: {}, 2: {}, 4: {}}
        for index, name in enumerate(sc.PARTS):
            for i, slot in enumerate("ab"):
                unit = i+1 if name in ("xbl", "xbl_config") else 4
                size = record("boot-backup")["partitions"].get(name, {"bytes": 4096})["bytes"]
                self.tables[unit][name+"_"+slot] = (2*index+i+1, 0, size)
        self.plan = sc.layout(self.tables)
        self.manifest = {k: {"sha256": "b"*64} for k in sc.boot_backup.PARTS}

    def test_geometry(self):
        for part, entry in (("boot_a", (1, 0, 4096)), ("abl_a", (2, 0, 8192))):
            with patch.dict(self.tables[4], {part: entry}):
                self.assertRaises(ValueError, sc.layout, self.tables)
        self.tables[2]["xbl_a"] = self.tables[1]["xbl_a"]
        self.assertRaises(ValueError, sc.layout, self.tables)

    def shell(self, *args):
        cmd = " ".join(args)
        for key, (unit, number, size) in self.plan.items():
            disk = "sd"+chr(97+unit)
            leaf = disk+str(number)
            node = "/dev/block/"+leaf
            if cmd == "readlink -f /dev/block/by-name/"+key:
                return node
            if cmd == "readlink -f /sys/class/block/"+leaf:
                return sc.ROOT+f"/host0/target0:0:0/0:0:0:{unit}/block/{disk}/{leaf}"
            if cmd == f"su -c 'grep -x PARTNAME={key} /sys/class/block/{leaf}/uevent && blockdev --getsize64 {node}'":
                return f"PARTNAME={key}\n{size}"
            if cmd == f"su -c 'sha256sum {node}'":
                return key[-1]*64+"  "+node
        self.fail("unexpected read")

    @patch("slot_compare.check_identity")
    def test_aggregate(self, check):
        result = sc.compare(self.shell, self.plan, self.manifest)
        self.assertFalse(any(result["equal"].values()))
        self.assertTrue(all(result["b_backup_matches"].values()))
        self.assertEqual(check.call_count, 4)
        self.assertNotIn("b"*64, str(result))
        self.assertNotIn("/dev", str(result))

    @patch("slot_compare.check_identity")
    def test_bad_link(self, check):
        def shell(*args):
            if args[-1].endswith("boot_a"):
                return self.shell("readlink", "-f", "/dev/block/by-name/boot_b")
            self.assertNotIn("sha256sum", str(args))
            return self.shell(*args)
        self.assertRaises(ValueError, sc.compare, shell, self.plan, self.manifest)
