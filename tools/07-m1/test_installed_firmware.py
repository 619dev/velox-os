import base64
import json
import re
import struct
import unittest
import zlib

from installed_firmware import HEADER, LUNS, TARGETS, ROOT, inspect, observe
from rehearse import record


def fixture(sector, names, last=65535):
    entries = bytearray(16384)
    blocks = len(entries)//sector
    sizes = record("firmware-vars")["variables"]
    pos = 64
    for i, name in enumerate(names):
        count = sizes.get("partition-size:"+name, 4096)//sector
        flags = (0xf8 if name.endswith("_a") else 0x75) << 48
        struct.pack_into("<16s16sQQQ72s", entries, i*128, b"type", bytes([i+1]), pos,
                         pos+count-1, flags, name.encode("utf-16le"))
        pos += count

    def header(backup):
        raw = bytearray(sector)
        HEADER.pack_into(raw, 0, b"EFI PART", 65536, 92, 0, 0, last if backup else 1,
                         1 if backup else last, 64, last-64, b"private-guid",
                         last-blocks if backup else 2, 128, 128, zlib.crc32(entries))
        struct.pack_into("<I", raw, 16, zlib.crc32(raw[:92]))
        return raw

    return {(1, 1): header(False), (last, 1): header(True), (2, blocks): entries,
            (last-blocks, blocks): entries.copy()}


class InstalledTests(unittest.TestCase):
    def test_geometry_and_both_checksums(self):
        for sector in (512, 4096):
            blocks = fixture(sector, ["boot_b"])
            read = lambda a, n: bytes(blocks[a, n])
            self.assertEqual(inspect(read, sector, 65535)["boot_b"], (1, 0x75 << 48, 4096))
            for data in blocks.values():
                data[12] ^= 1
                self.assertRaises(ValueError, inspect, read, sector, 65535)
                data[12] ^= 1

    def test_valid_crc_cannot_redirect_to_partition_data(self):
        blocks = fixture(4096, ["boot_b"])
        data = blocks[1, 1]
        struct.pack_into("<Q", data, 72, 100)
        struct.pack_into("<I", data, 16, 0)
        struct.pack_into("<I", data, 16, zlib.crc32(data[:92]))
        self.assertRaises(ValueError, inspect, lambda a, n: bytes(blocks[a, n]), 4096, 65535)

    def replay(self, gpt, uid="0"):
        disks = {1: "sdb", 2: "sdc", 4: "sde"}
        paths = {}
        tables = {}
        for lun, disk in disks.items():
            names = [k for k in LUNS if LUNS[k] == lun]
            tables[disk] = fixture(4096, names)
            for i, name in enumerate(names, 1):
                paths[name] = disk+str(i)
        self.reads = []

        def shell(cmd):
            if cmd.startswith("readlink -f /dev/block/by-name/"):
                return "/dev/block/" + paths[cmd.split("/")[-1]]
            if cmd.startswith("readlink -f /sys/class/block/"):
                node = cmd.split("/")[-1]
                lun = LUNS[next(n for n in paths if paths[n] == node)]
                return f"{ROOT}/host0/target0:0:0/0:0:0:{lun}/block/{disks[lun]}/{node}"
            self.assertTrue(cmd.startswith("su -c "))
            if "id -u" in cmd:
                return uid
            self.assertEqual(uid, "0")
            part = re.search("/dev/block/(sd[a-z][0-9]*)", cmd)[1]
            if part in tables:
                self.assertTrue(gpt)
                if "blockdev --getss" in cmd:
                    return "4096"
                if "blockdev --getsize64" in cmd:
                    return str(4096*65536)
                a, n = map(int, re.search(r"skip=(\d+) count=(\d+)", cmd).groups())
                self.reads.append(part)
                return base64.b64encode(tables[part][a, n]).decode()
            name = next(n for n in TARGETS if paths[n] == part)
            if "blockdev --getsize64" in cmd:
                return str(record("firmware-vars")["variables"]["partition-size:"+name])
            self.assertIn(f"bs=4096 count={TARGETS[name][1]//4096} 2>/dev/null | sha256sum", cmd)
            return TARGETS[name][2] + "  -"

        return observe(shell, gpt=gpt)

    def test_scoped_reads(self):
        self.assertRaises(ValueError, self.replay, True, "2000")
        self.assertNotIn("gpt", self.replay(False))
        self.assertFalse(self.reads)
        result = self.replay(True)
        self.assertEqual(len(self.reads), 12)
        self.assertTrue(all(result["ota_extent_match"].values()))
        self.assertEqual(result["gpt"]["modeled_slot"], "b")
        self.assertFalse(result["gpt"]["persistent_write_ruled_out"])
        self.assertNotIn("private-guid", json.dumps(result))


class UfsTests(unittest.TestCase):
    def test_ordinary_scope_no_block_reads(self):
        from ufs_snapshot import collect
        paths = [f"{ROOT}/host0/target0:0:0/0:0:0:{i}/block/sd{letter}"
                 for i, letter in enumerate("abcdef")]

        def root(cmd):
            if cmd == "id -u":
                return "0"
            if cmd.startswith("for d in /sys/class/block/"):
                return "\n".join(paths)
            if cmd.startswith(f"cat {ROOT}/attributes/boot_lun_enabled "):
                return "0x00000002"
            for i, path in enumerate(paths):
                if cmd.startswith("cat " + path.split("/block/")[0] + "/unit_descriptor/boot_lun_id "):
                    return "0x0" + str(i if i in (1, 2) else 0)
            self.fail("unexpected read")

        result = collect(root)
        self.assertEqual(result["extra_units"], {})
        self.assertEqual(result["unit_boot_lun_ids"], record("ufs-snapshot")["unit_boot_lun_ids"])
        paths.append(paths[1])
        self.assertRaises(ValueError, collect, root)

    def test_inconsistent_arrays_with_valid_crc(self):
        first = fixture(4096, ["boot_a"])
        other = fixture(4096, ["boot_b"])
        self.assertRaises(ValueError, inspect,
                          lambda a, n: bytes((first if a < 64 else other)[a, n]), 4096, 65535)

    def test_recorded_snapshot(self):
        from temporary_risk import measured_state
        flags = record("recovery-entry") | record("firmware-vars")["variables"]
        installed = record("installed-firmware")
        ufs = record("ufs-snapshot")
        report = measured_state(installed, ufs, flags)
        self.assertEqual((report["checked_units"], report["checked_entries"]), (6, 145))
        self.assertEqual(report["modeled_active_changes"], 0)
        self.assertFalse(report["clear_unbootable_changes_b"] or report["runtime_snapshot_equality_verified"])
        self.assertTrue(report["successful_b_skips_retry_decrement"])
        self.assertRaises(ValueError, measured_state, installed, ufs | {"boot_lun_enabled": 1}, flags)
        self.assertRaises(ValueError, measured_state, installed, ufs, flags | {"slot-retry-count:b": 7})
        for key in ("copies_equal", "crc_valid"):
            invalid = record("ufs-snapshot")
            invalid["extra_units"]["0"][key] = False
            self.assertRaises(ValueError, measured_state, installed, invalid, flags)
        installed["ota_extent_match"]["abl_b"] = False
        self.assertRaises(ValueError, measured_state, installed, ufs, flags)
