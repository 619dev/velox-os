# SPDX-License-Identifier: AGPL-3.0-only
import base64
import json
import re
import struct
import unittest
import zlib
from unittest.mock import Mock, patch

import return_audit as audit
from test_installed_firmware import fixture


def snapshots(a=0xfb, b=0x77, *, alter=None):
    result = {}
    for unit in audit.UNITS:
        blocks = fixture(4096, ["boot_a", "boot_b", "abl_b"] if unit == 4 else ["other"])
        if unit == 4:
            for lba, start in ((1, 2), (65535, 65531)):
                raw = blocks[start, 4]
                raw[54], raw[182] = a, b
                if alter is not None:
                    raw[alter] ^= 1
                head = blocks[lba, 1]
                struct.pack_into("<I", head, 88, zlib.crc32(raw))
                struct.pack_into("<I", head, 16, 0)
                struct.pack_into("<I", head, 16, zlib.crc32(head[:92]))
        result[unit] = dict(last=65535, sector=4096, chunks={k[0]: bytes(v) for k,v in blocks.items()})
    return result


class ReturnAudit(unittest.TestCase):
    def test_baseline_and_return(self):
        old = snapshots()
        self.assertEqual(audit.metadata(old, old, 2)["state"], "baseline")
        for retry in range(8):
            a = 2 | retry << 3
            state = audit.metadata(old, snapshots(a, 0x3f), 2)
            self.assertEqual(state["state"], "b_not_confirmed")
            self.assertFalse(state["b_successful"])
            state = audit.metadata(old, snapshots(a, 0x77), 2)
            self.assertEqual(state["state"], "b_successful_with_drift")
            self.assertFalse(state["gpt_exact"])

    def test_wrong_unit_or_flags(self):
        old = snapshots()
        self.assertRaises(ValueError, audit.metadata, old, old, 1)
        for a,b in ((0x3f,0x72), (0x3a,0xff), (0x3a,0x76), (0x3e,0x77), (0xfb,0x7f)):
            self.assertRaises(ValueError, audit.metadata, old, snapshots(a,b), 2)

    def test_recalculated_crc_and_incomplete(self):
        old = snapshots()
        for pos in (0, 16, 48, 128, 256+54, 512):
            self.assertRaises(ValueError, audit.metadata, old, snapshots(alter=pos), 2)
        for key in (1, 2, 65531, 65535):
            changed = snapshots()
            changed[4]["chunks"].pop(key)
            self.assertRaises(ValueError, audit.metadata, old, changed, 2)
        changed = snapshots()
        changed[4]["chunks"][2] = snapshots(2)[4]["chunks"][2]
        self.assertRaises(ValueError, audit.metadata, old, changed, 2)

    @patch("return_audit.verified_mapping")
    def test_fixed_extents(self, mapping):
        old = snapshots()
        disks = {i:"sd"+chr(97+i) for i in old}
        mapping.return_value = disks, {}, 2
        calls = []
        def root(cmd):
            if cmd.startswith("blockdev --getss "):
                return "4096"
            if cmd.startswith("blockdev --getsize64 "):
                return str(65536*4096)
            m = re.fullmatch(r"set -o pipefail; dd if=/dev/block/sd([a-f]) bs=4096 skip=(\d+) count=(\d+) 2>/dev/null \| base64", cmd)
            self.assertIsNotNone(m)
            unit, lba = ord(m[1])-97, int(m[2])
            data = old[unit]["chunks"][lba]
            self.assertEqual(len(data), int(m[3])*4096)
            calls.append((unit,lba))
            return base64.b64encode(data).decode()
        self.assertEqual(audit.sample(root, old), (old, disks, 2))
        self.assertEqual(len(set(calls)), 24)
        mapping.return_value = disks, {}, 1
        self.assertRaises(ValueError, audit.sample, root, old)
        self.assertEqual(len(calls), 24)

    def test_reject_image_drift_or_unstable_sample(self):
        old = snapshots()
        dev = {k: ("/dev/block/sde"+str(i+1),4096) for i,k in enumerate(audit.boot_backup.PARTS)}
        manifest = {k:dict(size=4096, sha256="a"*64) for k in dev}
        def checksum(shell, cmd):
            return "a"*64+"  "+cmd.split()[1]
        with patch("return_audit.usb_transport", return_value="1"), patch("return_audit.check_identity"), \
             patch("return_audit.verify_nodes", return_value=dev), patch("return_audit.boot_backup.root", checksum), \
             patch("return_audit.sample", return_value=(old,{},2)) as sample:
            run = Mock(return_value="normal")
            self.assertTrue(audit.observe(old, manifest, run)["b_checks_passed"])
            manifest["init_boot"]["sha256"] = "b"*64
            result = audit.observe(old, manifest, run)
            self.assertFalse(result["b_checks_passed"])
            self.assertNotIn("a"*64, json.dumps(result))
            sample.side_effect = [(old,{},2), (snapshots(2),{},2)]
            self.assertRaises(ValueError, audit.observe, old, manifest, run)
