# SPDX-License-Identifier: AGPL-3.0-only
import copy
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from boot_selection import OTA_EXTENTS
from rehearse import record
import slot_extents as ext
from slot_rebuild import sources
from slot_metadata import metadata, matches, section


class SlotExtents(unittest.TestCase):
    def setUp(self):
        self.current = dict(record("receipt")["partitions"])
        for k, (size, sha) in OTA_EXTENTS.items():
            self.current[k] = dict(size=size, sha256=sha)
        self.current["xbl"] = dict(size=1118208, sha256="9a960f524fcc8dd1a52fa3880b4774d0f9fb2e9a636b6c933b211087ff54abf2")
        self.older = {k: dict(size=v["size"], sha256="a"*64) for k, v in self.current.items()}
        self.geometry = {k+"_"+s: (4, 1, v["size"]) for k, v in self.current.items() for s in "ab"}
        self.samples = ext.plan(self.current, self.older, self.geometry)

    def test_lengths(self):
        for bad in (dict(size=4096, sha256="a"*64), self.current["xbl"]):
            with patch.dict(self.older, xbl=bad):
                self.assertRaises(ValueError, ext.plan, self.current, self.older, self.geometry)
        self.geometry["xbl_a"] = (1, 1, 4096)
        self.assertRaises(ValueError, ext.plan, self.current, self.older, self.geometry)

    def test_exact_reads(self):
        nodes = {k: "/dev/block/sda"+str(i+1) for i, k in enumerate(self.geometry)}
        commands = {f"set -o pipefail; dd if={path} bs=4096 count={self.samples[k[:-2]][0]//4096} "
                    "2>/dev/null | sha256sum": k for k, path in nodes.items()}
        def read(shell, cmd):
            key = commands.pop(cmd)
            part = key[:-2]
            if key == "init_boot_b":
                return "b"*64+"  -"
            return (self.older if key.endswith("_a") and part != "recovery" else self.current)[part]["sha256"]+"  -"
        with patch.object(ext, "inventory", return_value=nodes), patch.object(ext.boot_backup, "root", read):
            result = ext.compare(None, self.geometry, self.samples)
        self.assertFalse(commands)
        self.assertEqual(result, record("slot-extents"))

    def test_mixed_rebuild(self):
        observed = copy.deepcopy(record("slot-extents"))
        chosen = sources(observed, self.samples)
        self.assertEqual(chosen["recovery"], self.current["recovery"])
        self.assertEqual(chosen["boot"], self.older["boot"])
        observed["pairs"]["recovery"]["a"] = "11.7"
        self.assertRaises(ValueError, sources, observed, self.samples)
        report = record("slot-rebuild")
        self.assertEqual(report["complete_partitions"], 5)
        self.assertEqual(sum(report["unobserved_tail_bytes"].values()), 53248)

    def test_bounds(self):
        for data in (b"", b"AVB0"+bytes(252), b"AVB0"+bytes([255])*252):
            self.assertRaises(ValueError, metadata, data)
        self.assertRaises(ValueError, section, b"abc", 1, 3)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/"image"
            p.write_bytes(b"abcde")
            h = hashlib.sha256(b"saltabc").digest()
            self.assertTrue(matches(p, (3, b"salt", h)))
            self.assertFalse(matches(p, (4, b"salt", h)))
            self.assertRaises(ValueError, matches, p, (6, b"salt", h))

    def test_metadata(self):
        proof = record("slot-metadata")
        for slot in "ab":
            self.assertEqual(proof[slot]["direct_hash_matches"], {"vendor_boot": True, "init_boot": slot == "a"})
            for child in proof[slot]["children"].values():
                self.assertTrue(child["key_matches_parent"] and child["content_matches"])
        for name in ("boot", "dtbo"):
            self.assertLess(proof["a"]["children"][name]["rollback_index"],
                            proof["b"]["children"][name]["rollback_index"])
        for key in ("signature_verified", "device_rollback_counters_known", "boot_verified", "restore_verified"):
            self.assertIs(proof[key], False)
