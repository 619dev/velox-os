# SPDX-License-Identifier: AGPL-3.0-only
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from builtin.check import digest
from generic_replay import run
from rehearse import record
from route_envelope import verified
from target.panel_witness import Witness
from test_init_envelope import fixture


class RouteEnvelopeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.build = Path(tmp.name)
        self.replay = self.build/"replay"
        self.replay.mkdir()
        lab, self.data = fixture()
        (self.build/"init_boot.route.lab.img").write_bytes(lab)
        (self.build/"route.envelope.img").write_bytes(self.data)
        (self.build/"session.json").write_text(json.dumps(dict(label="b"*32)))
        proof = dict(record("route-candidate"), compressed_bytes=4, free_bytes=len(lab)-8192)
        (self.build/"report.json").write_text(json.dumps(proof))
        self.report = dict(proof, rebuilt_payload_matches=True, envelope_verified=True)
        (self.replay/"report.json").write_text(json.dumps(self.report))
        (self.replay/"replay.json").write_text(json.dumps(dict(image_sha256=digest(self.data))))
        for name, value in (("checked", lab), ("check", range(proof["archive_bytes"]))):
            fake = patch("route_envelope."+name, return_value=value)
            fake.start()
            self.addCleanup(fake.stop)

    def test_dual_entry_witness(self):
        witness = Witness.from_route(self.build, self.replay, None)
        result = witness.observe("BBBB")
        self.assertEqual(result["observation"], "match")
        self.assertFalse(result["flashable"])
        self.assertRaises(ValueError, witness.observe, "BBBB")

    def test_missing_or_wrong_route_result(self):
        for key in ("recovery_checks", "recovery_outcome", "envelope_verified", "rebuilt_payload_matches"):
            proof = self.report.copy()
            del proof[key]
            (self.replay/"report.json").write_text(json.dumps(proof))
            self.assertRaises(ValueError, verified, self.data, self.build, self.replay, None)

    def test_different_payload_or_footer(self):
        for pos in (4096, 8192, -1):
            data = self.data.copy()
            data[pos] ^= 1
            (self.replay/"replay.json").write_text(json.dumps(dict(image_sha256=digest(data))))
            self.assertRaises(ValueError, verified, data, self.build, self.replay, None)

    def test_mixed_profiles(self):
        self.assertRaises(ValueError, run, None, None, None, panel=(), route=())
