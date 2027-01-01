# SPDX-License-Identifier: AGPL-3.0-only
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from builtin.check import digest
from panel_envelope import source, verified
from rehearse import record
from target.panel_witness import Witness
from test_init_envelope import fixture


class PanelReplayTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.replay = self.folder/"proof"
        self.replay.mkdir()
        lab, self.data = fixture()
        (self.folder/"init_boot.panel.lab.img").write_bytes(lab)
        (self.folder/"panel.envelope.img").write_bytes(self.data)
        (self.folder/"session.json").write_text("{}")
        proof = dict(record("generic-panel"), compressed_bytes=4, free_bytes=len(lab)-8192)
        (self.folder/"report.json").write_text(json.dumps(proof))
        self.report = dict(proof, rebuilt_payload_matches=True, envelope_verified=True)
        (self.replay/"report.json").write_text(json.dumps(self.report))
        (self.replay/"replay.json").write_text(json.dumps(dict(image_sha256=digest(self.data))))
        fake = patch("panel_envelope.check", return_value="a"*32)
        fake.start()
        self.addCleanup(fake.stop)

    def test_single_observation(self):
        witness = Witness.from_generic(self.folder, replay=self.replay)
        self.assertEqual(witness.observe("AAAA")["observation"], "match")
        self.assertRaises(ValueError, witness.observe, "aaaa")

    def test_payload_or_metadata_changed_even_with_updated_digest(self):
        for i in (4096, 8192, -1):
            data = self.data.copy()
            data[i] ^= 1
            (self.replay/"replay.json").write_text(json.dumps(dict(image_sha256=digest(data))))
            self.assertRaises(ValueError, verified, data, self.folder, self.replay)

    def test_foreign_replay(self):
        (self.replay/"replay.json").write_text("{}")
        self.assertRaises(ValueError, verified, self.data, self.folder, self.replay)

    def test_unverified_rebuild(self):
        self.report["rebuilt_payload_matches"] = False
        (self.replay/"report.json").write_text(json.dumps(self.report))
        self.assertRaises(ValueError, verified, self.data, self.folder, self.replay)

    def test_missing_case(self):
        del self.report["cases"]["silent"]
        (self.replay/"report.json").write_text(json.dumps(self.report))
        self.assertRaises(ValueError, verified, self.data, self.folder, self.replay)
        del self.report["rebuilt_payload_matches"], self.report["envelope_verified"]
        (self.folder/"report.json").write_text(json.dumps(self.report))
        self.assertRaises(ValueError, source, self.folder)
