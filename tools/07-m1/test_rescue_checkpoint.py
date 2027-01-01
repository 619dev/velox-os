# SPDX-License-Identifier: AGPL-3.0-only
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import shutil
import tempfile
from threading import Barrier
import unittest
from unittest.mock import patch

from cold_return import Endpoint
import rescue_checkpoint as cp


class RescueCheckpointTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        stack.enter_context(patch.object(cp, "ROOT", self.root))
        stack.enter_context(patch.object(cp, "encode", side_effect=lambda old: old))
        self.device = Endpoint("original-phone", 12, 1, "transport_id:3")
        self.images = {"init_boot": {"sha256": "private-digest"}}
        self.folder, self.raw = cp.save(self.device, b"private-gpt", self.images)
        self.args = [self.folder, self.device.serial, 12, b"private-gpt", self.images]

    def test_minimal_record(self):
        for value in (b"original-phone", b"private-digest", b"private-gpt", b"RESTORE"):
            self.assertNotIn(value, self.raw)
        self.assertEqual(cp.reopen(*self.args), (self.device, self.raw))
        self.assertRaises(ValueError, cp.reopen, *self.args, spent=True)

    def test_foreign_inputs(self):
        for index, change in ((1, "different"), (2, 23), (3, b"changed"), (4, {})):
            changed = self.args.copy()
            changed[index] = change
            self.assertRaises(ValueError, cp.reopen, *changed)
        clone = shutil.copytree(self.folder, self.root/"copy")
        self.assertRaises(ValueError, cp.reopen, clone, *self.args[1:])

    def test_ambiguous_or_public(self):
        path = self.folder/cp.READY
        path.chmod(0o644)
        self.assertRaises(ValueError, cp.reopen, *self.args)
        path.chmod(0o600)
        self.folder.chmod(0o755)
        self.assertRaises(ValueError, cp.reopen, *self.args)
        self.folder.chmod(0o700)
        (self.folder/cp.SPENT).write_bytes(self.raw)
        self.assertRaises(ValueError, cp.consume, self.folder, self.raw)

    def test_record_changed_after_resume(self):
        (self.folder/cp.READY).write_bytes(self.raw+b" ")
        self.assertRaises(ValueError, cp.consume, self.folder, self.raw)
        self.assertRaises(ValueError, cp.reopen, *self.args)

    def test_interruption_after_rename(self):
        with patch.object(cp, "sync", side_effect=OSError("sync failed")):
            self.assertRaises(OSError, cp.consume, self.folder, self.raw)
        self.assertRaises(ValueError, cp.reopen, *self.args)
        self.assertEqual(cp.reopen(*self.args, spent=True), (self.device, self.raw))

    def test_concurrent_claim(self):
        barrier = Barrier(4)

        def race(_):
            _, raw = cp.reopen(*self.args)
            barrier.wait(timeout=4)
            try:
                cp.consume(self.folder, raw)
                return True
            except (ValueError, FileNotFoundError):
                return False

        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(race, range(4))), 1)
        self.assertRaises(ValueError, cp.reopen, *self.args)
