# SPDX-License-Identifier: AGPL-3.0-only
from contextlib import ExitStack
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cold_return import Endpoint
import rescue_checkpoint as cp
from rescue_continuity import anonymous, match, seal


class VisitBindingTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.folder = root/"private"
        self.folder.mkdir(mode=0o700)
        stack.enter_context(patch.object(cp, "ROOT", root))
        stack.enter_context(patch.object(cp, "encode", side_effect=lambda value: value))
        self.before = Endpoint("test-serial", 12, 1, "transport_id:1")
        self.images = {"init_boot": {"sha256": "test-digest"}}
        self.salt = "1"*64
        self.raw = seal(self.folder, self.before, b"old", self.images, self.salt)

    def test_separate_from_restore(self):
        self.assertNotIn(b"test-serial", self.raw)
        self.assertNotIn(b"test-digest", self.raw)
        path = self.folder/cp.READY
        path.touch(mode=0o600)
        path.write_bytes(self.raw)
        self.assertRaises(ValueError, cp.reopen, self.folder, self.before.serial, 12, b"old", self.images)
        original = cp.binding(self.folder, self.before, b"old", self.images, self.salt)
        self.assertRaises(ValueError, match, original, self.folder, ("test-serial", 12, 2), b"old", self.images, 2)

    def test_mismatch(self):
        args = [self.raw, self.folder, ("test-serial", 12, 2), b"old", self.images, 2]
        match(*args)
        for index, value in ((2, ("other", 12, 2)), (2, ("test-serial", 13, 2)),
                             (2, ("test-serial", 12, 3)), (3, b"new"), (4, {}), (5, 3)):
            alternate = args.copy()
            alternate[index] = value
            self.assertRaises(ValueError, match, *alternate)

    def test_only_unlinked_record(self):
        with tempfile.TemporaryFile(dir=self.folder) as stream:
            anonymous(stream)
        with tempfile.NamedTemporaryFile(dir=self.folder) as stream:
            self.assertRaises(ValueError, anonymous, stream)
