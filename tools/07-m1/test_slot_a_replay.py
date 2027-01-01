# SPDX-License-Identifier: AGPL-3.0-only
import hashlib
import tempfile
import unittest
from unittest.mock import patch

from boot_restore_loopback import transfer
from slot_a_replay import BLOCK, cycle
from test_fastboot_loopback import Peer, packet


class SlotReplayTests(unittest.TestCase):
    def test_explicit_a_only(self):
        data = b"ANDROID!"
        digest = hashlib.sha256(data).hexdigest()
        start = b"FB01"+packet(b"download:00000008")+packet(data)
        transfer(Peer(start+packet(b"flash:boot_a")), "boot", 8, digest, slot="a")
        for command in (b"flash:boot_b", b"flash:boot", b"set_active:a", b"erase:boot_a"):
            self.assertRaises(ValueError, transfer, Peer(start+packet(command)), "boot", 8, digest, slot="a")
        for name, slot in (("init_boot", "a"), ("boot", ""), ("boot", "c")):
            self.assertRaises(ValueError, transfer, Peer(b""), name, 8, digest, slot=slot)

    def replay(self, damage=None, target=("boot", "a")):
        size = 2*BLOCK
        stock = b"S"*size
        trial = bytes(size)
        sources = [(raw, dict(size=size, sha256=hashlib.sha256(raw).hexdigest())) for raw in (trial, stock)]
        with tempfile.TemporaryFile() as disk:
            disk.write(bytes(size)+stock+bytes(size))

            def sdk(raw, name, entry, *, receiver, slot, expect_failure):
                self.assertEqual((name, slot), target)
                self.assertEqual(receiver(name, raw), not expect_failure)
                if damage is not None:
                    disk.seek(damage)
                    disk.write(b"X")

            with patch("slot_a_replay.exercise", sdk):
                cycle(disk, (size, size), 3*size, sources, target=target)
            disk.seek(0)
            self.assertEqual(disk.read(), bytes(size)+stock+bytes(size))

    def test_restore(self):
        self.replay()

    def test_generic_restore(self):
        self.replay(target=("init_boot", "b"))
        for target in (("boot", "b"), ("init_boot", "a"), ("vbmeta", "b")):
            self.assertRaises(ValueError, self.replay, target=target)

    def test_detect_corruption(self):
        for pos in (0, 3*BLOCK, 5*BLOCK, 6*BLOCK):
            self.assertRaises(ValueError, self.replay, pos)
