# SPDX-License-Identifier: AGPL-3.0-only
import hashlib
import tempfile
import unittest
from unittest.mock import patch

from boot_restore_loopback import transfer
from rehearse import record
from restore_geometry import BLOCK, geometry, receive
from test_fastboot_loopback import Peer, packet


class GeometryRestore(unittest.TestCase):
    def test_receiver_only_after_target_and_digest(self):
        data = b"ANDROID!"
        start = b"FB01" + packet(b"download:00000008") + packet(data)
        good = packet(b"flash:init_boot_b")
        digest = hashlib.sha256(data).hexdigest()
        called = []
        def reject(name, payload):
            called.append((name, bytes(payload)))
            return False
        for cmd, expected in ((good, "wrong"), (packet(b"flash:init_boot_a"), digest),
                              (packet(b"flash:boot_b"), digest), (packet(b"erase:init_boot_b"), digest)):
            self.assertRaises(ValueError, transfer, Peer(start+cmd), "init_boot", 8, expected, receiver=reject)
        self.assertEqual(called, [])
        peer = Peer(start+good)
        transfer(peer, "init_boot", 8, digest, receiver=reject)
        self.assertEqual(called, [("init_boot", data)])
        self.assertTrue(peer.responses.endswith(packet(b"FAILsimulated incomplete write")))

    def test_interruption_and_zero_tail(self):
        data = b"a"*BLOCK + bytes(BLOCK)
        span = BLOCK, len(data)
        expected = hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryFile() as disk:
            disk.write(b"g"*BLOCK + b"x"*len(data) + b"h"*BLOCK)
            for wrong in (data[:-1], data+b"z", data[::-1]):
                self.assertRaises(ValueError, receive, disk, span, expected, wrong, interrupt=False)
            self.assertFalse(receive(disk, span, expected, data, interrupt=True))
            disk.seek(0)
            self.assertEqual(disk.read(), b"g"*BLOCK + b"a"*BLOCK + b"x"*BLOCK + b"h"*BLOCK)
            self.assertTrue(receive(disk, span, expected, data, interrupt=False))
            disk.seek(0)
            self.assertEqual(disk.read(), b"g"*BLOCK + data + b"h"*BLOCK)
            # A short operation on already matching data cannot prove fault detection.
            self.assertRaises(ValueError, receive, disk, span, expected, data, interrupt=True)

    def test_slot_and_ambiguity(self):
        snapshots = {4: dict(sector=BLOCK, last=65535), 1: {}}
        table = {"boot_a": (1, 0, 0), "boot_b": (2, 5<<48, 0),
                 "init_boot_a": (3, 0, 8388608), "init_boot_b": (4, 0, 8388608)}
        for duplicate in (True, False):
            other = {"init_boot_b": table["init_boot_b"]} if duplicate else {}
            with patch("restore_geometry.replay_unit", side_effect=[table, other]):
                with self.assertRaisesRegex(ValueError, "ambiguous" if duplicate else "does not fit"):
                    geometry(snapshots, {"images": {"init_boot": {"size": 4096}}})
        with patch("restore_geometry.replay_unit", return_value=dict(table, boot_a=(1, 7<<48, 0))):
            self.assertRaisesRegex(ValueError, "active slot", geometry, snapshots, {})

    def test_only_model_evidence(self):
        self.assertEqual(record("restore-geometry"), dict(targets=6, sector_bytes=4096,
                         interrupted_writes_detected=6, sdk_failures=6, final_readbacks=6,
                         adjacent_sectors_unchanged=True, modeled_gpt_unchanged=True,
                         phone_contacted=False, device_restore_verified=False))
