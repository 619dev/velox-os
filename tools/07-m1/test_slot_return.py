# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from slot_return import change, checkpoint, simulate
from slot_return_loopback import respond
from test_fastboot_loopback import Peer, packet


class SlotReturn(unittest.TestCase):
    def setUp(self):
        self.rows = {"boot_a": (4, 0xfb, "a"), "boot_b": (4, 0x77, "b"),
                     "xbl_a": (1, 0xc0, "a"), "xbl_b": (2, 0xc4, "a")}

    def test_round_trip(self):
        original = self.rows.copy()
        result = simulate(original)
        self.assertEqual(original, self.rows)
        self.assertFalse(result["returned_b_successful"])
        self.assertFalse(result["returned_a_unbootable"])
        self.assertEqual(result["returned_b_retries"], 7)
        self.assertEqual(result["changed_after_return"], ["boot_a", "boot_b"])
        for phases in result["phases"].values():
            self.assertFalse(phases["boot_flags"]["lun_matches"])
            self.assertEqual(phases["ufs"]["type_mismatches"], 2)
            self.assertEqual(phases["types"]["active_mismatches"], 2)
            self.assertFalse(phases["setter_failed"]["lun_matches"])

    def test_wrong_lun_and_same_slot(self):
        for lun, target in ((1, "a"), (2, "b"), (2, "c")):
            with self.assertRaises(ValueError):
                list(change(self.rows, lun, target))
        _, failed, lun = list(change(self.rows, 2, "a", setter_ok=False))[-1]
        self.assertEqual(checkpoint(self.rows, failed, lun)["slot"], "a")
        with self.assertRaises(ValueError):
            list(change(failed, lun, "b"))

    def test_force_clears_both_status_flags(self):
        for high in range(0, 256, 8):
            self.rows["boot_a"] = 4, high | 3, "a"
            _, rows, _ = next(change(self.rows, 2, "a"))
            self.assertEqual(rows["boot_a"][1], 0x3f)
            self.assertEqual(rows["boot_b"][1], 0x72)

    def test_only_explicit_b(self):
        start = b"FB01"+packet(b"getvar:slot-count")
        end = packet(b"set_active:b")
        for accepted in (False, True):
            peer = Peer(start+end)
            self.assertEqual(respond(peer, accepted), ["getvar:slot-count"])
            self.assertIn(b"OKAY" if accepted else b"FAIL", peer.responses[len(b"FB01"+packet(b"OKAY2")):])
        for cmd in (packet(b"set_active:a"), packet(b"boot"), end+packet(b"reboot")):
            self.assertRaises(ValueError, respond, Peer(start+cmd), True)
