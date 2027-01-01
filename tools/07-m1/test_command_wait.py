import unittest

from command_wait import evidence, gate, replay_wait
from rehearse import record


class CommandWaitTests(unittest.TestCase):
    def test_only_exact_busy_and_even_mode_allow_timer(self):
        for busy in range(256):
            for mode in range(256):
                choices = gate(b"boot", busy, mode)
                self.assertFalse(choices[0x2215c])
                self.assertEqual(not any(choices.values()), busy == 1 and mode % 2 == 0)

    def test_download_bypasses_timer(self):
        self.assertEqual(gate(b"download:00001000", 1, 0), {0x2215c: True})
        self.assertFalse(gate(b"getvar:current-slot", 1, 0)[0x2215c])
        for bad in (-1, 256, True):
            self.assertRaises(ValueError, gate, b"boot", bad, 0)
            self.assertRaises(ValueError, gate, b"boot", 0, bad)
        self.assertRaises(ValueError, evidence, b"unknown")

    def test_callback_buffer_reuse(self):
        pending = [(1, 0, None)] * 3
        self.assertEqual(replay_wait(pending), "pending")
        self.assertEqual(replay_wait(pending + [(0, 0, None)]), "lookup")
        self.assertEqual(replay_wait(pending + [(1, 1, None)]), "lookup")
        self.assertEqual(replay_wait(pending + [(0, 0, b"test")]), "changed")
        self.assertRaises(ValueError, replay_wait, [(1, 0, b"xx")])

    def test_reviewed_events(self):
        data = record("command-wait")
        self.assertEqual(data["synthetic_waits"],
                         dict(unchanged="lookup", busy="pending", replaced="changed"))
        self.assertTrue(data["busy_cleared_callback_dispatch_reachable"])
        self.assertTrue(data["still_busy_can_defer_again"])
        self.assertFalse(data["runtime_flags_verified"] or data["runtime_buffer_lifetime_verified"]
                         or data["persistent_write_ruled_out"])
        for key, path in data["paths"].items():
            self.assertEqual(path["receive_reachable"], key in ("start_event", "reply_completion"))
            self.assertEqual(path["timer_return"], key == "busy_boot_command")
            self.assertEqual(path["dispatch_reachable"], key in ("initial_boot_command", "mode_one"))
            self.assertGreater(path["unresolved_indirect_sites"], 0)
