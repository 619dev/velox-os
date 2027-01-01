import unittest

from command_registry import HANDLERS, evidence, lookup, simulate
from rehearse import record


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.entries = list(HANDLERS.items())
        self.size = record("strict-ota")["payload_bytes"]

    def test_head_first_prefix_and_suffix(self):
        entries = [(b"reboot", 1), (b"reboot-recovery", 2)]
        self.assertEqual(lookup(entries, b"reboot-recovery"), (2, b"", 1))
        self.assertEqual(lookup(entries[::-1], b"reboot-recovery"), (1, b"-recovery", 1))
        self.assertEqual(lookup(self.entries, b"getvar:current-slot"),
                         (HANDLERS[b"getvar:"], b"current-slot", 3))

    def test_missing_boot_does_not_affect_other_commands(self):
        self.assertIsNone(lookup(self.entries, b"boot", b"boot"))
        self.assertEqual(lookup(self.entries, b"download:00001000", b"boot"),
                         (HANDLERS[b"download:"], b"00001000", 1))
        self.assertEqual(lookup(self.entries, b"getvar:current-slot", b"boot"),
                         (HANDLERS[b"getvar:"], b"current-slot", 2))

    def test_shadowing_and_unexpected_fallback(self):
        self.assertRaisesRegex(ValueError, "target", simulate, self.entries + [(b"bo", 1)], self.size)
        self.assertRaisesRegex(ValueError, "fallback", simulate, [(b"bo", 1)] + self.entries, self.size)

    def test_scope(self):
        for command in (b"", b"a"*65, b"boot\0", b"\xff"):
            self.assertRaises(ValueError, lookup, self.entries, command)
        self.assertRaises(ValueError, evidence, bytes(278528))
        self.assertRaises(ValueError, simulate, self.entries, 1 << 32)

    def test_pinned_variants(self):
        report = record("command-registry")
        self.assertEqual(report["strict_bytes"], self.size)
        for variant, extra in (("base", 0), ("extended", 3)):
            for key, pos in (("boot", 14), ("download:", 2), ("getvar:", 3)):
                self.assertEqual(report[variant][key], dict(position=pos+extra,
                                 handler=hex(HANDLERS[key.encode()]), single_failure_cases=22+extra,
                                 own_failure_unmatched=True))
        self.assertTrue(report["deferred_reuses_command_pointer"])
        for key in ("runtime_list_verified", "deferred_buffer_lifetime_verified",
                    "bootloader_acceptance_verified", "persistent_write_ruled_out"):
            self.assertFalse(report[key])
