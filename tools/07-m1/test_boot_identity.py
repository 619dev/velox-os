import subprocess
import tempfile
import unittest
from pathlib import Path

from boot_identity import COMMAND, EXPECTED, analyze, properties
from rehearse import record


class BootIdentity(unittest.TestCase):
    def sample(self, lines, pair=None):
        # Exercise the actual phone filter against temporary files, without ADB.
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "bootconfig").write_text(lines)
            compat, ids = pair if pair else properties()
            (root / "compatible").write_bytes(compat)
            (root / "qcom,msm-id").write_bytes(ids)
            script = COMMAND.replace("/proc/bootconfig", "./bootconfig").replace(
                "/sys/firmware/devicetree/base/", "./")
            raw = subprocess.check_output(["sh", "-c", script], cwd=root, text=True)
            self.assertNotIn("private-value", raw)
            return analyze(raw)

    def test_six_fields_and_no_unrelated_output(self):
        sample = "".join(f'androidboot.{k} = "{v}"\n' for k, v in EXPECTED.items())
        sample += 'androidboot.hardware_extra = "private-value"\n'
        result = self.sample(sample)
        self.assertEqual(result["fields"], dict.fromkeys(EXPECTED, "match"))
        self.assertEqual(result["rendered_bytes"], len(sample))
        self.assertEqual(result["lines"], 7)
        self.assertTrue(result["live_pair_matches"])

    def test_reject_whitespace_duplicate_and_missing(self):
        result = self.sample('androidboot.slot_suffix = "_b" \nandroidboot.dtb_idx = "2"\n'
                             'androidboot.dtb_idx = "2"\n')
        self.assertEqual(result["fields"]["slot_suffix"], "different")
        self.assertEqual(result["fields"]["dtb_idx"], "duplicate")
        self.assertEqual(result["fields"]["hardware"], "missing")

    def test_reader_bound(self):
        for n in (4094, 4095):
            self.assertEqual(self.sample("x"*n+"\n")["fits_reader"], n == 4094)

    def test_property_pair_requires_exact_lengths_and_values(self):
        compat, ids = properties()
        for pair in ((compat, ids[:8]), (compat+b"x", ids), (compat[:-1], ids)):
            result = self.sample("other\n", pair)
            self.assertFalse(result["live_pair_matches"])
            self.assertIsNone(result["compatible"])

    def test_board_replay(self):
        sample = record("boot-identity")
        self.assertTrue(sample["live_pair_matches"])
        self.assertEqual(sample["fields"], dict.fromkeys(EXPECTED, "match"))
        fixture = record("modified-replay")["identity"]
        self.assertEqual([fixture["compatible_bytes"], fixture["msm_id_bytes"]],
                         list(map(len, properties())))
        self.assertTrue(fixture["direct"]["worker_ready"])
        self.assertTrue(fixture["silent"]["run_id_matched"])
        self.assertEqual(fixture["rejected"], ["mixed", "reverse", "suffix", "revision"])
        self.assertFalse(fixture["full_phone_tree_used"] or fixture["direct"]["native_boot_verified"])
