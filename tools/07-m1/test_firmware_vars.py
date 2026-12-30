from subprocess import CompletedProcess
import unittest

from entry import KEYS as BASE
from firmware_vars import KEYS, observe, parse
from rehearse import record
from temporary_risk import compatible_flags, observed_bounds
from test_usb_watch import node


class FirmwareVarsTests(unittest.TestCase):
    def replay(self, change=False):
        self.calls = []
        baseline = record("recovery-entry")
        extra = record("firmware-vars")["variables"]

        def command(*args):
            if args == ("devices",):
                return CompletedProcess(args, 0, "private-id fastboot\n", "")
            self.assertEqual(args[:3], ("-s", "private-id", "getvar"))
            self.assertEqual(len(args), 4)
            key = args[3]
            self.calls.append(key)
            value = (baseline | extra)[key]
            if value is None:
                return CompletedProcess(args, 1, "", "Variable not found")
            if change and key == "slot-retry-count:b" and self.calls.count(key) > 1:
                value = 5
            if key.startswith("partition-size:"):
                value = hex(value)
            return CompletedProcess(args, 0, "", f"{key}: {value}\nFinished.")

        return observe(("private-id", 678912, 102), command, lambda: [node(3, 102)])

    def test_only_expected_queries(self):
        self.assertEqual(self.replay(), record("firmware-vars"))
        self.assertEqual(tuple(self.calls), BASE + KEYS + BASE + KEYS + BASE)
        self.assertRaises(ValueError, self.replay, True)

    def test_missing_is_not_zero(self):
        key = "slot-retry-count:a"
        self.assertIsNone(parse(key, CompletedProcess([], 1, "", "Variable not found")))
        self.assertEqual(parse(key, CompletedProcess([], 0, "", key + ": 0")), 0)
        for value in ("8", "-1", "0x1", "1\n" + key + ": 1"):
            self.assertRaises(ValueError, parse, key, CompletedProcess([], 0, "", key + ": " + value))
        for value in ("0x0", "0x201", "512", "0x10000000000000000"):
            self.assertRaises(ValueError, parse, KEYS[-1], CompletedProcess([], 0, "", KEYS[-1] + ": " + value))

    def test_retry_bits(self):
        for count in range(8):
            values = compatible_flags({"slot-retry-count:b": count}, "b")
            self.assertEqual(set(values), {v for v in range(256) if v//8 % 8 == count})
        for bad in (True, None, -1, 8, "6"):
            self.assertRaises(ValueError, compatible_flags, {"slot-retry-count:a": bad}, "a")

    def test_same_observation_allows_both_results(self):
        bounds = record("temporary-risk")["fastboot_bounds"]
        self.assertEqual(bounds["compatible"]["boot_pairs"], 18)
        self.assertEqual(bounds["compatible"]["synthetic_cases"], 2304)
        cases = bounds["synthetic_examples"]
        self.assertEqual(cases["write"]["boot_a"] ^ cases["no_write"]["boot_a"], 4)
        self.assertEqual(cases["write"]["boot_b"], cases["no_write"]["boot_b"])
        self.assertEqual(cases["no_write"]["write_calls"], [])
        self.assertEqual(cases["write"]["write_calls"], [[4, "primary"], [4, "backup"]])
        report = record("firmware-vars")
        for size in (None, 512, 1048577):
            report["variables"]["partition-size:abl_b"] = size
            self.assertRaises(ValueError, observed_bounds, report, record("recovery-entry"),
                              record("boot-storage")["scsi_luns"])
