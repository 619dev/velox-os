import struct
import unittest

from target.check import evidence
from target.fixture import config_for, slot_config, verify_board
from target.interfaces import compare, imports, kernel_exports


class TargetTests(unittest.TestCase):
    def test_version_table(self):
        row = struct.pack("<Q56s", 123, b"module_layout")
        self.assertEqual(imports(row), {"module_layout": 123})
        for bad in (row + row, row[:-1], b"", struct.pack("<Q56s", 123, b"other"),
                    row + struct.pack("<Q56s", 1 << 32, b"too_large")):
            self.assertRaises(ValueError, imports, bad)

    def test_core_and_peer_versions(self):
        core = kernel_exports("0x1 module_layout vmlinux EXPORT_SYMBOL\n")
        modules = {"a": dict(exported={}, required={"module_layout": 1, "port": 3}),
                   "b": dict(exported={"port": 3}, required={"module_layout": 1})}
        ok = compare(core, modules, modules.keys())
        self.assertEqual(ok["matching_references"], {"kernel": 2, "peer": 1})
        self.assertEqual(ok["affected_modules"], 0)
        self.assertEqual(compare(core, modules, {"a"})["errors"]["a"], {"missing": ["port"]})
        modules["b"]["exported"]["port"] = 4
        self.assertEqual(compare(core, modules, modules.keys())["errors"]["a"], {"mismatch": ["port"]})
        core["port"] = 3
        self.assertEqual(compare(core, modules, modules.keys())["errors"]["a"], {"ambiguous": ["port"]})

    def test_identity_fixture(self):
        record = dict(slot="b", reported_base=2, reported_overlay=11, reported_project=22825)
        original = b"androidboot.hardware=qcom\n" + bytes(20)
        for mode, expected in (("board", b"androidboot.slot_suffix=_b\n"),
                               ("wrong-slot", b"androidboot.slot_suffix=_a\n"),
                               ("wrong-overlay", b"androidboot.dtbo_idx=7\n")):
            data = config_for(mode, original, record)
            self.assertIn(expected, data)
            self.assertEqual(struct.unpack("<II", data[-20:-12]), (len(data)-20, sum(data[:-20])))
        self.assertEqual(config_for("missing-identity", original, record), original)

    def test_a_identity_is_separate(self):
        record = dict(slot="a", reported_base=2, reported_overlay=11, reported_project=22825)
        original = b"androidboot.hardware=qcom\n" + bytes(20)
        self.assertRaises(ValueError, config_for, "board", original, record)
        self.assertRaises(ValueError, slot_config, "board", original, record, "c")
        for mode, suffix in (("board", b"_a"), ("wrong-slot", b"_b")):
            data = slot_config(mode, original, record, "a")
            self.assertEqual(data.count(b"androidboot.slot_suffix="), 1)
            self.assertTrue(data[:-20].endswith(b"androidboot.slot_suffix="+suffix+b"\n"))
            self.assertEqual(struct.unpack("<II", data[-20:-12]), (len(data)-20, sum(data[:-20])))

    def test_board_requires_kernel_marker(self):
        log = ("Run /velox-init as init process\n[ 1] VELOX07 waffle pid1 root-ro worker-ready\n"
               "VELOX07 board checks complete\nreboot: Power down")
        verify_board("board", log)
        self.assertRaises(ValueError, verify_board, "board", log.replace("waffle", "other"))
        self.assertRaises(ValueError, verify_board, "wrong-slot", log)
        self.assertRaises(ValueError, verify_board, "board", log + "\nKernel panic")

    def test_target_kernel_evidence(self):
        log = ("Linux version 6.1.174-velox-target (test)\nMachine model: linux,dummy-virt\n"
               "Load bootconfig: 232 bytes\nKernel command line: rdinit=/velox-init\n"
               "Run /velox-init as init process\nVELOX07 pid1 split bootconfig root-ro tmpfs worker-ready\n"
               "reboot: Power down")
        evidence(log, True)
        for bad in (log.replace("target", "lab"), log.replace("/velox-init", "/init"),
                    log + "\nRun /init as init process", log + "\nBUG: ff"):
            self.assertRaises(ValueError, evidence, bad, True)
