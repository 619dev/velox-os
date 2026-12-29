# SPDX-License-Identifier: AGPL-3.0-only
import struct
import unittest

from rehearse import record
from target.direct import trampoline
from target.handoff import address, qcom_bds


class Handoff(unittest.TestCase):
    def test_reject_unreviewed_firmware(self):
        with self.assertRaisesRegex(ValueError, "unreviewed UEFI"):
            qcom_bds(bytes(128))

    def test_forward_and_backward_pages(self):
        pe = bytearray(8192)
        struct.pack_into("<II", pe, 0, 0xb0000000, 0x91001000)
        self.assertEqual(address(pe, 0, 4, 0), 4100)
        struct.pack_into("<II", pe, 4096, 0xf0fffff3, 0x91002273)
        self.assertEqual(address(pe, 4096, 4100, 19), 8)

    def test_reject_wrong_register_shift_and_out_of_range(self):
        for add in (0x91001001, 0x91001020, 0x91401000, 0x91002000):
            with self.subTest(add=add), self.assertRaises(ValueError):
                address(struct.pack("<II", 0x90000000, add), 0, 4, 0)
        with self.assertRaises(ValueError):
            address(b"", 0, 4, 0)

    def test_entry_literals(self):
        stub = trampoline(0xa8000000, 0xb6ab9000)
        self.assertEqual(len(stub), 40)
        for pc, reg, value in ((0, 0, 0xb6ab9000), (16, 4, 0xa8000000)):
            insn, = struct.unpack_from("<I", stub, pc)
            self.assertEqual(insn & 0xff00001f, 0x58000000 | reg)
            offset = pc + ((insn >> 5) & 0x7ffff) * 4
            self.assertEqual(struct.unpack_from("<Q", stub, offset)[0], value)

    def test_recorded_direct_boot(self):
        window, placement = record("window"), record("placement")
        handoff = window["firmware_handoff"]
        self.assertTrue(handoff["vendor_guid_matches"] and handoff["both_reads_required"])
        self.assertFalse(handoff["variable_values_observed"] or handoff["installed_firmware_verified"])
        cases = record("direct")
        self.assertEqual(set(cases), {"board", "wrong-slot", "missing-init"})
        for mode, result in cases.items():
            self.assertEqual(result["kernel"], window["kernel_base"])
            self.assertEqual(result["dtb"], window["velox"]["dtb_start"])
            self.assertEqual(result["initrd"], window["velox"]["ramdisk_start"])
            ram = (record("layout")["vendor_boot"]["ramdisk_bytes"] if mode == "missing-init"
                   else placement["ramdisk_bytes"])
            self.assertEqual(result["silent"].get("missing_init_count", 0), int(mode == "missing-init"))
            self.assertEqual(int(result["initrd_end"], 16) - int(result["initrd"], 16),
                             ram + placement["fixture_config_bytes"])
            self.assertIs(result["worker_ready"], mode == "board")
            self.assertTrue(result["virtual_hardware"] and result["shutdown"])
            self.assertIs(result["native_boot_verified"], False)
