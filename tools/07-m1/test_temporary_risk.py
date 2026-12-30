import unittest

from rehearse import record
from temporary_risk import compatible_flags, exposure, review


class TemporaryRiskTests(unittest.TestCase):
    def test_omitted_success_is_unknown(self):
        entry = record("recovery-entry")
        values = set(compatible_flags(entry, "a"))
        self.assertEqual(values, set(range(128, 256)))
        self.assertEqual(set(compatible_flags(entry, "b")), set(range(64, 128)))
        for invalid in (None, False, "unknown"):
            self.assertRaises(ValueError, compatible_flags, entry | {"slot-successful:a": invalid}, "a")

    def test_model_combinations(self):
        risk = review()
        self.assertEqual(risk, record("temporary-risk"))
        for key, pairs in (("cold_queries", 2304), ("earlier_queries", 1152)):
            case = risk[key]
            self.assertEqual(case["boot_pairs"], pairs)
            self.assertEqual(sum(case["write_lun_sets"].values()), pairs*64)
            # Each of LUN 1 and 2 has two free bits, only one of four
            # combinations aligned. LUN 4 also needs boot_a inactive.
            self.assertEqual(case["write_lun_sets"]["none"], pairs*2//3)
            self.assertEqual(case["write_lun_sets"]["1,2,4"], pairs*9*10//3)
        self.assertTrue(risk["within_download_limit"] and risk["slot_metadata_update_possible"])
        self.assertFalse(risk["persistent_write_ruled_out"] or risk["bootloader_acceptance_verified"])

    def test_changed_assumptions_rejected(self):
        entry = record("recovery-entry")
        luns = record("boot-storage")["scsi_luns"]
        self.assertRaises(ValueError, exposure, entry, luns | {"abl_a": 1})
        for key in ("current-slot", "slot-successful:b", "slot-unbootable:a", "slot-unbootable:b"):
            self.assertRaises(ValueError, exposure, entry | {key: None}, luns)

    def test_extra_uefi_bit_only_introduces_unit_four(self):
        risk = review()
        old, new = (risk[k]["write_lun_sets"] for k in ("cold_queries", "cold_with_uefi_b"))
        for without, with_four in (("none", "4"), ("1", "1,4"), ("2", "2,4"), ("1,2", "1,2,4")):
            self.assertEqual(new[without], old[without])
            self.assertEqual(new[with_four], 2*old[with_four]+old[without])
        self.assertEqual(sum(new.values()), 294912)
