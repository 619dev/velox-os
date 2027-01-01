import struct
import unittest

from ramoops_layout import compare, parse
from rehearse import record
from target.pmsg_export import STOCK, TREE, validate
from target.reentry import selector

LABEL = "ab"*16
SAMPLE = "123453440\n2359296\n262144\n2097152\nno\nyes\nyes\n 00 00 00 02\nmissing\nmissing"
LOG = """Linux version 6.1.174-gf870a38a2536 (test)
pstore: Registered ramoops as persistent store backend
ramoops: using 0x240000@0xbfdc0000, ecc: 0
Run /init as init process
VXREAD current match
VXCONSOLE begin
 00 04 00 00
2090
1
0
1
0
1
board
unavailable
2090
VXCONSOLE end
VXREAD stale other
VXSTEP ready
VXSTEP clean
VXSTEP reset
VXREAD complete
reboot: Power down
"""


class PmsgExport(unittest.TestCase):
    def test_only_address_equality_survives(self):
        before = parse(SAMPLE)
        self.assertEqual(compare(before, before), record("ramoops-layout"))
        moved = parse(SAMPLE.replace("123453440", "123457536"))
        result = compare(before, moved)
        self.assertFalse(result["same_base"] or result["retention_verified"])
        for address in (before[0], moved[0]):
            self.assertNotIn(str(address), str(result))
        for bad in (SAMPLE.replace("123453440", "0"), SAMPLE.replace("123453440", "1"),
                    SAMPLE.replace("2359296", "1024"), SAMPLE + "\nextra", SAMPLE.replace("yes","na")):
            self.assertRaises(ValueError, parse, bad)

    def test_two_destinations_and_separate_flag(self):
        code = selector(0xa8000000, 0xb6a3e000, TREE, next_kernel=STOCK)
        self.assertEqual(struct.unpack_from("<I", code, 12)[0], 0xb90000a5)
        self.assertEqual(struct.unpack_from("<QQ", code, 40), (0xb6a3e000, 0xa8000000))
        self.assertEqual(struct.unpack_from("<QQ", code, 80), (TREE, STOCK))
        self.assertNotEqual(code[12:16], selector(0xa8000000, 0xb6a3e000, TREE)[12:16])

    def test_require_both_files_and_clean_shutdown(self):
        validate(LOG, True, LABEL)
        for bad in (LOG.replace("other", "match"), LOG.replace("board", "absent"),
                    LOG.replace("complete", "failed"), LOG + "VXREAD current match\n",
                    LOG.replace("bfdc0000", "63dc0000"), LOG + "Kernel panic",
                    LOG.replace("VXCONSOLE end", ""), LOG.replace("Power down", "Restarting system")):
            self.assertRaises(ValueError, validate, bad, True, LABEL)
        self.assertRaises(ValueError, validate, LOG, False, LABEL)
        for change in ("", "VXSTEP clean\nVXSTEP clean", "VXSTEP reset"):
            self.assertRaises(ValueError, validate, LOG.replace("VXSTEP clean", change), True, LABEL)
        self.assertRaises(ValueError, validate, LOG, True, LABEL, cleared=True)

    def test_same_base_with_empty_headers(self):
        missing = LOG.replace("current match", "current missing").replace("stale other", "stale missing")
        missing = missing[:missing.index("2090")] + "missing\nVXCONSOLE end\nVXREAD stale missing\n" + missing[missing.index("VXREAD complete"):]
        validate(missing, False, LABEL, cleared=True)
        self.assertRaises(ValueError, validate, missing, False, LABEL)
        self.assertRaises(ValueError, validate, missing, True, LABEL)

    def test_ota_export_evidence(self):
        report = record("modified-replay")["identity"]["pmsg"]["ota_export"]
        self.assertTrue(report["virtual_hardware"])
        self.assertFalse(report["android_userspace"] or report["native_boot_verified"])
        for key, shared in (("shared", True), ("relocated", False), ("cleared", False)):
            result = report[key]
            self.assertEqual(result["events"], dict(prior_reset="guest-reset", qmp_reason="guest-shutdown",
                                                    terminal_psci_smc=True))
            self.assertEqual(result["previous_console_matched"], shared)
            self.assertEqual(result["cache_clean_observed"], shared)
            self.assertEqual(result["current"], "match" if shared else "missing")
            self.assertEqual(result["stale"], "other" if shared else "missing")
